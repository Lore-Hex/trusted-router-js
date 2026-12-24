// What a client reads of a sealed batch: its state, its signed summary, its
// answers, and the batch that it replaces, against a stand-in gateway.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { once } from "node:events";
import fs, {
  copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync,
} from "node:fs";
import net from "node:net";
import { basename, join, relative } from "node:path";
import test from "node:test";
import { decapsulateX25519, generateX25519, x25519Public } from "../dist/internal/sealed-hpke.js";
import { signingPair } from "./support/sealed-evidence.js";
import { meanwhile } from "./support/sealed-files.js";
import { lost, orders, refusal, refuse, reply, world } from "./support/sealed-gateway.js";
import { vectors, XWING } from "./support/sealed-vectors.js";
import { machine } from "../dist/internal/sealed-engine.js";
import { SealedBatchReadError, SealedFormatError } from "../dist/internal/sealed-errors.js";
import { SUITE_X25519 } from "../dist/internal/sealed-formats.js";

const { sleep } = machine; // as the library ships it
const other = signingPair();
const readError = (reason, outcome, more = {}, text) => refusal("SealedBatchReadError", reason, { outcome, ...more }, text);
const check = (number, reason) => refusal("SealedCheckError", reason, { check: number });
const all = async (iterable) => {
  const taken = [];
  for await (const value of iterable) taken.push(value);
  return taken;
};

/** A world with one job: accepted, or with an outcome that is not known. */
async function given(t, { known = true, ended = false, options = {}, more = {} } = {}) {
  const made = world(t, options);
  const { gateway } = made;
  let batch;
  gateway.createAnswers.push((request) => {
    batch = gateway.open(request);
    return known ? gateway.accept(request) : lost();
  });
  const job = await made.create({ timeout: 0, ...more }).catch((error) => {
    if (known || error.name !== "SealedCreateUncertainError") throw error;
    return made.client.batches.open(made.file(), more);
  });
  batch.ended = ended;
  gateway.seen.length = 0;
  return { ...made, job, batch };
}

const answersWith = (gateway, document) => gateway.readAnswers.push(() => reply(200, document));

// --- refresh ------------------------------------------------------------------------------

test("while a job runs its receipt is checked, and the rest is the gateway's word", async (t) => {
  const { job, gateway, batch } = await given(t);
  assert.deepEqual(await job.refresh(), {
    id: batch.batchId, state: "accepted", status: "in_progress", ended: false,
    requestCounts: { total: 3, completed: 0, failed: 0 }, summary: null, receiptVerified: true, replaced: null,
    retryAfter: null,
  });
  const [{ headers, url, init }] = gateway.seen;
  assert.equal(url, `https://gateway.test/api/beta/batches/${batch.batchId}`);
  assert.equal(headers.get("tr-sealed-header"), batch.header.toString("base64"));
  assert.equal(headers.get("tr-sealed-enc"), batch.enc.toString("base64"));
  assert.equal(init.redirect, "manual");
});

test("the server's hint for the next read is handed on", async (t) => {
  const { job, gateway, batch } = await given(t);
  gateway.readAnswers.push(() => reply(200, gateway.running(batch), { "retry-after": "9" }));
  assert.equal((await job.refresh()).retryAfter, 9);
});

test("a finished job's status is the one of its signed summary", async (t) => {
  const { job, gateway, batch } = await given(t);
  answersWith(gateway, { ...gateway.finished(batch, { summary: gateway.summaryOf(batch, { status: "expired" }) }), status: "x" });
  const { status, ended, summary, receiptVerified } = await job.refresh();
  assert.deepEqual([status, ended, receiptVerified], ["expired", true, false]);
  assert.deepEqual(summary, {
    status: "expired", count: 3, completed: 3, failed: 0, createdAt: 1801100000, finalizedAt: 1801100600,
    endedAt: 1801100600, usage: { promptTokens: 10, completionTokens: 20, costMicrodollars: 30, isByok: false },
  });
});

test("a read settles a create whose outcome was not known", async (t) => {
  for (const [ended, receipt] of [[false, "string"], [true, "undefined"]]) {
    const { job, stored, body } = await given(t, { known: false, ended });
    assert.equal(await job.state(), "sealed");
    assert.equal((await job.refresh()).state, "accepted");
    assert.deepEqual([stored().state, typeof stored().receipt, existsSync(body())], ["accepted", receipt, false]);
  }
});

test("a receipt that is verified later is added to a job accepted without one, and then stays", async (t) => {
  const { job, stored, batch, gateway } = await given(t, { known: false, ended: true });
  await job.refresh();
  assert.equal(stored().receipt, undefined);
  batch.ended = false;
  assert.equal((await job.refresh()).receiptVerified, true);
  const { receipt } = stored();
  assert.equal(receipt, gateway.seal(batch).receipt);
  const { ino } = statSync(job.jobFile);
  await job.refresh();
  assert.equal(statSync(job.jobFile).ino, ino); // the same file, not one like it
});

test("a receipt that another program saves while an acceptance without one is written stays", async (t) => {
  const { job, stored, batch, gateway, file, body } = await given(t, { known: false, ended: true });
  const { body: _, ...rest } = stored();
  const accepted = JSON.stringify({ ...rest, state: "accepted", receipt: gateway.seal(batch).receipt });
  meanwhile(t, () => {
    writeFileSync(file(), accepted);
    rmSync(body());
  });
  assert.equal((await job.refresh()).state, "accepted");
  assert.equal(readFileSync(file(), "utf8"), accepted);
});

test("a receipt is added to an acceptance without one that another program saves meanwhile", async (t) => {
  const { job, stored, batch, gateway, file } = await given(t, { known: false });
  const { body: _, ...rest } = stored();
  meanwhile(t, () => { writeFileSync(file(), JSON.stringify({ ...rest, state: "accepted" })); });
  assert.equal((await job.refresh()).state, "accepted");
  assert.deepEqual([stored().state, stored().receipt], ["accepted", gateway.seal(batch).receipt]);
});

test("a receipt that does not verify leaves the job as it was", async (t) => {
  const { job, gateway, batch } = await given(t, { known: false });
  answersWith(gateway, gateway.batch(batch, { seal: gateway.seal(batch, other) }));
  const { state, receiptVerified, status } = await job.refresh();
  assert.deepEqual([state, receiptVerified, status], ["sealed", false, "in_progress"]);
});

test("a summary that fails its check is refused, and an answer beside it is still evidence", async (t) => {
  const { job, gateway, batch, stored } = await given(t, { known: false });
  const summary = gateway.summaryOf(batch, { by: other });
  answersWith(gateway, gateway.batch(batch, { final: summary, results: [] }));
  await assert.rejects(job.refresh(), check(1, "summary_signature"));
  assert.equal(stored().state, "sealed");
  answersWith(gateway, gateway.batch(batch, { final: summary, results: [gateway.answerOf(batch, 2)] }));
  await assert.rejects(job.refresh(), check(1, "summary_signature"));
  assert.equal(stored().state, "accepted");
});

test("answers that cannot be read are refused", async (t) => {
  const { job, gateway } = await given(t);
  for (const [text, reason] of [["no", "not_json"], ["\ufeff{}", "byte_order_mark"]]) {
    gateway.readAnswers.push(() => reply(200, text));
    await assert.rejects(job.refresh(), refusal("SealedFormatError", reason));
  }
  gateway.readAnswers.push(() => new Response(Buffer.of(0x22, 0xff, 0x22)));
  await assert.rejects(job.refresh(), refusal("SealedFormatError", "not_utf8"));
});

// --- the gateway says no --------------------------------------------------------------------

for (const [status, code, outcome, text, reason = code] of [
  [410, "batch_deleted", "deleted", /was deleted/], [410, "batch_expired", "expired", /28-day read window/],
  [410, "sealing_key_lost", "key_lost", /contact support with the batch ID/],
  [410, "not_found", "stopped", /the read was answered 410 not_found/],
  [403, "batch_deleted", "stopped", /the read was answered 403 batch_deleted/],
  [401, "invalid_api_key", "stopped", /401 invalid_api_key/], [500, null, "stopped", /answered 500$/, "500"],
  [400, "a code of its own", "stopped", /400 with a code that this library does not name/, "unknown_code"],
  [307, null, "stopped", /answered 307$/, "307"],
]) {
  test(`a read that is answered ${status} ${code}`, async (t) => {
    const { job, gateway, stored } = await given(t);
    const answer = () => code === null ? new Response(null, { status }) : refuse(status, code);
    gateway.readAnswers.push(answer, answer);
    const error = readError(reason, outcome, { statusCode: status, proofOfAcceptance: false }, text);
    await assert.rejects(job.refresh(), error);
    await assert.rejects(all(job.results()), error);
    assert.deepEqual([gateway.seen.length, stored().state], [2, "accepted"]);
  });
}

test("a 404 proves nothing, unless the job file holds the epoch's receipt", async (t) => {
  const absent = () => refuse(404, "not_found");
  const sealed = await given(t, { known: false });
  sealed.gateway.readAnswers.push(absent);
  await assert.rejects(sealed.job.refresh(), readError("not_found", "not_found", { proofOfAcceptance: false },
    /A 404 is not signed and proves nothing/));
  const accepted = await given(t);
  accepted.gateway.readAnswers.push(absent);
  await assert.rejects(accepted.job.refresh(), readError("not_found", "not_found", { proofOfAcceptance: true },
    /holds proof, signed by the epoch/));
  const without = await given(t, { known: false, ended: true });
  await without.job.refresh();
  without.gateway.readAnswers.push(absent);
  await assert.rejects(without.job.refresh(), readError("not_found", "not_found", { proofOfAcceptance: false },
    /accepted batch without a saved receipt/));
});

for (const [name, answer] of [
  ["no answer", lost], ["a 429", () => refuse(429, "unit")], ["a 502", () => refuse(502, "unit")],
  ["a 503", () => refuse(503, "unit")], ["a 504", () => refuse(504, "unit")],
]) {
  test(`a read is made again after ${name}`, async (t) => {
    const { job, gateway, time } = await given(t);
    gateway.readAnswers.push(answer, answer);
    assert.equal((await job.refresh()).state, "accepted");
    assert.deepEqual([gateway.seen.length, time.pauses], [3, [1000, 2000]]);
  });
}

test("a read goes on for 60 seconds unless a time is given", async (t) => {
  const { job, gateway, time } = await given(t);
  const busy = Array.from({ length: 20 }, () => () => refuse(503, "unit", { headers: { "retry-after": "5" } }));
  gateway.readAnswers.push(...busy);
  await assert.rejects(job.refresh(), readError("unavailable", "unavailable", { statusCode: 503 }, /503 with a code/));
  assert.deepEqual(time.pauses, [5000, 5000, 5000, 8000, 16_000]);
  gateway.seen.length = 0;
  await assert.rejects(job.refresh({ timeout: 0 }), readError("unavailable", "unavailable"));
  assert.equal(gateway.seen.length, 1);
});

test("a read goes with the client's key of the moment", async (t) => {
  const { job, gateway, client } = await given(t);
  client.apiKey = "unit-later";
  await assert.rejects(job.refresh(), readError("not_found", "not_found"));
  assert.equal(gateway.seen[0].headers.get("authorization"), "Bearer unit-later");
});

test("a read given up before its answer comes ends with the signal's reason, and the next one too", async (t) => {
  const { job, gateway } = await given(t);
  const stop = new AbortController();
  gateway.readAnswers.push(() => {
    stop.abort(new Error("unit: enough"));
    return refuse(503, "unit");
  });
  await assert.rejects(job.refresh({ signal: stop.signal }), /unit: enough/);
  await assert.rejects(job.refresh({ signal: stop.signal }), /unit: enough/);
  assert.equal(gateway.seen.length, 1);
});

for (const [name, call, answers] of [
  ["a create", ({ create, file }, signal) => create({ jobFile: file("next.sealed.json"), signal }), "createAnswers"],
  ["a read", ({ job }, signal) => job.refresh({ signal }), "readAnswers"],
  ["wait, between two reads", ({ job }, signal) => job.wait({ timeout: 60_000, signal }), null],
]) {
  test(`an abort during a pause ends it at once, and nothing more is asked: ${name}`, { timeout: 10_000 }, async (t) => {
    const made = await given(t);
    const { gateway } = made;
    const stop = new AbortController();
    const reason = { unit: "no Error" };
    if (answers) gateway[answers].push(lost);
    let begun;
    machine.sleep = (ms, signal) => {
      assert.equal(signal, stop.signal);
      const pause = sleep(ms, signal);
      begun = { ms, asked: gateway.seen.length, at: performance.now() };
      stop.abort(reason); // the pause has begun
      return pause;
    };
    await assert.rejects(call(made, stop.signal), (error) => error === reason);
    assert.ok(performance.now() - begun.at < begun.ms, "the rest of the pause is not waited for");
    assert.deepEqual([begun.asked > 0, gateway.seen.length], [true, begun.asked]);
  });
}

test("an abort ends a read while its verified connection is set up, and closes that connection", async (t) => {
  const { clientOf, file } = await given(t);
  const stop = new AbortController();
  const reason = { unit: "no Error" };
  let closed;
  const server = net.createServer((socket) => { // it never answers the first message of the handshake
    closed = new Promise((resolve) => { socket.once("close", resolve); });
    socket.on("error", () => {});
    socket.once("data", () => { stop.abort(reason); });
  });
  server.listen(0, "localhost");
  await once(server, "listening");
  t.after(() => { server.close(); });
  const job = await clientOf({
    baseUrl: `https://localhost:${server.address().port}/v1`,
    gatewayPolicy: { audience: "unit", imageDigest: `sha256:${"a".repeat(64)}`, imageReference: null },
  }).batches.open(file());
  const begun = performance.now();
  await assert.rejects(job.refresh({ signal: stop.signal }), (error) => error === reason);
  await closed;
  assert.ok(performance.now() - begun < 10_000, "the connection is not left to its own 15 seconds");
});

// --- wait ---------------------------------------------------------------------------------------

test("wait reads until the job has ended, at longer and longer pauses", async (t) => {
  const { job, gateway, batch, time } = await given(t);
  for (let count = 0; count < 12; count++) answersWith(gateway, gateway.running(batch));
  batch.ended = true;
  const { ended, status } = await job.wait({ timeout: 3_600_000 });
  assert.deepEqual([ended, status, gateway.seen.length], [true, "completed", 13]);
  assert.deepEqual(time.pauses.slice(0, 4), [2000, 3000, 4500, 6750]);
  assert.equal(Math.max(...time.pauses), 60_000);
});

test("wait gives up when no further read fits in its time", async (t) => {
  const { job, time, gateway } = await given(t);
  await assert.rejects(job.wait({ timeout: 6000 }), readError("timeout", "timeout", {},
    /its status was in_progress, as the gateway said it; not signed/));
  assert.deepEqual([gateway.seen.length, time.pauses], [3, [2000, 3000]]);
  await assert.rejects(job.wait({}), /^TypeError: timeout must be/);
});

test("wait pauses for as long as the gateway says, and no longer than its own time", async (t) => {
  const { job, gateway, batch, time } = await given(t);
  const running = () => reply(200, gateway.running(batch), { "retry-after": "7" });
  gateway.readAnswers.push(running);
  batch.ended = true;
  assert.equal((await job.wait({ timeout: 60_000 })).ended, true);
  assert.deepEqual([time.pauses, gateway.seen.length], [[7000], 2]);
  gateway.readAnswers.push(running);
  await assert.rejects(job.wait({ timeout: 6000 }), readError("timeout", "timeout"));
  assert.deepEqual([time.pauses, gateway.seen.length], [[7000], 3]); // no pause, and no further read
});

test("reading the job file again before a read takes of the time too", async (t) => {
  const { job, time, gateway, file } = await given(t);
  const { openSync: open } = fs;
  t.mock.method(fs, "openSync", (name, ...rest) => {
    if (name === file() && time.pauses.length === 1) time.now += 60_000;
    return open(name, ...rest);
  });
  await assert.rejects(job.wait({ timeout: 6000 }), readError("timeout", "timeout"));
  assert.deepEqual([gateway.seen.length, time.pauses], [1, [2000]]);
});

test("a status that the library does not name reaches no error", async (t) => {
  const { job, gateway, batch } = await given(t);
  const odd = { ...gateway.running(batch), status: "unit words" };
  answersWith(gateway, odd);
  await assert.rejects(job.wait({ timeout: 0 }), readError("timeout", "timeout", {}, /its status was unknown,/));
  answersWith(gateway, odd);
  await assert.rejects(all(job.results()), readError("not_finished", "not_finished", {}, /its status is unknown,/));
  answersWith(gateway, odd);
  assert.equal((await job.refresh()).status, "unit words");
});

// --- the results -----------------------------------------------------------------------------------

test("results come in request order, each verified and opened", async (t) => {
  const { job, gateway, batch } = await given(t);
  const answers = [2, 0, 1].map((index) => gateway.answerOf(batch, index));
  answersWith(gateway, gateway.finished(batch, { answers }));
  const results = await all(job.results());
  assert.deepEqual(results.map(({ index, customId, response, error, run }) => ({ index, customId, response, error, run })),
    orders.map(({ custom_id: customId, body }, index) => ({
      index, customId, response: { status_code: 200, body: { echo: body } }, error: null, run: "",
    })));
  assert.equal(Buffer.from(results[1].plaintext).toString(), gateway.plaintext(batch, 1));
});

test("an answer that is no result object is given as it opened", async (t) => {
  const { job, gateway, batch } = await given(t);
  const texts = ["[]", '{"custom_id":7}', '{"error":{"code":"unit"}}'];
  answersWith(gateway, gateway.finished(batch, {
    answers: texts.map((plaintext, index) => gateway.answerOf(batch, index, { plaintext })),
  }));
  const results = await all(job.results());
  assert.deepEqual(results.map(({ customId, response, error }) => [customId, response, error]),
    [[null, null, null], [null, null, null], [null, null, { code: "unit" }]]);
  assert.deepEqual(results.map(({ plaintext }) => Buffer.from(plaintext).toString()), texts);
});

test("the answers of a Pool order come from the runs that its summary keeps", async (t) => {
  const { job, gateway, batch } = await given(t, { more: { pool: { max_price: "1", finish_within: "24h" } }, ended: true });
  assert.deepEqual((await all(job.results())).map(({ run }) => run), ["9-1", "9-1", "9-1"]);
  answersWith(gateway, gateway.finished(batch, { answers: [0, 1, 2].map((index) => gateway.answerOf(batch, index, { run: "9-2" })) }));
  await assert.rejects(all(job.results()), (error) => error.name === "SealedCheckError");
});

for (const [name, number, reason, edit] of [
  ["a summary of another key", 1, "summary_signature", (gateway, batch) => ({ summary: gateway.summaryOf(batch, { by: other }) })],
  ["a missing answer", 2, "answer_set", (gateway, batch) => ({ answers: [0, 1].map((index) => gateway.answerOf(batch, index)) })],
  ["an answer of another key", 3, "answer_signature", (gateway, batch) => ({
    answers: [0, 1, 2].map((index) => gateway.answerOf(batch, index, index === 2 ? { by: other } : {})),
  })],
]) {
  test(`nothing is given of a set with ${name}`, async (t) => {
    const { job, gateway, batch, stored } = await given(t, { known: false });
    answersWith(gateway, gateway.finished(batch, edit(gateway, batch)));
    let given_ = 0;
    await assert.rejects(async () => { for await (const _ of job.results()) given_++; }, check(number, reason));
    // What did verify in the read is still evidence that the batch exists.
    assert.deepEqual([given_, stored().state], [0, "accepted"]);
  });
}

test("an answer that does not open ends the iteration at that answer", async (t) => {
  const { job, gateway, batch } = await given(t);
  answersWith(gateway, gateway.finished(batch, {
    answers: [0, 1, 2].map((index) => gateway.answerOf(batch, index, index === 1 ? { to: x25519Public(generateX25519()) } : {})),
  }));
  const seen = [];
  await assert.rejects(async () => { for await (const { index } of job.results()) seen.push(index); },
    refusal("SealedCheckError", "answer_open", { check: 4, index: 1 }));
  assert.deepEqual(seen, [0]);
});

/** A result key that is kept elsewhere, and is asked through `asked`. */
function keptElsewhere(asked) {
  const raw = generateX25519();
  return {
    suite: SUITE_X25519, publicKey: x25519Public(raw), name: "unit hsm slot 1",
    decapsulate: (enc) => asked(() => decapsulateX25519(raw, enc)),
  };
}

test("an abort between two results ends the iteration before the next answer is opened", async (t) => {
  let asked = 0;
  const resultKey = keptElsewhere((shared) => { asked++; return shared(); });
  const { job } = await given(t, { more: { resultKey }, ended: true });
  const stop = new AbortController();
  const reason = { unit: "no Error" };
  const results = job.results({ signal: stop.signal });
  assert.equal((await results.next()).value.index, 0);
  stop.abort(reason);
  await assert.rejects(results.next(), (error) => error === reason);
  assert.equal(asked, 1);
  assert.deepEqual(await results.next(), { value: undefined, done: true });
});

test("an abort ends the wait for a result key that is kept elsewhere, and its late answer is dropped", async (t) => {
  const stop = new AbortController();
  const reason = new Error("unit: enough");
  let answer;
  const resultKey = keptElsewhere((shared) => {
    stop.abort(reason);
    return new Promise((resolve) => { answer = () => resolve(shared()); });
  });
  const { job } = await given(t, { more: { resultKey }, ended: true });
  const results = job.results({ signal: stop.signal });
  await assert.rejects(results.next(), (error) => error === reason);
  answer();
  assert.deepEqual(await results.next(), { value: undefined, done: true });
});

test("an abort while an answer is opened gives nothing of it", async (t) => {
  const { job } = await given(t, { ended: true });
  const stop = new AbortController();
  const reason = new Error("unit: enough");
  const { createDecipheriv } = crypto;
  t.mock.method(crypto, "createDecipheriv", (...given_) => {
    stop.abort(reason);
    return createDecipheriv(...given_);
  });
  await assert.rejects(job.results({ signal: stop.signal }).next(), (error) => error === reason);
});

test("a reason that is an error of this library's own comes out as it is", async (t) => {
  const reason = new SealedFormatError("unit");
  const stop = new AbortController();
  const resultKey = keptElsewhere(() => { stop.abort(reason); return new Promise(() => {}); });
  const { job } = await given(t, { more: { resultKey }, ended: true });
  await assert.rejects(job.results({ signal: stop.signal }).next(), (error) => error === reason);
});

test("such a reason gets no report on a batch that the job replaces", async (t) => {
  const { gateway, create, file } = await given(t, { known: false });
  const job = await create({ jobFile: file("second.json"), replaces: file() });
  for (const reason of [new SealedFormatError("unit"), new SealedBatchReadError("unit", "unit", "unit")]) {
    const stop = new AbortController();
    const { message } = reason;
    gateway.readAnswers.push(() => { stop.abort(reason); return refuse(404, "not_found"); });
    await assert.rejects(job.refresh({ signal: stop.signal }), (error) => error === reason);
    assert.deepEqual([reason.message, reason.replaced], [message, null]);
  }
});

test("a job that has not ended has no results yet", async (t) => {
  const { job } = await given(t);
  await assert.rejects(all(job.results()), readError("not_finished", "not_finished", {}, /its status is in_progress/));
});

test("a saved answer is verified without the network", async (t) => {
  const { job, gateway, batch } = await given(t);
  const saved = Buffer.from(JSON.stringify(gateway.finished(batch)));
  assert.equal((await job.verify(saved)).status, "completed");
  assert.equal((await job.verify(new Uint8Array(saved))).count, 3);
  await assert.rejects(job.verify(Buffer.from(JSON.stringify(gateway.running(batch)))), (error) =>
    ["SealedCheckError", "SealedFormatError"].includes(error.name));
  await assert.rejects(job.verify(Buffer.from("no")), refusal("SealedFormatError", "not_json"));
  assert.deepEqual(gateway.asked, []);
});

// --- a result key that is kept elsewhere ---------------------------------------------------------------

test("a result key kept elsewhere never reaches the job file, and opens the answers", async (t) => {
  const raw = generateX25519();
  const resultKey = {
    suite: SUITE_X25519, publicKey: x25519Public(raw), name: "unit hsm slot 1",
    decapsulate: async (enc) => decapsulateX25519(raw, enc),
  };
  const { job, stored, client, file } = await given(t, { more: { resultKey }, ended: true });
  const { result_key: kept } = stored();
  assert.deepEqual(kept, { suite: SUITE_X25519, public_key: resultKey.publicKey.toString("base64"), external: "unit hsm slot 1" });
  assert.equal((await all(job.results())).length, 3);
  const without = await client.batches.open(file());
  await assert.rejects(all(without.results()),
    refusal("SealedJobFileError", "result_key_missing", {}, /kept elsewhere \(unit hsm slot 1\); pass it as resultKey/));
  const again = await client.batches.open(file(), { resultKey });
  assert.equal((await all(again.results())).length, 3);
});

test("a job whose X-Wing key is kept elsewhere is followed and verified here, and its answers do not open", async (t) => {
  const { gateway, client, file } = world(t);
  const { read_response_json: read } = vectors("answers.json").cases.find(({ name }) => name === "managed-xwing");
  const put = (name) => {
    writeFileSync(file(name), vectors("job-file.json").cases.find(({ variant }) => variant === name).job_file_json);
    return file(name);
  };
  gateway.readAnswers.push(...Array(3).fill(() => reply(200, read)));
  const jobFile = put("xwing_external");
  const job = await client.batches.open(jobFile);
  assert.deepEqual([job.resultSuite, await job.state()], [XWING, "accepted"]);
  const { status, ended, summary } = await job.refresh();
  assert.deepEqual([status, ended, summary], ["completed", true, await job.verify(Buffer.from(read))]);
  await assert.rejects(all(job.results()), refusal("SealedJobFileError", "result_key_missing"));
  const resultKey = { suite: XWING, publicKey: Buffer.alloc(1216), name: "unit", decapsulate: () => assert.fail("asked") };
  const held = await client.batches.open(jobFile, { resultKey });
  const unavailable = refusal("SealedCryptoUnavailableError", "xwing_unavailable");
  await assert.rejects(all(held.results()), unavailable);
  assert.equal(gateway.seen.length, 3);
  // With the seed in the file, its key pair cannot be checked, so the same job does not open at all.
  await assert.rejects(client.batches.open(put("xwing_accepted")), unavailable);
});

for (const [name, change, error] of [
  ["another suite", { suite: "unit" }, (e) => e.name === "SealedFormatError"],
  ["a public half of another length", { publicKey: Buffer.alloc(31) }, (e) => e.name !== "Error"],
  ["a public half of small order", { publicKey: Buffer.alloc(32) }, (e) => e.name !== "Error"],
  ["no name", { name: "" }, /^TypeError: resultKey.name must be/],
]) {
  test(`a result key with ${name} is refused before anything is fetched`, async (t) => {
    const { create, gateway } = world(t);
    const resultKey = { suite: SUITE_X25519, publicKey: x25519Public(generateX25519()), name: "unit", decapsulate: () => {}, ...change };
    await assert.rejects(create({ resultKey }), error);
    assert.deepEqual(gateway.asked, []);
  });
}

// --- a batch that replaces another ------------------------------------------------------------------------

const second = "second.sealed.json";
async function replacing(t, { replaces = (made) => made.file(), renewed = false } = {}) {
  const made = await given(t, { known: false });
  if (renewed) made.gateway.renew();
  const job = await made.create({ jobFile: made.file(second), replaces: replaces(made) });
  const [, batch] = made.gateway.jobs.values();
  made.gateway.seen.length = 0;
  return { ...made, first: made.batch, job, batch };
}

test("a batch sealed again names the one it replaces, and each read looks for that one too", async (t) => {
  const { job, first, batch, gateway, stored, file } = await replacing(t);
  assert.deepEqual([stored(second).replaces.batch_id, stored(second).replaces.job_file], [first.batchId, file()]);
  gateway.readAnswers.push(() => reply(200, gateway.running(batch)), () => refuse(404, "not_found"));
  assert.deepEqual((await job.refresh()).replaced,
    { batchId: first.batchId, jobFile: file(), accepted: false, jobFileFound: true, evidence: null });
  assert.deepEqual((await job.refresh()).replaced,
    { batchId: first.batchId, jobFile: file(), accepted: true, jobFileFound: true, evidence: "receipt" });
  // Once verified it stays known, and only the file is looked for again.
  rmSync(file());
  gateway.readAnswers.push(() => reply(200, gateway.running(batch)), () => refuse(404, "not_found"));
  assert.deepEqual((await job.refresh()).replaced,
    { batchId: first.batchId, jobFile: file(), accepted: true, jobFileFound: false, evidence: "receipt" });
  assert.equal(gateway.seen.length, 6);
});

test("a report is the caller's own copy, and what was verified stays as it was found", async (t) => {
  const { job, first, batch, gateway, file } = await replacing(t);
  for (let count = 0; count < 3; count++) {
    const { replaced } = await job.refresh();
    assert.deepEqual(replaced, { batchId: first.batchId, jobFile: file(), accepted: true, jobFileFound: true, evidence: "receipt" });
    Object.assign(replaced, { batchId: "unit", jobFile: "unit", accepted: false, evidence: null });
    gateway.readAnswers.push(() => reply(200, gateway.running(batch)), () => refuse(404, "not_found"));
  }
});

test("the replaced batch is checked with its own epoch's key", async (t) => {
  const { job, first, batch, gateway } = await replacing(t, { renewed: true });
  assert.notEqual(first.epoch, batch.epoch);
  for (const [by, accepted] of [[other, false], [batch.by, false], [first.by, true]]) {
    gateway.readAnswers.push(() => reply(200, gateway.running(batch)),
      () => reply(200, gateway.batch(first, { seal: gateway.seal(first, by) })));
    assert.equal((await job.refresh()).replaced.accepted, accepted);
  }
});

test("an error of the job's own read tells what was found of the batch that it replaces", async (t) => {
  const { job, first, gateway, file } = await replacing(t);
  const absent = () => refuse(404, "not_found");
  gateway.readAnswers.push(absent, absent);
  await assert.rejects(job.refresh(), (error) => {
    assert.equal(error.replaced.accepted, false);
    return readError("not_found", "not_found", {}, /Nothing that its epoch signed was found for the batch this job replaces/)(error);
  });
  gateway.readAnswers.push(absent);
  await assert.rejects(job.refresh(), (error) => {
    assert.deepEqual([error.replaced.accepted, error.replaced.batchId], [true, first.batchId]);
    return readError("not_found", "not_found", {}, new RegExp("was accepted after all, by something its epoch signed; "
      + `its job file is ${file()}\\. This job's own state is still accepted\\.`))(error);
  });
  rmSync(file());
  gateway.readAnswers.push(absent);
  await assert.rejects(job.refresh(), readError("not_found", "not_found", {}, /cannot be found; it alone opens/));
  await assert.rejects(job.wait({ timeout: 0 }), readError("timeout", "timeout", {}, /was accepted after all/));
});

test("the replaced batch's job file is looked for from here, and beside the job file", async (t) => {
  const { job, client, file } = await replacing(t, { replaces: ({ file: name }) => relative(process.cwd(), name()) });
  assert.equal((await job.refresh()).replaced.jobFileFound, true);
  const beside = JSON.parse(readFileSync(file(second)));
  beside.replaces.job_file = basename(file());
  writeFileSync(file(second), JSON.stringify(beside));
  const opened = await client.batches.open(file(second));
  assert.equal((await opened.refresh()).replaced.jobFileFound, true);
  // What has the name must be that very batch's file, and name its epoch.
  for (const [name, value] of [["id", "0".repeat(32)], ["result_signing_key", Buffer.alloc(32, 9).toString("base64")]]) {
    const another = structuredClone(beside);
    another.replaces.epoch[name] = value;
    writeFileSync(file(second), JSON.stringify(another));
    assert.equal((await (await client.batches.open(file(second))).refresh()).replaced.jobFileFound, false, name);
  }
  // A name beside the job file goes through a link and `..` as the system goes.
  mkdirSync(file("elsewhere/child"), { recursive: true });
  symlinkSync("elsewhere/child", file("current"));
  renameSync(file(), file("elsewhere/orders.sealed.json"));
  writeFileSync(file(second), JSON.stringify({
    ...beside, replaces: { ...beside.replaces, job_file: "current/../orders.sealed.json" },
  }));
  assert.equal((await (await client.batches.open(file(second))).refresh()).replaced.jobFileFound, true);
  renameSync(file("elsewhere/orders.sealed.json"), file());
  const { batch_id: id } = beside.replaces;
  writeFileSync(file(), readFileSync(file(), "utf8").replace(id, id.replace(/.$/, (digit) => digit === "0" ? "1" : "0")));
  assert.equal((await opened.refresh()).replaced.jobFileFound, false);
});

test("only a job that is not known to be accepted can be replaced", async (t) => {
  const { create, file, gateway, dir } = await given(t);
  await assert.rejects(create({ jobFile: file(second), replaces: file() }),
    refusal("SealedJobFileError", "already_accepted", { path: file() }, /both batches may then be charged/));
  await assert.rejects(create({ jobFile: file(second), replaces: join(dir, "none") }), (error) => error.name === "SealedJobFileError");
  assert.deepEqual(gateway.asked, []);
});

test("a job that is accepted, or changes, while its replacement is prepared is not replaced", async (t) => {
  for (const [reason, change] of [
    ["already_accepted", async (made) => { await made.job.refresh(); }],
    ["job_file_changed", async (made) => {
      for (const name of [made.file(), made.body()]) rmSync(name);
      made.gateway.createAnswers.push(lost);
      await assert.rejects(made.create({ timeout: 0 }));
    }],
  ]) {
    const made = await given(t, { known: false });
    const { gateway, create, file } = made;
    gateway.keyAnswers.push(async () => {
      gateway.keyAnswers.length = 0;
      await change(made);
      return new Response(gateway.epoch.answer());
    });
    await assert.rejects(create({ jobFile: file(second), replaces: file() }), refusal("SealedJobFileError", reason, { path: file() }));
    assert.deepEqual([existsSync(file(second)), existsSync(made.body(second))], [false, false]);
  }
});

// --- a job object keeps to its own batch ---------------------------------------------------------------------

test("a job object never follows a file that now holds another batch", async (t) => {
  const { job, create, file, gateway } = await given(t);
  await create({ jobFile: file(second) });
  copyFileSync(file(second), file());
  gateway.seen.length = 0;
  for (const call of [() => job.state(), () => job.refresh(), () => job.wait({ timeout: 0 }), () => all(job.results()),
    () => job.verify(Buffer.from("{}"))]) {
    await assert.rejects(call, (error) => error.name === "SealedJobFileError" || error.name === "SealedFormatError");
  }
  assert.deepEqual(gateway.asked, []);
});

test("opening a job file needs no network and no API key", async (t) => {
  const { clientOf, file, gateway, batch } = await given(t);
  const job = await clientOf({ apiKey: null }).batches.open(file());
  assert.deepEqual([job.id, job.jobFile, await job.state()], [batch.batchId, file(), "accepted"]);
  assert.deepEqual(gateway.asked, []);
});
