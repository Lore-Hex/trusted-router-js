// Sealed Pool orders: two whole jobs that the gateway's own code made
// (gateway/pool-job.json), read as a caller reads them, how long the results of
// each kind of batch can be read, what an error says of an order that is not taken,
// and the README's example.
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { inspect } from "node:util";
import { runInNewContext } from "node:vm";
import { parseHeader, POOL_FIELDS } from "../dist/internal/sealed-formats.js";
import { decapsulateX25519, generateX25519, x25519Public } from "../dist/internal/sealed-hpke.js";
import { bodyFileName, jobFileBytes } from "../dist/internal/sealed-job.js";
import { lost, orders, refusal, refuse, reply, world } from "./support/sealed-gateway.js";
import { b64, caseIds, epochs, hex, signing, vectors, X25519, XWING } from "./support/sealed-vectors.js";

const { cases } = vectors("gateway/pool-job.json");
const { valid } = vectors("sealing-document.json");
const [expired, refused] = cases;
const hour = 3_600_000;
const all = async (iterable) => {
  const taken = [];
  for await (const value of iterable) taken.push(value);
  return taken;
};

// --- the jobs that the gateway's own code made ------------------------------------------------

/**
 * The two files that a create leaves before it sends a case's body: what the
 * case's client knows, and sealing-document.json's evidence for the epoch's key.
 * With `external` the job file only names the result key, as for one that the
 * caller passed in.
 */
function writeJob(vector, file, external = null) {
  const header = b64(vector.header_b64);
  const { endpoint, model } = parseHeader(header);
  const { suite, public_b64: publicKey, seed_hex: seed } = vector.result_key;
  const { seal_not_after: sealNotAfter, open_not_after: openNotAfter } = epochs.epoch.record;
  const { document, att } = JSON.parse(valid.answer_json);
  const body = bodyFileName(file);
  writeFileSync(file, jobFileBytes({
    batchId: vector.batch_id, endpoint, model, count: vector.count, header, enc: b64(vector.enc_b64),
    resultKey: { suite, publicKey: b64(publicKey), privateSeed: external === null ? hex(seed) : null, external },
    epoch: { id: vector.epoch, resultSigningKey: signing[vector.signing_key], sealNotAfter, openNotAfter },
    keyEvidence: {
      document: b64(document), att, custodyList: Buffer.from(valid.custody_list_json),
      custodyBundle: Buffer.from(valid.custody_bundle_json),
    },
    state: "sealed", body, receipt: null, refusal: null, replaces: null, customIds: vector.custom_ids,
  }));
  writeFileSync(join(dirname(file), body), vector.create_body_json);
}

/** A case's files and its client. `opened` gives the job from its file alone, on a client of its own. */
function heldJob(t, vector, external = null) {
  const made = world(t, { apiKey: vector.api_key_preimage });
  writeJob(vector, made.file(), external);
  return { ...made, opened: () => made.clientOf().batches.open(made.file()) };
}

test("the example has the cases, and the members, that are read here", () => {
  assert.deepEqual([caseIds(cases), cases.map(({ result_key: key }) => key.suite)],
    [["0:pool-x25519-expired", "1:pool-xwing-refused"], [X25519, XWING]]);
  for (const vector of cases) {
    assert.deepEqual(Object.keys(vector), [
      "name", "kind", "batch_id", "header_b64", "header_hash_hex", "enc_b64", "count", "epoch", "signing_key",
      "result_key", "api_key_preimage", "custom_ids", "create_body_json", "create_response_json",
      "running_response_json", "read_response_json", "runs_in_store", "expect",
    ]);
    assert.deepEqual(Object.keys(vector.expect), [
      "running", "status", "completed", "failed", "usage", "created_at", "finalized_at", "ended_at", "answers",
    ]);
  }
});

for (const vector of cases) {
  test(`a Pool job that the gateway made is sent, followed and read: ${vector.name}`, async (t) => {
    const { batch_id: id, count, expect, header_b64: header, enc_b64: enc, result_key: { suite } } = vector;
    const opens = suite === X25519;
    if (!opens) {
      // Without ML-KEM-768 the library takes no job file with this key's seed. With
      // the key kept elsewhere it takes every step but the opening of the answers.
      assert.throws(() => writeJob(vector, "unwritten.json"), refusal("SealedCryptoUnavailableError", "xwing_unavailable"));
    }
    const { gateway, clientOf, file, body, stored, time, opened } = heldJob(t, vector, opens ? null : "kept elsewhere");
    const says = (status, member) => () => reply(status, vector[member]);

    // The create goes as the gateway got it, and its answer is one that the library accepts.
    const job = await opened();
    assert.deepEqual([job.id, job.resultSuite, await job.state()], [id, suite, "sealed"]);
    gateway.createAnswers.push(says(202, "create_response_json"));
    const created = await clientOf().batches.create({ jobFile: file() });
    assert.deepEqual([created.id, await created.state()], [id, "accepted"]);
    assert.deepEqual([gateway.asked, gateway.seen[0].body], [["POST /api/beta/batches"], vector.create_body_json]);
    const { seal } = JSON.parse(vector.create_response_json);
    assert.deepEqual([stored().receipt, seal.header_hash, existsSync(body())], [seal.receipt, vector.header_hash_hex, false]);

    // While it runs: the gateway's status and counts, and no summary.
    gateway.readAnswers.push(says(200, "running_response_json"));
    const { status, completed, failed } = expect.running;
    assert.deepEqual(await (await opened()).refresh(), {
      id, state: "accepted", status, ended: false, requestCounts: { total: count, completed, failed }, summary: null,
      receiptVerified: true, replaced: null, retryAfter: null,
    });

    // `wait` goes on past such a read, and ends on the signed summary.
    gateway.readAnswers.push(says(200, "running_response_json"), says(200, "read_response_json"));
    const { status: last, ended, summary } = await (await opened()).wait({ timeout: hour });
    assert.deepEqual([last, ended, time.pauses.length], [expect.status, true, 1]);
    assert.deepEqual(summary, {
      status: expect.status, count, completed: expect.completed, failed: expect.failed, createdAt: expect.created_at,
      finalizedAt: expect.finalized_at, endedAt: expect.ended_at,
      usage: {
        promptTokens: expect.usage.prompt_tokens, completionTokens: expect.usage.completion_tokens,
        costMicrodollars: expect.usage.cost_microdollars, isByok: false,
      },
    });

    // One answer for each request, from the run that the summary names for it.
    gateway.readAnswers.push(says(200, "read_response_json"));
    const results = (await opened()).results();
    if (opens) {
      const read = await all(results);
      assert.deepEqual(read.map(({ index, customId, run, plaintext }) => [index, customId, run, String(plaintext)]),
        expect.answers.map(({ index, custom_id: customId, run, plaintext }) => [index, customId, run, plaintext]));
      assert.deepEqual(read.map(({ customId, response, error }) => ({ custom_id: customId, response, error })),
        expect.answers.map(({ plaintext }) => {
          const { custom_id: customId, response, error } = JSON.parse(plaintext);
          return { custom_id: customId, response, error };
        }));
      assert.deepEqual(read.map(({ customId }) => customId), vector.custom_ids);
      assert.ok(read.every(({ index, run }) => vector.runs_in_store[index].includes(run)));
      assert.equal(read.filter(({ error }) => error !== null).length, expect.failed);
    } else {
      await assert.rejects(all(results), refusal("SealedJobFileError", "result_key_missing"));
    }
    assert.deepEqual(await (await opened()).verify(Buffer.from(vector.read_response_json)), summary);

    // Each read names the batch in its path, and gives both of its sealed headers.
    const reads = gateway.seen.slice(1).map(({ method, path, headers }) =>
      [method, path, headers.get("tr-sealed-header"), headers.get("tr-sealed-enc")]);
    assert.deepEqual(reads, Array(4).fill(["GET", `/api/beta/batches/${id}`, header, enc]));
    assert.deepEqual([gateway.createAnswers, gateway.readAnswers], [[], []]);
  });
}

// What the example's jobs say is noticed: each row changes one value of a read, which the client then refuses.
for (const [name, change, check, reason, index = null] of [
  ["another cost", ({ final }) => { final.usage.cost_microdollars = 0; }, 1, "summary_signature"],
  ["another end", ({ final }) => { final.status = "completed"; }, 1, "summary_signature"],
  ["an earlier time of its end", ({ final }) => { final.ended_at -= 1; }, 1, "summary_signature"],
  ["another run that counts", ({ final }) => { final.kept[1].run = "155-1"; }, 1, "summary_signature"],
  ["no answer for the request that did not run", ({ results }) => { results.pop(); }, 2, "answer_set"],
  ["an answer of a run that does not count", ({ results }) => { results[1].run = "155-1"; }, 3, "answer_run", 1],
  ["two answers in each other's place", ({ results: [first, second] }) => {
    [first.index, second.index] = [1, 0];
    [first.run, second.run] = [second.run, first.run];
  }, 3, "answer_signature", 1],
  ["another answer's ciphertext", ({ results: [first, second] }) => { first.ciphertext = second.ciphertext; }, 3,
    "answer_signature", 0],
]) {
  test(`a finished Pool job with ${name} is refused`, async (t) => {
    const { gateway, opened } = heldJob(t, expired);
    const read = JSON.parse(expired.read_response_json);
    change(read);
    gateway.readAnswers.push(() => reply(200, read));
    const given = [];
    await assert.rejects(async () => {
      for await (const result of (await opened()).results()) given.push(result);
    }, refusal("SealedCheckError", reason, { check, index }));
    assert.deepEqual(given, []);
  });
}

test("the answers of a Pool job's runs may come in any order, and are given in request order", async (t) => {
  const { gateway, opened } = heldJob(t, expired);
  const read = JSON.parse(expired.read_response_json);
  read.results.reverse();
  gateway.readAnswers.push(() => reply(200, read));
  assert.deepEqual((await all((await opened()).results())).map(({ index, run }) => [index, run]),
    [[0, "138-1"], [1, "213-1"], [2, "237-1"]]);
});

test("another job's receipt does not verify for a Pool job that runs", async (t) => {
  const { gateway, opened } = heldJob(t, expired);
  const read = JSON.parse(expired.running_response_json);
  read.seal.receipt = JSON.parse(refused.running_response_json).seal.receipt;
  gateway.readAnswers.push(() => reply(200, read));
  const { state, status, receiptVerified } = await (await opened()).refresh();
  assert.deepEqual([state, status, receiptVerified], ["sealed", "in_progress", false]);
});

// --- the time for reading -----------------------------------------------------------------------

const order = { model: "professional", pool: { max_price: "85%", finish_within: "4h", on_deadline: "cancel" } };

for (const [kind, more, days] of [["a managed batch", {}, 28], ["a Pool order", order, 25]]) {
  test(`an answer that the time for reading ${kind} is over is told as the end of ${days} days`, async (t) => {
    const { gateway, create, file } = world(t);
    const over = () => refuse(410, "batch_expired");
    const said = new RegExp(`^[^0-9]*The ${days}-day read window from endedAt has closed\\.[^0-9]*$`);
    const job = await create(more);
    for (const read of [() => job.refresh(), () => job.wait({ timeout: hour }), () => all(job.results())]) {
      gateway.readAnswers.push(over);
      await assert.rejects(read, refusal("SealedBatchReadError", "batch_expired", { outcome: "expired", statusCode: 410 }, said));
    }
    gateway.createAnswers.push(over);
    await assert.rejects(create({ ...more, jobFile: file("second.json") }),
      (error) => refusal("SealedCreateError", "batch_expired", { outcome: "gone", statusCode: 410 })(error)
        && (error.message.match(/\d+-day/g) ?? []).join() === `${days}-day`);
  });
}

// --- an order that the gateway does not take --------------------------------------------------------

const { pool } = order;
/** The error that a call ends with. */
const errorOf = (call) => call.then(() => assert.fail("the call ended without an error"), (error) => error);
const saidOf = ({ name, reason, outcome, statusCode, param }) => [name, reason, outcome, statusCode, param];
const posts = ({ seen }) => seen.filter(({ method }) => method === "POST").map(({ body }) => body);
const uncertain = (reason) => refusal("SealedCreateUncertainError", reason, { outcome: "uncertain" });

/** What an order may have as its model and as each of its terms, by the name that an error gives. */
const rules = {
  model: 'A Pool order takes a grade as its model: "advanced", "professional" or "efficient", with or without '
    + '"trustedrouter/" in front.',
  "pool.max_price": 'A Pool order takes as max_price a percentage in quotes from "0.01%" to "10000%", with at most two '
    + 'decimal places ("85%", say).',
  "pool.finish_within": "A sealed Pool order takes a finish_within from 60 seconds to three days, as a whole number with "
    + 's, m, h or d ("4h", say), and not "instant".',
  "pool.on_deadline": 'A sealed Pool order needs on_deadline: "cancel". Left out, it means "spot", which a sealed order '
    + "cannot have.",
  "pool.min_privacy": 'A sealed Pool order takes "confidential" as min_privacy, or none.',
};
const saysNo = (code, param) => `the gateway said no (400 ${code}, param ${param}); sending the same body again would `
  + `not help, and the library does not seal again by itself. ${rules[param]} The model and the terms are part of what was `
  + "sealed: to change one, create a new batch with a new job file. The answer is not signed, so it proves nothing about "
  + "the batch.";

test("there is a rule here for the model and for each term", () => {
  assert.deepEqual(Object.keys(rules), ["model", ...POOL_FIELDS.map((name) => `pool.${name}`)]);
});

for (const [name, given, code, param, words] of [
  ["a finish_within over three days", { ...pool, finish_within: "4d" }, "sealed_pool_unavailable", "pool.finish_within",
    'a sealed pool batch takes a pool.finish_within of 60 seconds to 3 days, and not "instant"'],
  ["a finish_within under a minute", { ...pool, finish_within: "30s" }, "bad_request", "pool.finish_within", "unit words"],
  ["no on_deadline", { max_price: "85%", finish_within: "4h" }, "sealed_pool_unavailable", "pool.on_deadline",
    'a sealed pool batch needs pool.on_deadline "cancel": left out it means "spot", which is not available'],
  ["another min_privacy", { ...pool, min_privacy: "open" }, "sealed_pool_unavailable", "pool.min_privacy",
    'a sealed pool batch takes only "confidential" as pool.min_privacy'],
  ["a max_price without its sign", { ...pool, max_price: "85" }, "bad_request", "pool.max_price", "unit words"],
]) {
  test(`the error for a Pool order with ${name} names the term, and says what may be there`, async (t) => {
    const { gateway, create, file, body, stored, time } = world(t);
    gateway.createAnswers.push(() => refuse(400, code, { param, more: { message: words } }));
    const error = await errorOf(create({ ...order, pool: given }));
    // The whole message is the library's own: the gateway's words are not signed, and not in it.
    assert.deepEqual([saidOf(error), error.message], [["SealedCreateError", code, "stopped", 400, param], saysNo(code, param)]);
    // The terms went once, as they were given, and both files stay.
    const [sent, ...more] = posts(gateway);
    assert.deepEqual([JSON.parse(sent).pool, more, time.pauses], [given, [], []]);
    assert.deepEqual([error.jobFile, stored().state, readFileSync(body(), "latin1") === sent], [file(), "sealed", true]);
    // A new batch with a new job file, as the message says, is taken.
    const again = await create({ ...order, jobFile: file("again.json") });
    assert.deepEqual([await again.state(), posts(gateway).length], ["accepted", 2]);
  });
}

for (const [name, given, reason] of [
  ["an empty max_price", { ...pool, max_price: "" }, "invalid_value"],
  ["a number for its max_price", { ...pool, max_price: 85 }, "invalid_value"],
  ["no max_price", { finish_within: "4h", on_deadline: "cancel" }, "invalid_fields"],
  ["an unknown term", { ...pool, price: "85%" }, "invalid_fields"],
  ["no terms", {}, "invalid_fields"],
]) {
  test(`a pool with ${name} is refused before anything is sealed or sent`, async (t) => {
    const { gateway, create, dir } = world(t);
    await assert.rejects(create({ ...order, pool: given }), refusal("SealedFormatError", reason, {}, /pool/));
    assert.deepEqual([gateway.asked, readdirSync(dir)], [[], []]);
  });
}

test("a pool that is no plain object is refused, sealed or not, and nothing is sent or written", async (t) => {
  // In none of these may a term be lost, or the whole order, without a word.
  const { client, gateway, create, dir } = world(t);
  class Terms {
    max_price = "85%";
    finish_within = "4h";
    get on_deadline() { return "cancel"; }
  }
  class Rootless extends null {}
  const { on_deadline, ...others } = pool;
  const inherited = Object.assign(Object.create(Object.assign(Object.create(null), { on_deadline })), others);
  for (const given of ["", "85%", false, true, 0, NaN, 0n, Symbol("terms"), () => pool, Object.assign(() => {}, pool),
    [pool], Object.assign([], pool), Object.setPrototypeOf(Object.assign([], pool), null), new Terms(),
    Object.create(pool), inherited, Object.assign(Object.create(Rootless.prototype), pool), new Map(Object.entries(pool)),
    (function () { return arguments; })(pool), await import("./support/sealed-vectors.js")]) {
    await assert.rejects(create({ ...order, pool: given }), /^TypeError: pool has to be a plain object/);
    await assert.rejects(client.batches.createUnsealed({ endpoint: "/v1/chat/completions", model: "professional", pool: given,
      requests: [] }), /^TypeError: pool has to be a plain object/);
  }
  assert.deepEqual([gateway.asked, gateway.seen, readdirSync(dir)], [[], [], []]);
});

test("the terms are those of the call, from any plain object", async (t) => {
  const { gateway, create, file } = world(t);
  for (const given of [{ ...pool }, Object.assign(Object.create(null), pool), runInNewContext("({ ...pool })", { pool })]) {
    const sent = create({ ...order, pool: given, jobFile: file(`${posts(gateway).length}.json`) });
    given.max_price = "99%";
    await sent;
    assert.deepEqual(JSON.parse(posts(gateway).at(-1)).pool, pool);
  }
  await create({ ...order, model: "unit/model", pool: null, jobFile: file("none.json") });
  assert.equal(Object.hasOwn(JSON.parse(posts(gateway).at(-1)), "pool"), false);
});

test("an error names only what the caller gave, and has rules for Pool orders alone", async (t) => {
  const { gateway, create, file } = world(t);
  const told = async (code, param, more = order) => {
    gateway.createAnswers.push(() => refuse(400, code, { param, more: { message: "unit words" } }));
    const error = await errorOf(create({ ...more, jobFile: file(`${posts(gateway).length}.json`) }));
    assert.deepEqual([error.name, error.reason, error.outcome], ["SealedCreateError", code, "stopped"]);
    assert.doesNotMatch(inspect(error), /unit words/);
    return error;
  };
  // A model that is no grade, as a managed batch has one.
  const model = await told("bad_request", "model", { ...order, model: "unit/model" });
  assert.deepEqual([model.param, model.message], ["model", saysNo("bad_request", "model")]);
  // The same answer about a managed batch says nothing of grades and terms.
  const managed = await told("bad_request", "model", {});
  assert.equal(managed.param, "model");
  assert.match(managed.message, /^the gateway said no \(400 bad_request, param model\); /);
  assert.doesNotMatch(managed.message, /grade|terms/);
  // The form of the block. Whether such orders are taken at all is another matter.
  const form = await told("bad_request", "pool");
  assert.equal(form.param, "pool");
  assert.match(form.message, /^the gateway said no \(400 bad_request, param pool\); /);
  assert.doesNotMatch(form.message, /Pool orders|terms/);
  // No other name in an answer is repeated.
  for (const param of ["unit words", "pool.unit words", "pool.", "seal.suite", "", null, 7, ["pool"], { pool: "pool" }]) {
    const other = await told("sealed_pool_unavailable", param);
    assert.equal(other.param, null);
    assert.match(other.message, /^the gateway said no \(400 sealed_pool_unavailable\); /);
    assert.doesNotMatch(other.message, /param|terms/);
  }
});

/** The answer of an instance that takes no sealed Pool orders from the account now. */
const notNow = () => refuse(400, "sealed_pool_unavailable",
  { param: "pool", more: { message: "a sealed create cannot carry a pool block" } });
/** The create arrives, the order is taken, and the answer is lost. */
const takenThenLost = (gateway) => (request) => {
  gateway.open(request);
  return lost();
};
const notThisSending = "the gateway takes no sealed Pool orders from this account now (400 sealed_pool_unavailable, "
  + "param pool). It did not take this sending of the body, and the library does not seal again by itself. If anything else "
  + "may have sent the same body (another call with this job file, or a fetch of yours that sends a request again), an order "
  + "may exist: refresh() the job first, once no other call is working on its job file. The job file and the stored body are "
  + "kept. As long as no acceptance is known, create({ jobFile }) can send the same bytes again once the gateway takes "
  + "sealed Pool orders. The answer is not signed, so it proves nothing about the batch.";
const maybeAnEarlierOne = "an instance of the gateway takes no sealed Pool orders from this account now (400 "
  + "sealed_pool_unavailable, param pool). This body may have been sent before, and an earlier sending may have been "
  + "accepted: refresh() the job first, once no other call is working on its job file. The batch may exist and may be "
  + "running. The job file is kept as it is with the stored body: create it again from the job file (the same bytes), "
  + "refresh it, or seal the requests again with `replaces` (then a second batch may run and be charged beside the first).";
const stoppedNow = ["SealedCreateError", "sealed_pool_unavailable", "stopped", 400, "pool"];
const uncertainNow = ["SealedCreateUncertainError", "sealed_pool_unavailable", "uncertain", 400, "pool"];

test("a Pool order that is not taken now can go later, as the same bytes", async (t) => {
  const { gateway, create, client, file, body, stored } = world(t);
  gateway.createAnswers.push(notNow);
  const error = await errorOf(create(order));
  assert.deepEqual([saidOf(error), error.message], [stoppedNow, notThisSending]);
  assert.deepEqual([error.jobFile, stored().state, existsSync(body())], [file(), "sealed", true]);
  const job = await client.batches.create({ jobFile: file() });
  const sent = posts(gateway);
  assert.deepEqual([await job.state(), sent.length, new Set(sent).size, existsSync(body())], ["accepted", 2, 1, false]);
});

// A gateway that stops taking sealed Pool orders goes on with those that it has,
// and it refuses a repeated create of one of them like a new one.
for (const sender of ["this call", "another call"]) {
  for (const found of ["running", "expired"]) {
    test(`a Pool order that ${sender} may have sent before is not denied, and a read says that it is ${found}`, async (t) => {
      const { gateway, create, client, file, body, stored } = world(t);
      gateway.createAnswers.push(takenThenLost(gateway));
      if (sender === "another call") await assert.rejects(create({ ...order, timeout: 0 }), uncertain("no_answer"));
      gateway.createAnswers.push(notNow);
      const error = await errorOf(sender === "this call" ? create(order) : client.batches.create({ jobFile: file() }));
      assert.deepEqual([saidOf(error), error.message, error.jobFile], [uncertainNow, maybeAnEarlierOne, file()]);
      const sent = posts(gateway);
      const kept = () => [stored().state, existsSync(body()) && readFileSync(body(), "latin1") === sent[0]];
      assert.deepEqual([sent.length, new Set(sent).size, kept()], [2, 1, ["sealed", true]]);
      // What became of the earlier sending is for a read, which such an instance answers all the same.
      const job = await client.batches.open(file());
      if (found === "running") {
        const { status, state, receiptVerified } = await job.refresh();
        assert.deepEqual([status, state, receiptVerified, kept()], ["in_progress", "accepted", true, ["accepted", false]]);
      } else {
        gateway.readAnswers.push(() => refuse(410, "batch_expired"));
        await assert.rejects(job.refresh(), refusal("SealedBatchReadError", "batch_expired", { outcome: "expired" }, /25-day/));
        assert.deepEqual(kept(), ["sealed", true]);
      }
    });
  }
}

// While a create's one request is under way, another call sends the same body from
// the job file, and the order is taken. This call then meets an instance that takes no
// such orders. What it can know is what the other call recorded in the job file.
for (const [recorded, meanwhile, said, message, state] of [
  ["its acceptance", async (send) => { await send(); }, null, null, "accepted"],
  ["a refusal", async (send, gateway) => {
    gateway.createAnswers.push(takenThenLost(gateway), (request) => gateway.refusal(request));
    gateway.readAnswers.push(() => refuse(503, "sealing_key_unavailable"));
    await assert.rejects(send(), refusal("SealedCreateRefusedError", "sealing_key_expired"));
  }, uncertainNow, maybeAnEarlierOne, "refused"],
  ["nothing", async (send, gateway) => {
    gateway.createAnswers.push(takenThenLost(gateway));
    await assert.rejects(send({ timeout: 0 }), uncertain("no_answer"));
  }, stoppedNow, notThisSending, "sealed"],
]) {
  test(`a Pool order that another call made meanwhile is not denied: it recorded ${recorded}`, async (t) => {
    const { gateway, create, clientOf, file, body, stored } = world(t);
    gateway.createAnswers.push(async () => {
      await meanwhile((more = {}) => clientOf().batches.create({ jobFile: file(), ...more }), gateway);
      return notNow();
    });
    const call = create(order);
    if (said === null) {
      assert.equal(await (await call).state(), state);
    } else {
      const error = await errorOf(call);
      assert.deepEqual([saidOf(error), error.message], [said, message]);
    }
    const sent = posts(gateway);
    assert.deepEqual([stored().state, sent.length, new Set(sent).size, gateway.jobs.size],
      [state, recorded === "a refusal" ? 3 : 2, 1, 1]);
    assert.equal(existsSync(body()) && readFileSync(body(), "latin1") === sent[0], said !== null);
    const { status, state: now, receiptVerified } = await (await clientOf().batches.open(file())).refresh();
    assert.deepEqual([status, now, receiptVerified], ["in_progress", "accepted", true]);
  });
}

test("the request that a Pool order may not contain is named to a caller that passes its result key again", async (t) => {
  const { gateway, create, client, file } = world(t);
  const own = generateX25519();
  const resultKey = {
    suite: X25519, publicKey: x25519Public(own), name: "unit", decapsulate: (enc) => decapsulateX25519(own, enc),
  };
  const unfit = (request) => gateway.detail(request, '{"index":1,"rule":"pool_request","message":"unit why"}');
  gateway.createAnswers.push(() => refuse(503, "sealing_key_unavailable"), unfit, unfit);
  await assert.rejects(create({ ...order, resultKey, timeout: 0 }), uncertain("sealing_key_unavailable"));
  await assert.rejects(client.batches.create({ jobFile: file() }),
    refusal("SealedCreateError", "detail_unverified", { outcome: "unchecked", param: null }, /\(result_key_missing\)/));
  await assert.rejects(client.batches.create({ jobFile: file(), resultKey }),
    refusal("SealedRequestRejectedError", "sealed_request_rejected", { outcome: "rejected", index: 1, param: null }));
});

test("with the stored body gone, a refresh says what the gateway answers", async (t) => {
  // Without the body a create reads the batch, and takes only what the epoch
  // signed. That the time for reading is over is no such thing.
  const { gateway, create, client, file, body, stored } = world(t);
  gateway.createAnswers.push(takenThenLost(gateway));
  await assert.rejects(create({ ...order, timeout: 0 }), uncertain("no_answer"));
  rmSync(body());
  const over = () => refuse(410, "batch_expired");
  gateway.readAnswers.push(over, over);
  await assert.rejects(client.batches.create({ jobFile: file() }), refusal("SealedCreateUncertainError", "body_missing",
    { outcome: "uncertain" }, /The batch may exist all the same: refresh\(\) the job to see what the gateway says of it$/));
  await assert.rejects((await client.batches.open(file())).refresh(),
    refusal("SealedBatchReadError", "batch_expired", { outcome: "expired" }, /25-day/));
  assert.deepEqual([posts(gateway).length, stored().state, gateway.readAnswers], [1, "sealed", []]);
});

// --- an order that is taken ---------------------------------------------------------------------------

// A new order is answered 202, and one that is there 200, however far it is.
for (const status of ["validating", "in_progress", "failed"]) {
  test(`a repeated create of a Pool order gives the job when the order is ${status}`, async (t) => {
    const { gateway, create, body, stored } = world(t);
    gateway.createAnswers.push(takenThenLost(gateway),
      (request) => reply(200, { ...gateway.running(gateway.open(request)), status }));
    const job = await create(order);
    const sent = posts(gateway);
    assert.deepEqual([await job.state(), sent.length, new Set(sent).size, [...gateway.jobs.keys()]], ["accepted", 2, 1, [job.id]]);
    assert.deepEqual([typeof stored().receipt, existsSync(body())], ["string", false]);
  });
}

for (const [end, kept, errors, cost] of [
  ["completed", { "8-1": "0,2", "9-1": "1" }, {}, 120],
  // One portion more, and a request that none of them had.
  ["expired", { "8-1": "0", "9-1": "1", "11-2": "2" }, { 2: "batch_item_not_run" }, 80],
  // An order that was refused: nothing ran.
  ["failed", { "8-1": "0-2" }, { 0: "pool_insufficient_balance", 1: "pool_insufficient_balance", 2: "pool_insufficient_balance" }, 0],
]) {
  test(`a Pool order is followed until it is ${end}, and each answer says what became of its request`, async (t) => {
    const { gateway, create, time } = world(t);
    const job = await create(order);
    const batch = gateway.jobs.get(job.id);
    const runs = Object.fromEntries(Object.entries(kept).flatMap(([run, items]) =>
      items.replace("0-2", "0,1,2").split(",").map((index) => [index, run])));
    const failed = Object.keys(errors).length;
    const summary = gateway.summaryOf(batch, {
      status: end, completed: 3 - failed, failed, kept: Object.entries(kept).map(([run, items]) => ({ run, items })),
      usage: { prompt_tokens: cost / 4, completion_tokens: cost / 8, cost_microdollars: cost, is_byok: false },
    });
    const errorAt = (index) => errors[index] ? { code: errors[index], message: "unit why" } : null;
    const answers = orders.map(({ custom_id: customId }, index) => gateway.answerOf(batch, index, {
      run: runs[index],
      ...(errorAt(index) ? { plaintext: JSON.stringify({ custom_id: customId, response: null, error: errorAt(index) }) } : {}),
    }));
    const finished = () => reply(200, gateway.finished(batch, { summary, answers }));
    // Its order is placed, it runs, and it is brought to its end: a job in each of these goes on.
    const running = ["validating", "in_progress", "finalizing"];
    const says = running.map((status) => () => reply(200, { ...gateway.running(batch), status }));
    for (const [place, status] of running.entries()) {
      gateway.readAnswers.push(says[place], says[place]);
      const now = await job.refresh();
      assert.deepEqual([now.status, now.ended, now.summary, now.receiptVerified], [status, false, null, true]);
      await assert.rejects(all(job.results()),
        refusal("SealedBatchReadError", "not_finished", { outcome: "not_finished" }, new RegExp(`its status is ${status},`)));
    }
    // `wait` goes on past all three, and gives whichever end the summary says.
    gateway.readAnswers.push(...says, finished);
    const done = await job.wait({ timeout: 30 * hour });
    assert.deepEqual([done.status, done.ended, done.state, time.pauses.length], [end, true, "accepted", 3]);
    const { summary: last } = done;
    assert.deepEqual([last.status, last.count, last.completed, last.failed, last.usage.costMicrodollars],
      [end, 3, 3 - failed, failed, cost]);
    gateway.readAnswers.push(finished);
    const results = await all(job.results());
    assert.deepEqual(results.map(({ index, customId, run, error, response }) => [index, customId, run, error, response === null]),
      orders.map(({ custom_id: customId }, index) => [index, customId, runs[index], errorAt(index), errorAt(index) !== null]));
  });
}

// --- the README's example ------------------------------------------------------------------------

test("the README's Pool order runs as it stands", async (t) => {
  const { gateway, client, dir, time, stored } = world(t);
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const [example] = readme.split("\n### Sealed Pool orders\n")[1].split("```js\n")[1].split("```\n");
  const script = join(dir, "example.mjs");
  writeFileSync(script, `export default async function (client, console) {\n${example}}\n`);
  const { default: run } = await import(pathToFileURL(script));
  const taken = () => gateway.jobs.values().next().value;
  // The client's clock goes on by the longest time that such an order can run: the
  // example has to wait that long. The stand-in's summary keeps times of its own.
  gateway.readAnswers.push(() => {
    time.now += 29 * hour;
    return reply(200, gateway.running(taken()));
  }, () => {
    taken().ended = true;
    return reply(200, gateway.finished(taken()));
  });
  const shown = [];
  const here = process.cwd();
  process.chdir(dir);
  try {
    await run(client, { log: (...values) => { shown.push(values); } });
  } finally {
    process.chdir(here);
  }
  // The stand-in took the create as it was sent, with the README's terms.
  const { endpoint, model, pool } = taken().parsed;
  assert.deepEqual({ endpoint, model, pool }, {
    endpoint: "/v1/chat/completions", model: "professional",
    pool: { max_price: "85%", finish_within: "4h", on_deadline: "cancel", min_privacy: "confidential" },
  });
  assert.deepEqual(JSON.parse(gateway.seen[1].body).pool, { max_price: "85%", finish_within: "4h", on_deadline: "cancel" });
  assert.deepEqual([gateway.jobs.size, stored("summary.sealed.json").state, time.pauses.length], [1, "accepted", 1]);
  const [summary, [customId, response, error], ...rest] = shown;
  assert.deepEqual([summary, customId, response.status_code, error, rest], [["completed", 30], "a", 200, null, []]);
});
