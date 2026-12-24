// Sealed Pool orders: two whole jobs that the gateway's own code made
// (gateway/pool-job.json), read as a caller reads them, how long the results of
// each kind of batch can be read, and the README's example.
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { parseHeader } from "../dist/internal/sealed-formats.js";
import { bodyFileName, jobFileBytes } from "../dist/internal/sealed-job.js";
import { refusal, refuse, reply, world } from "./support/sealed-gateway.js";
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
  test(`${kind} can be read for ${days} days, and an error after that says so`, async (t) => {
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

// --- the README's example ------------------------------------------------------------------------

test("the README's Pool order runs as it stands", async (t) => {
  const { gateway, client, dir, time, stored } = world(t);
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const [example] = readme.split("\n### Sealed Pool orders\n")[1].split("```js\n")[1].split("```\n");
  const script = join(dir, "example.mjs");
  writeFileSync(script, `export default async function (client, console) {\n${example}}\n`);
  const { default: run } = await import(pathToFileURL(script));
  const taken = () => gateway.jobs.values().next().value;
  // As late as such an order can still run: 25 hours after its 4 hours.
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
