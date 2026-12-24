// The shared vectors of the command-line tool (tool.json), run through the
// library: the files that a create writes, the results of a finished job, and
// the check of a saved answer.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import test from "node:test";
import { machine } from "../dist/internal/sealed-engine.js";
import { authenticatedDocument, checkedKey, parseCustodyList } from "../dist/internal/sealed-evidence.js";
import { refusal, reply, unknownSeal, world } from "./support/sealed-gateway.js";
import { caseIds, hex, vectors, X25519, XWING } from "./support/sealed-vectors.js";

const tool = vectors("tool.json");
const { valid, now, jwks_json: jwks } = vectors("sealing-document.json");

/** The key check on the vectors' own evidence. The Sigstore bundle of its list has tests of its own. */
const checker = {
  ready: async () => {},
  check: async (answer, at, suites) => {
    const raw = Buffer.from(valid.custody_list_json);
    const custody = parseCustodyList(raw);
    const chosen = { custody, raw, bundle: Buffer.from(valid.custody_bundle_json), root: 0, lists: [custody] };
    return checkedKey(authenticatedDocument(answer, JSON.parse(jwks), at), chosen, at, suites);
  },
  deciding: (_key, held) => held(() => {}),
};

const usesXWing = ({ suite, result_suite: result }) => [suite, result].includes(XWING);

for (const vector of tool.create_dry_run.filter((entry) => !usesXWing(entry))) {
  test(`the files of ${vector.variant}`, async (t) => {
    const { args, randomness, expect, api_key: apiKey, requests_jsonl: text } = vector;
    const { gateway, client, dir, time } = world(t, { apiKey });
    const flag = (name) => args[args.indexOf(name) + 1];
    machine.checker = checker;
    time.unix = now;
    gateway.keyAnswers.push(() => new Response(valid.answer_json));
    gateway.createAnswers.push(unknownSeal);
    // The tool seals each line's own bytes. The library writes a request in
    // compact JSON, so a line in another spelling is put in its place here.
    const lines = text.split(/\r?\n/).filter(Boolean);
    assert.deepEqual(lines, expect.plaintexts);
    const requests = lines.map((line) => JSON.parse(line));
    const spell = JSON.stringify;
    if (lines.some((line, index) => spell(requests[index]) !== line)) {
      const lineOf = new Map(requests.map(({ custom_id: id }, index) => [id, lines[index]]));
      t.mock.method(JSON, "stringify", (value, ...rest) => lineOf.get(value?.custom_id) ?? spell(value, ...rest));
    }
    const given = {
      32: [hex(randomness.result_seed_hex), hex(randomness.ikm_e_hex)], 16: [hex(randomness.seal_id_hex)],
      8: [Buffer.alloc(8, 1), Buffer.alloc(8, 2)],
    };
    t.mock.method(crypto, "randomBytes", (size) => given[size].shift());
    const jobFile = join(dir, flag("--job"));
    await assert.rejects(client.batches.create({ endpoint: flag("--endpoint"), model: flag("--model"), requests, jobFile }),
      refusal("SealedBatchesNotTakenError", "sealed_batches_not_taken"));
    t.mock.restoreAll();
    const { body_file: bodyFile, ...printed } = JSON.parse(expect.stdout);
    assert.equal(readFileSync(jobFile, "utf8"), expect.job_file_json);
    assert.equal(readFileSync(join(dir, bodyFile), "utf8"), expect.body_file);
    const job = await client.batches.open(jobFile);
    assert.deepEqual({
      dry_run: true, batch_id: job.id, count: requests.length, suite: job.suite, result_suite: job.resultSuite,
      job_file: basename(job.jobFile),
    }, printed);
    assert.equal(gateway.seen[1].body, expect.body_file);
  });
}

const all = async (iterable) => {
  const taken = [];
  for await (const value of iterable) taken.push(value);
  return taken;
};
const opened = async (t, { job_file_json: text, args }) => {
  const made = world(t);
  const path = join(made.dir, args[2]);
  writeFileSync(path, text);
  return { ...made, job: await made.client.batches.open(path) };
};

for (const vector of tool.results.cases) {
  test(`the results of a job: ${vector.variant}`, async (t) => {
    const { job, gateway } = await opened(t, tool.results);
    gateway.readAnswers.push(() => reply(200, vector.read_response_json), () => reply(200, vector.read_response_json));
    const { verified, check, written, ...expected } = JSON.parse(vector.expect.stdout);
    if (!verified) {
      await assert.rejects(all(job.results()), (error) => error.name === "SealedCheckError" && error.check === check);
      return;
    }
    const results = await all(job.results());
    assert.equal(results.map(({ plaintext }) => Buffer.from(plaintext).toString() + "\n").join(""), vector.expect.answers_jsonl);
    const { summary: { status, count }, id } = await job.refresh();
    assert.deepEqual([results.length, { batch_id: id, status, count }], [written, expected]);
  });
}

for (const vector of tool.verify.cases) {
  test(`the check of a saved answer: ${vector.variant}`, async (t) => {
    const { job, gateway } = await opened(t, tool.verify);
    const { verified, check, ...expected } = JSON.parse(vector.expect.stdout);
    const run = job.verify(Buffer.from(vector.saved_response_json));
    if (verified) {
      const { status, count } = await run;
      assert.deepEqual({ batch_id: job.id, status, count }, expected);
    } else {
      await assert.rejects(run, (error) => error.name === "SealedCheckError" && error.check === check);
    }
    assert.deepEqual(gateway.asked, []);
  });
}

test("every case of tool.json is run, but for those that need X-Wing", () => {
  assert.deepEqual(Object.keys(tool), ["set", "about", "create_dry_run", "results", "verify"]);
  assert.deepEqual(tool.create_dry_run.map(({ variant, suite, result_suite: result }) => [variant, suite, result]), [
    ["create_dry_run_xwing", XWING, XWING], ["create_dry_run_x25519", X25519, X25519],
    ["create_dry_run_xwing_with_an_x25519_result_key", XWING, X25519],
    ["create_dry_run_job_path_with_an_ampersand", X25519, X25519], ["create_dry_run_job_path_not_ascii", X25519, X25519],
  ]);
  const names = ["0:valid", "1:summary_changed_after_signing", "2:answer_with_a_changed_byte", "3:shortened_set"];
  assert.deepEqual([caseIds(tool.results.cases), caseIds(tool.verify.cases)], [names, names]);
});
