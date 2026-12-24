// The rules of the byte formats and of the checks, one at a time: each case is
// right but for one thing. The shared vectors (sealed-vectors.test.js) give
// whole objects, and do not reach every rule alone.
import assert from "node:assert/strict";
import test from "node:test";
import { canonical, u64 } from "../dist/internal/sealed-create.js";
import * as formats from "../dist/internal/sealed-formats.js";
import { openWithExternal } from "../dist/internal/sealed-recipient.js";
import { verifyBatchObject, verifyStoredRefusal } from "../dist/internal/sealed-reply.js";
import { batchView, checkSingleAnswer } from "../dist/internal/sealed-results.js";
import { signingPair } from "./support/sealed-evidence.js";
import { b64, vectors, X25519 } from "./support/sealed-vectors.js";

const base64 = (data) => Buffer.from(data).toString("base64");
const refuses = (reason, run, name = "", detail = /./) => assert.throws(run, (error) => {
  assert.deepEqual([error.name, error.reason], ["SealedFormatError", reason], `${name} ${error}`);
  assert.match(`${error.detail ?? ""} ${error.message}`, detail, name);
  return true;
});

// --- values ---

const id = "batch_" + "0123456789abcdef".repeat(2);
const poolId = id.replace("batch_", "batch_pool_");
for (const [name, read, right, wrong] of [
  ["a text", (value) => formats.checkText(value, "text", 5), [" ", "~a/b,"], ["", 7, 'a"', "a\\", "a\n", "a\x7f", "\u00e9", "123456"]],
  ["base64", (value) => formats.decodeBase64(value, "bytes").toString(), [], ["", 7, "YQ", "YR==", "YQ==\n", " YQ==", "-_-_"]],
  ["hexadecimal", (value) => formats.checkHex(value, "id", 32), ["0123456789abcdef".repeat(2)],
    [7, "0".repeat(31), "0".repeat(33), "A".repeat(32), "g".repeat(32)]],
  ["a batch id", (value) => formats.checkBatchId(value), [id, poolId],
    [7, "", id.slice(0, -1), id + "0", "x" + id, id.toUpperCase(), id.replace("_", "_other_")]],
]) {
  test(`${name} is taken in its one form`, () => {
    for (const value of right) assert.equal(read(value), value);
    for (const value of wrong) refuses("invalid_value", () => read(value), String(value));
  });
}
test("the kept items of a run are ascending and neither overlap nor touch", () => {
  assert.deepEqual(formats.parseKeptItems("0"), [[0n, 0n]]);
  assert.deepEqual(formats.parseKeptItems("0-2,4,6-9007199254740993"), [[0n, 2n], [4n, 4n], [6n, 9007199254740993n]]);
  for (const items of ["", "a", "01", "1-", "-1", "1,,3", "0 ", "10000000000000000", 7, "2-1", "1-1", "3,1", "0,1", "0-2,2", "0-2,3-4"]) {
    refuses("invalid_value", () => formats.parseKeptItems(items), String(items));
  }
});
test("the kept runs name each index once", () => {
  const [one, two] = ["1-1", "2-1"];
  assert.deepEqual(formats.keptRuns([{ run: one, items: "0,2" }, { run: two, items: "1" }], 3), [one, two, one]);
  for (const [name, kept, detail] of [
    ["no list", {}, /list/], ["an entry that is no object", [1], /entry/], ["no run", [{ items: "0-2" }], /run name/],
    ["an index beyond the count", [{ run: one, items: "0-3" }], /beyond/],
    ["an index twice", [{ run: one, items: "0-1" }, { run: two, items: "1-2" }], /twice/],
    ["an index left out", [{ run: one, items: "0-1" }], /every index/],
  ]) refuses("invalid_value", () => formats.keptRuns(kept, 3), name, detail);
});

// --- the header ---

const headerCase = vectors("header-and-id.json").cases.find(({ name }) => /pool/.test(name));
const header = b64(headerCase.header_b64);
const parsed = formats.parseHeader(header);
const fields = (changes = {}) => {
  const pool = parsed.pool && canonical("header-pool", ...Object.values(parsed.pool));
  const all = {
    v: u64(1), suite: parsed.suite, keyId: parsed.keyId, endpoint: parsed.endpoint, model: parsed.model, count: u64(parsed.count),
    owner: parsed.owner, sealId: parsed.sealId, resultSuite: parsed.resultSuite, resultPublic: parsed.resultPublic,
    pool: pool ?? Buffer.alloc(0), ...changes,
  };
  return canonical("header", ...Object.values(all));
};
test("the header's fields give its bytes", () => assert.deepEqual(fields(), header));
for (const [name, raw, detail] of [
  ["another label", Buffer.concat([Buffer.from("x"), header.subarray(1)]), /label/],
  ["a length that is cut", fields({ pool: Buffer.alloc(0) }).subarray(0, -1), /truncated length/],
  ["a field that is cut", header.subarray(0, -1), /truncated field/],
  ["a byte after its end", Buffer.concat([header, Buffer.alloc(1)]), /trailing/],
  ["another version", fields({ v: u64(2) }), /v$/],
  ["a version of one byte", fields({ v: Buffer.of(1) }), /8 bytes/],
  ["a count of no requests", fields({ count: u64(0) }), /breaks its rule/],
  ["a model outside ASCII", fields({ model: "\u00e9" }), /breaks its rule/],
  ["a term of the pool too few", fields({ pool: canonical("header-pool", "1", "1h", "spot") }), /truncated/],
]) {
  test(`a header is refused for ${name}`, () => refuses("invalid_header", () => formats.parseHeader(raw), name, detail));
}
test("a header over 4096 bytes is refused by its size", () => {
  refuses("header_too_large", () => formats.parseHeader(Buffer.concat([header, Buffer.alloc(4096)])));
});
test("a batch id is only for an encapsulation of the suite's length", () => {
  const enc = b64(headerCase.enc_b64);
  assert.equal(formats.computeBatchId(header, enc), headerCase.batch_id);
  refuses("invalid_value", () => formats.computeBatchId(header, enc.subarray(1)));
});
test("a refusal has one of two reasons", () => {
  refuses("invalid_value", () => formats.refusalMessage(id, "0".repeat(64), "other"));
});

// --- objects in one spelling ---

const sample = (object) => JSON.parse(vectors("spelling.json").objects.find((entry) => entry.object === object).valid_json);
const summary = sample("final summary");
const seal = sample("seal block of a create");
const answer = sample("answer as returned");
const wide = base64(Buffer.alloc(1120)); // X-Wing's encapsulation
for (const [name, schema, value, detail] of [
  ["another version", formats.FINAL_SUMMARY, { ...summary, v: 2 }, /v must be 1/],
  ["a number over 2^53", formats.FINAL_SUMMARY, { ...summary, completed: 2 ** 53 + 2 }, /completed/],
  ["a number below zero", formats.FINAL_SUMMARY, { ...summary, failed: -1 }, /failed/],
  ["another status", formats.FINAL_SUMMARY, { ...summary, status: "running" }, /status/],
  ["a flag that is no flag", formats.FINAL_SUMMARY, { ...summary, usage: { ...summary.usage, is_byok: 1 } }, /is_byok/],
  ["an empty list of runs", formats.FINAL_SUMMARY, { ...summary, kept: [] }, /kept must be a list/],
  ["an end after its record", formats.FINAL_SUMMARY, { ...summary, ended_at: summary.finalized_at + 1 }, /ended_at/],
  ["runs that no Pool job has", formats.FINAL_SUMMARY, { ...summary, batch_id: id }, /exactly for a Pool job/],
  ["a run named twice", formats.FINAL_SUMMARY, { ...summary, kept: [{ run: "1-1", items: "0" }, { run: "1-1", items: "2" }] }, /run twice/],
  ["runs out of their order", formats.FINAL_SUMMARY, { ...summary, kept: [{ run: "1-1", items: "2" }, { run: "2-1", items: "0" }] }, /order/],
  ["another suite's encapsulation", formats.SEAL_BLOCK, { ...seal, enc: wide }, /enc does not have/],
  ["another suite's result key", formats.SEAL_BLOCK,
    { ...seal, result_key: { suite: X25519, public_key: base64(Buffer.alloc(1216)) } }, /public_key does not have/],
  ["an encapsulation of no suite", formats.RETURNED_ANSWER, { ...answer, enc: base64(Buffer.alloc(33)) }, /wrong length/],
]) {
  test(`an object is refused for ${name}`, () => {
    refuses("invalid_value", () => formats.rebuild(value, schema), name, detail);
    refuses("invalid_value", () => formats.readOneSpelling(Buffer.from(JSON.stringify(value)), schema), name, detail);
  });
}
test("stored bytes are refused by what breaks their spelling", () => {
  const text = JSON.stringify(summary);
  const read = (changed) => () => formats.readOneSpelling(Buffer.from(changed, "latin1"), formats.FINAL_SUMMARY);
  assert.deepEqual(read(text)(), summary);
  refuses("not_one_spelling", read(text.replace("completed", "completed\xe9")), "a letter outside ASCII", /not ASCII/);
  refuses("not_json", read(text.slice(1)));
  refuses("duplicate_field", read(text.replace('"v":1', '"v":1,"v":1')));
  refuses("invalid_fields", read(text.replace(/"v":1,("batch_id":"[^"]+")/, '$1,"v":1')));
  for (const [from, to] of [['"v":1', '"v":1.0'], ['"v":1', '"v":1e0'], ['"failed":1', '"failed":-0'], [",", ", "],
    ["completed", "\\u0063ompleted"]]) refuses("not_one_spelling", read(text.replace(from, to)), to);
});
test("an object that is written again has its size as well", () => {
  const detail = { ...sample("sealed detail of a validation error"), ciphertext: base64(Buffer.alloc(13 * 1024)) };
  refuses("too_large", () => formats.rebuild(detail, formats.SEALED_DETAIL));
});
test("a summary has one signature", () => {
  refuses("invalid_value", () => formats.summaryMessage(id, Buffer.from('{"v":1,"sig":"a","sig":"b"}')));
  refuses("invalid_value", () => formats.summaryMessage(id, Buffer.from('{"v":1}')));
});

// --- answers of the API ---

const refused = sample("signed refusal");
test("an error answer is read for its own code", () => {
  const answerWith = (code) => Buffer.from(JSON.stringify({ error: { code, refusal: refused } }));
  assert.deepEqual(JSON.parse(formats.refusalFromAnswer(answerWith("sealing_key_expired"))), refused);
  refuses("refusal_answer", () => formats.refusalFromAnswer(answerWith("other")));
});
test("a read has a summary and a list of answers", () => {
  const read = { sealed: true, final: summary, results: [answer] };
  assert.equal(formats.finishedRead(read).answers.length, 1);
  for (const [name, change] of [["a list", { results: {} }], ["a summary", { final: [] }]]) {
    refuses("read_answer", () => formats.finishedRead({ ...read, ...change }), name);
  }
});
test("an answer to a request has a size limit too", (t) => {
  const { limit } = formats.RETURNED_ANSWER;
  t.after(() => { formats.RETURNED_ANSWER.limit = limit; });
  formats.RETURNED_ANSWER.limit = JSON.stringify(answer).length;
  assert.equal(formats.returnedAnswer(answer).index, answer.index);
  formats.RETURNED_ANSWER.limit -= 1;
  refuses("too_large", () => formats.returnedAnswer(answer));
});

// --- the create ---

const create = vectors("sealing.json").cases.find(({ name }) => name === "managed-x25519").create_body_json;
const changedCreate = (edit) => {
  const value = JSON.parse(create);
  edit(value);
  return Buffer.from(JSON.stringify(value));
};
test("the terms of a Pool order are known and complete", () => {
  const pool = { max_price: "1", finish_within: "1h" };
  assert.deepEqual(formats.poolAsSent(pool), pool);
  refuses("invalid_fields", () => formats.poolAsSent({ ...pool, note: "x" }), "", /unknown field/);
  refuses("invalid_fields", () => formats.poolAsSent({ max_price: "1" }), "", /finish_within is required/);
  refuses("invalid_value", () => formats.poolAsSent({ ...pool, min_privacy: "" }));
});
test("a create is refused by its size and by each request's form", () => {
  assert.equal(formats.parseSealedCreate(Buffer.from(create)).requests.length, 3);
  refuses("create_too_large", () => formats.parseSealedCreate(Buffer.concat([Buffer.from(create), Buffer.alloc(10 * 1024 * 1024, 32)])));
  for (const [name, request] of [["16 bytes", base64(Buffer.alloc(16))], ["another spelling", "A".repeat(23) + "B="], ["a number", 7]]) {
    refuses("invalid_request", () => formats.parseSealedCreate(changedCreate((v) => { v.requests[1] = request; })), name);
  }
});

// --- the checks, on what an epoch signed ---

const by = signingPair();
const epoch = "0".repeat(32);
const viewWith = (batch) => batchView({
  header: b64(batch.header_b64), enc: b64(batch.enc_b64), epoch, signingPublic: by.publicKey,
});
const managed = viewWith(vectors("header-and-id.json").cases.find(({ name }) => !/pool/.test(name) && /x25519/.test(name)));
const pool = viewWith(headerCase);
test("a receipt and a refusal name the job's epoch, which their signatures do not cover", () => {
  const { batchId, headerHash } = managed;
  const receipt = base64(by.sign(formats.receiptMessage(batchId, headerHash)));
  const object = { id: batchId, sealed: true, seal: { epoch, header_hash: headerHash, receipt } };
  assert.equal(verifyBatchObject(managed, object), receipt);
  const other = "1".repeat(32);
  refuses("receipt_epoch", () => verifyBatchObject(managed, { ...object, seal: { ...object.seal, epoch: other } }));
  const [reason] = formats.REFUSAL_REASONS;
  const refusal = { batch_id: batchId, epoch, reason, sig: base64(by.sign(formats.refusalMessage(batchId, headerHash, reason))) };
  const stored = (value) => base64(JSON.stringify(value));
  assert.equal(verifyStoredRefusal(managed, stored(refusal)).reason, reason);
  refuses("refusal_epoch", () => verifyStoredRefusal(managed, stored({ ...refusal, epoch: other })));
});
test("the epoch's key has 32 bytes", () => {
  refuses("invalid_value", () => batchView({ ...managed, signingPublic: by.publicKey.subarray(1) }));
});
test("one answer is evidence only at an index and in a run that the job can have", () => {
  const signed = ({ batchId, headerHash, count, parsed: { resultSuite } }, index, run) => {
    const enc = Buffer.alloc(resultSuite === X25519 ? 32 : 1120, 1);
    const ciphertext = Buffer.alloc(17);
    return { index, run, enc, ciphertext, sig: by.sign(formats.answerMessage({ batchId, headerHash, index, count, run }, enc, ciphertext)) };
  };
  checkSingleAnswer(signed(managed, managed.count - 1, ""), managed);
  checkSingleAnswer(signed(pool, 0, "1-1"), pool);
  const fails = (view, index, run, check, reason) =>
    assert.throws(() => checkSingleAnswer(signed(view, index, run), view), { name: "SealedCheckError", check, reason });
  fails(managed, managed.count, "", 2, "answer_index");
  fails(managed, 0, "1-1", 3, "answer_run");
  fails(pool, 0, "", 3, "answer_run");
});
test("a key that is kept elsewhere gives a shared secret of 32 bytes", async () => {
  for (const shared of [Buffer.alloc(31), "0".repeat(32), undefined]) {
    const open = openWithExternal({ suite: X25519, publicKey: Buffer.alloc(32), name: "unit", decapsulate: () => shared });
    await assert.rejects(open(Buffer.alloc(32), Buffer.alloc(0), Buffer.alloc(17)), /^TypeError: decapsulate must return/);
  }
});
