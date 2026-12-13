import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { x25519Public } from "../dist/internal/sealed-hpke.js";
import {
  validationPlaintext, verifyCreateReply, verifyStoredReceipt, verifyStoredRefusal,
} from "../dist/internal/sealed-reply.js";

const read = async (path) => JSON.parse(await readFile(new URL(path, import.meta.url), "utf8"));
const vectors = await read("./fixtures/create-replies.json");
const frames = await read("./fixtures/create-wire.json");
const b64 = (encoded) => Buffer.from(encoded, "base64");
const encoded = (raw) => Buffer.from(raw).toString("base64");
const json = (v) => Buffer.from(JSON.stringify(v));
const invalid = "Invalid sealed reply";
const malformed = "Invalid signed object";
const signature = "Invalid epoch signature";
const detail = "Invalid validation detail";
const unsupported = "Unsupported result suite";
const refusalBody = (refusal) => json({ error: { code: "sealing_key_expired", refusal } });
const detailBody = (value) => json({ error: { code: "sealed_request_rejected", detail: value } });
const context = (v, signer = "epoch") => {
  const { batchId, headerHash, fields } = frames.cases.find((item) => item.name === v.name);
  return { batchId, headerHash, epoch: vectors.epoch, signingPublic: b64(vectors.signers[signer]),
    count: fields.count, resultSuite: fields.resultSuite };
};
function refuses(label, fn, message) {
  test("reject " + label, () => assert.throws(fn, { message }));
}

test("reply fixtures cover all six managed and Pool creates and both signing identities", () => {
  assert.equal(vectors.revision, frames.revision);
  assert.deepEqual(vectors.cases.map((c) => c.name), frames.cases.map((c) => c.name));
  assert.equal(vectors.cases.length, 6);
  assert.equal(vectors.cases.filter((c) => c.recipient).length, 4);
  assert.equal(vectors.received.length, 56);
  assert.equal(vectors.plaintexts.length, 47);
  assert.deepEqual(Object.keys(vectors.signers), ["epoch", "other-epoch"]);
  for (const c of vectors.cases) {
    assert.deepEqual([c.wrongReceipts, c.wrongHandedOn, c.duplicates, c.refusals,
      c.wrongSignatures, c.wrongRefusals, c.wrongDetails].map((rows) => rows.length), [4, 5, 4, 2, 4, 4, 8]);
    if (c.recipient) {
      const { fields } = frames.cases.find((item) => item.name === c.name);
      assert.deepEqual(x25519Public(Buffer.from(c.recipient, "hex")), b64(fields.resultPublic));
    }
  }
});

function replyCase(v, name, status, raw, expect) {
  const run = () => verifyCreateReply(context(v), status, raw);
  if (!expect.accepted) {
    const reason = expect.reason;
    const message = reason.endsWith("_signature") ? signature : reason === "invalid_fields" ? malformed : invalid;
    refuses(name, run, message);
    return;
  }
  test(name, () => {
    const result = run();
    if (status === 400 && expect.code) {
      assert.deepEqual(result, { kind: "unsigned", code: expect.code });
    } else if (status === 400) {
      assert.equal(result.kind, "signed-detail");
      if (v.recipient) assert.deepEqual(result.open(Buffer.from(v.recipient, "hex")), v.plaintext);
    } else if (status === 409) {
      const { reason, stored } = v.refusals[0];
      assert.deepEqual(result, { kind: "holder-refusal", reason, refusal: stored });
    } else {
      assert.deepEqual(result, { kind: "receipt", receipt: v.receipt });
    }
  });
}

for (const v of vectors.cases) {
  const expected = context(v);
  const label = v.name + " ";
  test(label + "stored and handed-on receipts", () => {
    assert.equal(verifyStoredReceipt(expected, v.receipt), v.receipt);
    for (const reply of v.handedOn) {
      assert.deepEqual(verifyCreateReply(expected, 200, Buffer.from(reply)), { kind: "receipt", receipt: v.receipt });
    }
  });
  for (const row of v.wrongReceipts) {
    const { batchId, headerHash, receipt, signer } = row;
    refuses(label + "signature receipt " + row.variant,
      () => verifyStoredReceipt({ ...context(v, signer), batchId, headerHash }, receipt), signature);
  }
  for (const row of v.wrongHandedOn) {
    replyCase(v, label + row.variant, 200, Buffer.from(row.handed_on_json), row.expect);
  }
  for (const row of v.duplicates) {
    replyCase(v, label + row.variant, row.status, b64(row.body), row.expect);
  }
  for (const { reason, stored, bodies } of v.refusals) {
    test(label + "canonical refusal " + reason, () => {
      const want = { kind: "holder-refusal", reason, refusal: stored };
      assert.deepEqual(verifyStoredRefusal(expected, stored), want);
      for (const body of bodies) assert.deepEqual(verifyCreateReply(expected, 409, b64(body)), want);
    });
  }
  for (const { variant, batchId, headerHash, signer, reason, sig } of v.wrongSignatures) {
    const body = refusalBody({ batch_id: batchId, epoch: expected.epoch, reason, sig });
    refuses(label + "signature refusal " + variant,
      () => verifyCreateReply({ ...context(v, signer), batchId, headerHash }, 409, body), signature);
  }
  for (const row of v.wrongRefusals) {
    refuses(label + "refusal " + row.variant, () => verifyStoredRefusal(context(v, row.signer), encoded(row.json)),
      row.expect.reason === "refusal_signature" ? signature : invalid);
  }
  test(label + "ordered and reordered signed detail", () => {
    for (const text of v.details) {
      const result = verifyCreateReply(expected, 400, Buffer.from(text));
      assert.equal(result.kind, "signed-detail");
      if (v.recipient) assert.deepEqual(result.open(Buffer.from(v.recipient, "hex")), v.plaintext);
    }
  });
  if (!v.recipient) {
    const verified = verifyCreateReply(expected, 400, Buffer.from(v.details[0]));
    refuses(label + "unsupported opening", () => verified.open(Buffer.alloc(32)), unsupported);
  }
  for (const row of v.wrongDetails) {
    const body = detailBody(JSON.parse(row.detail_json));
    const checked = row.checked_by === "another_batch" ? { ...expected, ...v.other } : expected;
    const run = () => verifyCreateReply(checked, 400, body);
    if (row.expect.reason === "detail_plaintext") {
      // The outer signature is valid. An X-Wing opening is still unavailable.
      const verified = run();
      refuses(label + row.variant, () => verified.open(v.recipient ? Buffer.from(v.recipient, "hex") : Buffer.alloc(32)),
        v.recipient ? detail : unsupported);
    } else {
      refuses(label + row.variant, run, row.expect.reason === "detail_signature" ? signature : malformed);
    }
  }
}

for (const { name, variant, status, spaces, body, expect } of vectors.received) {
  const raw = b64(body);
  const input = Buffer.concat([raw.subarray(0, 1), Buffer.alloc(spaces, 32), raw.subarray(1)]);
  replyCase(vectors.cases.find((v) => v.name === name), name + " received " + variant, status, input, expect);
}
for (const { variant, plaintext_b64, count, expect } of vectors.plaintexts) {
  const run = () => validationPlaintext(b64(plaintext_b64), count);
  const { shown, ...expected } = expect;
  if (shown) {
    test("plaintext " + variant, () => assert.deepEqual(run(), expected));
  } else {
    const parse = ["not_utf8", "not_an_object", "plaintext_with_a_byte_order_mark", "larger_than_8_kib",
      "message_with_an_encoded_surrogate", "message_with_an_overlong_encoding"];
    refuses("plaintext " + variant, run, parse.includes(variant) ? invalid : detail);
  }
}

const sample = vectors.cases[0];
const original = context(sample);
const receiptBody = JSON.parse(sample.handedOn[0]);
const seal = receiptBody.seal;
const held = sample.refusals[0].stored;
const refusal = JSON.parse(b64(held));
const reported = JSON.parse(sample.details[0]).error.detail;
const check = (status, data, fields = original) => verifyCreateReply(fields, status, data);
const withSeal = (changes) => check(200, json({ ...receiptBody, seal: { ...seal, ...changes } }));

test("a late status member permits a full 200 and carries no evidence", () => {
  const ordinary = JSON.stringify(receiptBody);
  const full = Buffer.from(ordinary.slice(0, -1) + " ".repeat(4096) + ',"status":null}');
  assert.deepEqual(check(200, full), { kind: "receipt", receipt: sample.receipt });
});
test("the signed detail holds a snapshot and opens only for the matching recipient", () => {
  const body = Buffer.from(sample.details[0]);
  const fields = context(sample);
  const checked = check(400, body, fields);
  body.fill(0);
  fields.signingPublic.fill(0);
  fields.count = 0;
  assert.deepEqual(checked.open(Buffer.from(sample.recipient, "hex")), sample.plaintext);
});
refuses("different recipient", () => check(400, Buffer.from(sample.details[0])).open(Buffer.alloc(32)), detail);
refuses("wrong status for a receipt", () => check(201, json(receiptBody)), invalid);
refuses("wrong code for a refusal",
  () => check(409, json({ error: { code: "sealing_key_unknown", refusal } })), invalid);
refuses("unsigned error without a code", () => check(400, json({ error: {} })), invalid);
refuses("wrong seal epoch", () => withSeal({ epoch: "0".repeat(32) }), invalid);
refuses("wrong seal epoch on 202",
  () => check(202, json({ ...receiptBody, status: "validating", seal: { ...seal, epoch: "0".repeat(32) } })), invalid);
refuses("wrong refusal epoch", () => check(409, refusalBody({ ...refusal, epoch: "0".repeat(32) })), invalid);
refuses("unknown reason", () => check(409, refusalBody({ ...refusal, reason: "other" })), invalid);
refuses("extra seal field", () => withSeal({ added: true }), malformed);
refuses("extra refusal field", () => check(409, refusalBody({ ...refusal, added: true })), malformed);
refuses("extra detail field", () => check(400, detailBody({ ...reported, added: true })), malformed);
refuses("short ciphertext", () => check(400, detailBody({ ...reported, ciphertext: encoded(Buffer.alloc(16)) })), malformed);
refuses("unknown result suite", () => check(400, detailBody(reported), { ...original, resultSuite: "other" }), invalid);
refuses("noncanonical stored refusal order", () => verifyStoredRefusal(original,
  encoded(json(Object.fromEntries(Object.entries(refusal).reverse())))), invalid);
refuses("stored refusal with duplicate field", () => verifyStoredRefusal(original,
  encoded('{"reason":"other",' + b64(held).toString().slice(1))), invalid);
refuses("stored receipt without padding",
  () => verifyStoredReceipt(original, sample.receipt.slice(0, -2)), malformed);
refuses("wrong signature width", () => verifyStoredReceipt(original, encoded(Buffer.alloc(65))), malformed);
refuses("noncanonical base64 padding bits", () => {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const alternate = sample.receipt.slice(0, -3) + alphabet[alphabet.indexOf(sample.receipt.at(-3)) + 1] + "==";
  assert.deepEqual(b64(alternate), b64(sample.receipt));
  verifyStoredReceipt(original, alternate);
}, malformed);
refuses("malformed local id", () => verifyStoredReceipt({ ...original, batchId: "other" }, sample.receipt), invalid);
refuses("uppercase local hash",
  () => verifyStoredReceipt({ ...original, headerHash: original.headerHash.toUpperCase() }, sample.receipt), invalid);
refuses("wrong local epoch spelling", () => verifyStoredReceipt({ ...original, epoch: "0" }, sample.receipt), invalid);
refuses("unknown request count", () => validationPlaintext(json(sample.plaintext), 50_001), detail);

const tail = JSON.stringify(receiptBody).slice(1);
const largeBody = (members) => Buffer.from("{" + " ".repeat(4096) + members + "," + tail);
test("an early, escaped or repeated status admits the larger envelope", () => {
  const deep = "[".repeat(20_000) + "0" + "]".repeat(20_000);
  for (const member of [
    '"status":false',
    String.raw`"\u0073\u0074\u0061\u0074\u0075\u0073" : true`,
    '"status":0,"status":"running"',
    '"nested":' + deep + ',"status"\r\n\t: null',
    String.raw`"note":"{\\\"}[]","st\u0061tus":1`,
  ]) {
    assert.deepEqual(check(200, largeBody(member)), { kind: "receipt", receipt: sample.receipt });
  }
});

function beforeParsing(name, status, bytes) {
  test("reject before JSON " + name, (t) => {
    const parse = t.mock.method(JSON, "parse");
    try {
      assert.throws(() => check(status, bytes), { message: invalid });
      assert.equal(parse.mock.callCount(), 0);
    } finally {
      parse.mock.restore();
    }
  });
}
beforeParsing("BOM", 200, Buffer.concat([Buffer.from([239, 187, 191]), json(receiptBody)]));
beforeParsing("large forwarded receipt", 200, largeBody('"note":null'));
beforeParsing("nested decoys", 200, largeBody(String.raw`"child":[{"status":true}],"Status":"status","note":"\"status\":1"`));
beforeParsing("literal backslash", 200, largeBody(String.raw`"st\\u0061tus":true`));
beforeParsing("deep decoy", 200, largeBody('"nested":' + "[".repeat(20_000) + '{"status":1}' + "]".repeat(20_000)));
beforeParsing("large malformed envelope", 200, largeBody('"broken":"unterminated'));
beforeParsing("over 64 KiB", 200, Buffer.alloc(65_537, 32));
refuses("malformed larger 200 with status",
  () => check(200, Buffer.concat([largeBody('"status":"running"'), Buffer.of(0)])), invalid);
