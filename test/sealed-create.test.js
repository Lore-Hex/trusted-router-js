import assert from "node:assert/strict";
import crypto from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { createFrame, createOwner, itemAAD } from "../dist/internal/sealed-create.js";
import { beginX25519 } from "../dist/internal/sealed-hpke.js";

const read = async (path) => JSON.parse(await readFile(new URL(path, import.meta.url), "utf8"));
const vectors = await read("./fixtures/create-wire.json");
const sha = (input) => crypto.createHash("sha256").update(input).digest("hex");
const b64 = (value) => Buffer.from(value, "base64");
const hex = (value) => Buffer.from(value, "hex");
const fields = ({ sealingId, sealId, resultPublic, ...rest }) => ({
  ...rest, keyId: sealingId, sealId: hex(sealId), resultPublic: b64(resultPublic),
});
const invalid = { message: "Invalid sealed create" };
const [managed, hybrid, pool] = vectors.cases;
const base = fields(managed.fields);
const enc = b64(managed.enc);
const item = Buffer.alloc(17);

test("the six shared headers, ids, twenty AADs and complete create bodies match", () => {
  assert.deepEqual(vectors.cases.map((v) => v.name), [
    "managed-x25519", "managed-xwing", "pool-x25519", "pool-xwing",
    "managed-xwing-result-x25519", "pool-x25519-kept-order",
  ]);
  assert.equal(vectors.refused.length, 16);
  assert.equal(vectors.cases.flatMap((v) => v.requests).length, 20);
  for (const v of vectors.cases) {
    const frame = createFrame(fields(v.fields));
    assert.deepEqual(frame.header, b64(v.header));
    assert.equal(frame.headerHash, v.headerHash);
    const items = v.requests.map(({ index, aad, ciphertext }, i) => {
      assert.equal(index, i);
      assert.deepEqual(itemAAD(i), hex(aad));
      return b64(ciphertext);
    });
    const { body, batchId } = frame.encode(b64(v.enc), items);
    assert.equal(batchId, v.batchId);
    assert.equal(sha(body), v.bodyDigest);
    assert.equal(body.includes(Buffer.from(v.fields.owner)), false);
  }
});

test("one X25519 sender per create reproduces each complete shared body", async (t) => {
  const baseline = await read("./fixtures/sealing-x25519.json");
  assert.equal(baseline.sha256, vectors.sealingSource);
  assert.equal(baseline.cases.length, 3);
  for (const v of baseline.cases) {
    const sample = vectors.cases.find((c) => c.name === v.name);
    const frame = createFrame(fields(sample.fields));
    const mock = t.mock.method(crypto, "randomBytes", (size) => {
      assert.equal(size, 32);
      return hex(v.ikm);
    });
    try {
      const sender = beginX25519(b64(v.recipient_public), frame.header);
      function* requests() {
        for (const [index, plaintext] of v.requests) {
          yield sender.seal(itemAAD(index), Buffer.from(plaintext));
        }
      }
      const result = frame.encode(sender.enc, requests());
      assert.equal(mock.mock.callCount(), 1);
      assert.equal(result.batchId, sample.batchId);
      assert.equal(sha(result.body), sample.bodyDigest);
    } finally {
      mock.mock.restore();
    }
  }
});

test("header and body use the same snapshot through iteration", () => {
  const original = fields(structuredClone(pool.fields));
  const frame = createFrame(original);
  const raw = b64(pool.enc);
  original.sealId.fill(0);
  original.resultPublic.fill(0);
  original.pool.max_price = "80%";
  original.model = "other";
  original.count++;
  frame.header.fill(0);
  function* encrypted() {
    raw.fill(0);
    for (const request of pool.requests) yield b64(request.ciphertext);
  }
  const { body, batchId } = frame.encode(raw, encrypted());
  assert.deepEqual(frame.header, b64(pool.header));
  assert.equal(batchId, pool.batchId);
  assert.equal(sha(body), pool.bodyDigest);
});

test("decoded strings are bound literally, defaults only expand in the header", () => {
  const options = JSON.parse(String.raw`{"endpoint":"\/a","model":"<\u0026>","pool":{"m\u0061x_price":"5%","finish_within":"inst\u0061nt"}}`);
  const raw = { ...base, count: 1, ...options };
  const explicit = { ...raw, endpoint: "/a", model: "<&>", pool: {
    max_price: "5%", finish_within: "instant", on_deadline: "spot", min_privacy: "confidential",
  } };
  const frame = createFrame(raw);
  assert.deepEqual(frame.header, createFrame(explicit).header);
  const { body } = frame.encode(enc, [item]);
  assert.match(body.toString(), /^\{"endpoint":"\/a","model":"<&>","seal":/);
  assert.deepEqual(JSON.parse(body).pool, options.pool);
  assert.equal(JSON.parse(body).requests[0], item.toString("base64"));
});

test("the reverse mixed pair is a wire format with independent lengths", () => {
  const { resultSuite, resultPublic } = fields(hybrid.fields);
  const frame = createFrame({ ...base, count: 1, resultSuite, resultPublic });
  const { seal } = JSON.parse(frame.encode(enc, [item]).body);
  assert.equal(seal.suite, base.suite);
  assert.equal(seal.result_key.suite, resultSuite);
  assert.deepEqual(b64(seal.result_key.public_key), resultPublic);
  assert.deepEqual(b64(seal.enc), enc);
});

test("maximum lengths for a Pool create fit both 4096-byte bounds", () => {
  const term = "t".repeat(128);
  const longest = {
    ...fields(hybrid.fields), count: 50000, endpoint: "e".repeat(256), model: "m".repeat(1024),
    pool: { max_price: term, finish_within: term, on_deadline: term, min_privacy: term },
  };
  const frame = createFrame(longest);
  // The X25519 name is a byte longer, but its encapsulation is shorter.
  assert.equal(createFrame({ ...longest, suite: base.suite }).header.length, 3334);
  assert.equal(frame.header.length, 3333);
  const result = JSON.parse(frame.encode(b64(hybrid.enc), Array(50000).fill(item)).body);
  assert.equal(Buffer.byteLength(JSON.stringify(result.seal)), 3350);
  assert.equal(result.requests.length, 50000);
  assert.equal(itemAAD(49999).readBigUInt64BE(itemAAD(49999).length - 8), 49999n);
});

test("owner hashes every byte of the printable bearer without changing it", () => {
  const value = Array.from({ length: 94 }, (_, i) => String.fromCharCode(i + 33)).join("");
  assert.equal(createOwner(value), sha(Buffer.from(value, "ascii")));
});

for (const { variant, changes } of vectors.refused) {
  test("refuses shared " + variant, () => {
    const input = fields({ ...managed.fields, ...changes });
    assert.throws(() => createFrame(input), invalid);
  });
}

for (const [name, value] of [
  ["type", 3], ["empty", ""], ["space", "a b"], ["line", "a\n"], ["high", "a\x7f"], ["unicode", "à"],
]) {
  test("refuses bearer " + name, () => assert.throws(() => createOwner(value), invalid));
}

const terms = pool.fields.pool;
for (const [name, change] of [
  ["extra field", { Pool: terms }], ["unknown result suite", { resultSuite: "other" }],
  ["text type", { model: 37 }], ["UTF-8 bytes", { model: Buffer.of(0xc0, 0x80) }],
  ["BOM", { endpoint: "\ufeff/a" }], ["surrogate", { model: "\ud800" }],
  ["escaped quote", { model: JSON.parse(String.raw`"a\u0022b"`) }],
  ["count type", { count: true }], ["fraction", { count: 1.5 }],
  ["seal id length", { sealId: Buffer.alloc(15) }], ["seal id type", { sealId: new Int8Array(16) }],
  ["masked length", { sealId: Object.defineProperty(new Uint8Array(15), "length", { value: 16 }) }],
  ["recipient hex", { keyId: base.keyId.toUpperCase() }], ["owner length", { owner: base.owner.slice(1) }],
  ["owner type", { owner: Buffer.from("a".repeat(64)) }], ["result size", { resultPublic: Buffer.alloc(33) }],
  ["pool type", { pool: null }], ["pool absent value", { pool: undefined }],
  ["pool array", { pool: Object.assign([], terms) }],
  ["pool inherited", { pool: Object.create(terms) }], ["pool privacy", { pool: { ...terms, min_privacy: "" } }],
  ["pool deadline", { pool: { ...terms, on_deadline: null } }],
]) {
  test("refuses " + name, () => assert.throws(() => createFrame({ ...base, ...change }), invalid));
}

test("refuses inherited required fields", () => {
  assert.throws(() => createFrame(Object.create(base)), invalid);
});

for (const [name, index] of [["low", -1], ["high", 50000], ["type", "1"], ["fraction", 1.5]]) {
  test("refuses index " + name, () => assert.throws(() => itemAAD(index), invalid));
}

const single = createFrame({ ...base, count: 1 });
for (const [name, raw, encrypted] of [
  ["encapsulation length", b64(hybrid.enc), item], ["encapsulation type", new Int8Array(32), item],
  ["request type", enc, new Int8Array(17)], ["empty plaintext", enc, Buffer.alloc(16)],
  ["request length", enc, Object.defineProperty(Buffer.alloc(16), "length", { value: 17 })],
]) {
  test("refuses " + name, () => assert.throws(() => single.encode(raw, [encrypted]), invalid));
}

test("refuses a short iterable", () => {
  assert.throws(() => single.encode(enc, []), /Wrong sealed request count/);
});

test("refuses a long iterable at the first extra item", () => {
  function* items() {
    yield item;
    yield item;
    assert.fail("read past the first extra item");
  }
  assert.throws(() => single.encode(enc, items()), /Wrong sealed request count/);
});

test("refuses one byte over 10 MiB with an exact fit count", () => {
  const max = 10 * 1024 * 1024;
  const pair = (model) => createFrame({ ...base, model, count: 2 });
  const remaining = max - pair("a").encode(enc, [item, item]).body.length;
  const model = "a".repeat(1 + remaining % 4);
  // Leave one padding character in the large request.
  const large = Buffer.alloc(item.length + Math.floor(remaining / 4) * 3);
  assert.equal(pair(model).encode(enc, [item, large]).body.length, max);
  assert.throws(() => pair(model + "b").encode(enc, [item, large]),
    { name: "RangeError", message: "Create exceeds 10 MiB after 1 request" });
  // Pool framing pushes the same exact-fit payload over 10 MiB on the 2nd request.
  assert.throws(() => createFrame({ ...base, model, count: 2, pool: terms }).encode(enc, [item, large]),
    { name: "RangeError", message: "Create exceeds 10 MiB after 1 request" });
  // A single request one byte over 10 MiB reports 0 requests fitting.
  const overSingle = Buffer.alloc(large.length + 21);
  assert.throws(() => createFrame({ ...base, model, count: 1 }).encode(enc, [overSingle]),
    { name: "RangeError", message: "Create exceeds 10 MiB after 0 requests" });
  // Multi-request fit count (2 of 3 fit under 10 MiB).
  const medium = Buffer.alloc(3 * 1024 * 1024);
  assert.throws(() => createFrame({ ...base, count: 3 }).encode(enc, [medium, medium, medium]),
    { name: "RangeError", message: "Create exceeds 10 MiB after 2 requests" });
});

test("the package keeps the create encoder internal", async () => {
  const pkg = await read("../package.json");
  assert.doesNotMatch(JSON.stringify(pkg.exports), /sealed-create/);
  await assert.rejects(import(pkg.name + "/dist/internal/sealed-create.js"), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" });
});
