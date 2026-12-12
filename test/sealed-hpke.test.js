import assert from "node:assert/strict";
import crypto from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import {
  beginX25519, decapsulateX25519, generateX25519, messageNonce,
  openX25519, x25519Public, x25519Schedule,
} from "../dist/internal/sealed-hpke.js";

const fixture = async (name) =>
  JSON.parse(await readFile(new URL("./fixtures/" + name + ".json", import.meta.url), "utf8"));
const hex = (value) => Buffer.from(value, "hex");
const b64 = (value) => Buffer.from(value, "base64");
const empty = Buffer.alloc(0);

// The caller of beginX25519 can never supply the sender's randomness.
function fixed(t, ikm, operation) {
  const mock = t.mock.method(crypto, "randomBytes", (size) => {
    assert.equal(size, 32);
    return hex(ikm);
  });
  try {
    const value = operation();
    assert.equal(mock.mock.callCount(), 1);
    return value;
  } finally {
    mock.mock.restore();
  }
}

function accumulation(count, operation) {
  const input = crypto.createHash("shake128", { outputLength: 256 * 2 * count }).digest();
  const sink = crypto.createHash("shake128", { outputLength: 16 });
  let offset = 0;
  function next() {
    const n = input.readUInt8(offset++);
    const start = offset;
    offset += n;
    return input.subarray(start, offset);
  }
  for (let i = 0; i < count; i++) sink.update(operation(next, i));
  return sink.digest("hex");
}

// RFC 9180's exporter is needed only to check the accumulated test values.
function exported(exp, context, size) {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(size);
  const label = Buffer.from("HPKE-v1HPKE\x00\x20\x00\x01\x00\x02sec");
  const info = Buffer.concat([length, label, context]);
  const blocks = [];
  let block = empty;
  for (let i = 1; blocks.length * 32 < size; i++) {
    block = crypto.createHmac("sha256", exp).update(block).update(info).update(Buffer.of(i)).digest();
    blocks.push(block);
  }
  return Buffer.concat(blocks).subarray(0, size);
}

test("RFC 9180 X25519 base mode matches 1,000 encryptions and exports", async (t) => {
  const { vectors } = await fixture("hpke-rfc9180");
  assert.equal(vectors.length, 1);
  const [v] = vectors;
  assert.deepEqual([v.mode, v.kem_id, v.kdf_id, v.aead_id], [0, 32, 1, 2]);
  const raw = fixed(t, v.ikmR, generateX25519);
  assert.deepEqual(raw, hex(v.skRm));
  const pub = x25519Public(raw);
  assert.deepEqual(pub, hex(v.pkRm));
  const info = hex(v.info);
  const sender = fixed(t, v.ikmE, () => beginX25519(pub, info));
  assert.deepEqual(sender.enc, hex(v.enc));
  const { exporter } = x25519Schedule(decapsulateX25519(raw, sender.enc), info);
  assert.equal(accumulation(1000, (next) => sender.seal(next(), next())), v.encryptions_accumulated);
  assert.equal(accumulation(1000, (next, i) => exported(exporter, next(), i)), v.exports_accumulated);
});

test("shared managed and Pool create vectors cover every schedule value and item", async (t) => {
  const data = await fixture("sealing-x25519");
  assert.deepEqual(data.cases.map((v) => v.name), ["managed-x25519", "pool-x25519", "pool-x25519-kept-order"]);
  for (const v of data.cases) {
    assert.deepEqual(fixed(t, v.ikm, generateX25519), hex(v.ephemeral));
    const raw = hex(v.recipient_private);
    const pub = x25519Public(raw);
    assert.deepEqual(pub, b64(v.recipient_public));
    const info = hex(v.info);
    const sender = fixed(t, v.ikm, () => beginX25519(pub, info));
    assert.deepEqual(sender.enc, b64(v.enc));
    const shared = decapsulateX25519(raw, sender.enc);
    const { key, baseNonce, exporter } = x25519Schedule(shared, info);
    assert.deepEqual([shared, key, baseNonce, exporter], v.schedule.map(hex));
    assert.equal(v.requests.length, v.name === "pool-x25519" ? 4 : 3);
    for (const [i, [index, text, aad, nonce, ciphertext]] of v.requests.entries()) {
      assert.equal(index, i);
      assert.deepEqual(messageNonce(baseNonce, BigInt(i)), hex(nonce));
      const sealed = sender.seal(hex(aad), Buffer.from(text));
      assert.deepEqual(sealed, b64(ciphertext));
      if (i === 0) assert.deepEqual(openX25519(raw, sender.enc, info, hex(aad), sealed), Buffer.from(text));
    }
  }
});

test("fresh contexts and authenticated single-shot answers", () => {
  const raw = generateX25519();
  const pub = x25519Public(raw);
  const info = Buffer.alloc(70000, 3);
  const aad = Buffer.of(4);
  const a = beginX25519(pub, info);
  const b = beginX25519(pub, info);
  assert.notDeepEqual(a.enc, b.enc);
  const body = Buffer.from("example");
  const first = a.seal(aad, body);
  assert.deepEqual(openX25519(raw, a.enc, info, aad, first), body);
  assert.deepEqual(openX25519(raw, b.enc, info, empty, b.seal(empty, empty)), empty);
  const altered = Buffer.from(first);
  altered[0] ^= 1;
  const tag = Buffer.from(first);
  tag[tag.length - 1] ^= 1;
  for (const bad of [altered, tag, first.subarray(0, 15), a.seal(aad, body)]) {
    assert.throws(() => openX25519(raw, a.enc, info, aad, bad));
  }
  assert.throws(() => openX25519(raw, b.enc, info, aad, first));
  assert.throws(() => openX25519(generateX25519(), a.enc, info, aad, first));
  assert.throws(() => openX25519(raw, a.enc, info.subarray(1), aad, first));
  assert.throws(() => openX25519(raw, a.enc, info, empty, first));
  assert.throws(() => openX25519(raw, a.enc, info, aad, first.subarray(0, 15)), /Short HPKE answer/);
  assert.throws(() => a.seal(null, body));
  assert.throws(() => a.seal(aad, body), /Closed HPKE sender/);
});

test("reject invalid X25519 inputs and sequence exhaustion", () => {
  const raw = generateX25519();
  for (const invalid of [Buffer.alloc(31), Buffer.alloc(33), new Uint16Array(32)]) {
    assert.throws(() => x25519Public(invalid), /Invalid X25519 input/);
    assert.throws(() => beginX25519(invalid, empty), /Invalid X25519 input/);
    assert.throws(() => decapsulateX25519(raw, invalid), /Invalid X25519 input/);
  }
  const one = Buffer.alloc(32);
  one[0] = 1;
  for (const low of [Buffer.alloc(32), one]) {
    assert.throws(() => beginX25519(low, empty));
    assert.throws(() => decapsulateX25519(raw, low));
  }
  const base = Buffer.alloc(12);
  assert.throws(() => messageNonce(Buffer.alloc(11), 0n), /Invalid HPKE sequence/);
  assert.throws(() => messageNonce(base, -1n), /Invalid HPKE sequence/);
  assert.throws(() => messageNonce(base, (1n << 96n) - 1n), /Invalid HPKE sequence/);
  assert.throws(() => messageNonce(base, 1n << 96n), /Invalid HPKE sequence/);
  assert.equal(messageNonce(base, (1n << 96n) - 2n).toString("hex"), "ff".repeat(11) + "fe");
  assert.deepEqual(base, Buffer.alloc(12));
});

test("a backend returning an all-zero exchange is refused in both directions", (t) => {
  const raw = generateX25519();
  const pub = x25519Public(raw);
  t.mock.method(crypto, "diffieHellman", () => Buffer.alloc(32));
  assert.throws(() => beginX25519(pub, empty), /Invalid X25519 exchange/);
  assert.throws(() => decapsulateX25519(raw, pub), /Invalid X25519 exchange/);
});

test("the published package exposes no internal schedule or deterministic sender", async () => {
  const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(Object.keys(pkg.exports).some((p) => p.includes("internal") || p.includes("*")), false);
  assert.doesNotMatch(JSON.stringify(pkg.exports), /sealed-hpke/);
  await assert.rejects(import(pkg.name + "/dist/internal/sealed-hpke.js"), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" });
});
