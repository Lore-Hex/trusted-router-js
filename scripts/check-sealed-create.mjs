// Compare the SDK projection with a local copy of the gateway's public
// testdata/sealed-batches. With --print, emit the projection for review.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

const [directory, mode] = process.argv.slice(2);
if (!directory || (mode !== undefined && mode !== "--print") || process.argv.length > 4) {
  throw new Error("Expected the vector directory and optional --print");
}
const revision = "cb8874bbba31f19d439dd82b0dcddead96d1fed2";
const sha = (raw) => createHash("sha256").update(raw).digest("hex");
const read = async (name) => {
  const raw = await readFile(join(directory, name));
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  return { digest: sha(raw), data: JSON.parse(text) };
};
const headers = await read("header-and-id.json");
const sealing = await read("sealing.json");
assert.equal(headers.digest, "1e4a71a4b933b074629373ae44c27ecbfce33859fd4ca27dc5a437c0d31bc8ff");
assert.equal(sealing.digest, "3bdf2d4417cdfad3ca8d6c60458c3515cc9bb1009e236718f6a2a001ea58a484");
assert.deepEqual(headers.data.cases.map((c) => c.name), sealing.data.cases.map((c) => c.name));

function fields(input) {
  const values = {
    suite: input.suite, sealingId: input.key_id, endpoint: input.endpoint, model: input.model,
    count: input.count, owner: input.owner, sealId: input.seal_id,
    resultSuite: input.result_suite, resultPublic: input.result_public_b64,
  };
  if (input.pool_as_sent !== null) values.pool = input.pool_as_sent;
  return values;
}

const cases = headers.data.cases.map((h, index) => {
  const s = sealing.data.cases[index];
  assert.equal(h.header_hex, s.info_hex);
  assert.equal(h.enc_b64, s.enc_b64);
  assert.equal(h.batch_id, s.batch_id);
  assert.equal(h.header_hash_hex, s.header_hash_hex);
  return {
    name: h.name, fields: fields(h.inputs), header: h.header_b64, headerHash: h.header_hash_hex,
    enc: h.enc_b64, batchId: h.batch_id,
    requests: s.requests.map((item) => ({
      index: item.index, aad: item.aad_hex, ciphertext: item.ciphertext_b64,
    })),
    bodyDigest: sha(s.create_body_json),
  };
});
const refused = headers.data.refused_inputs.map((v) => {
  assert.equal(v.expect, "refused");
  const changed = Object.entries(fields(v.inputs)).filter(([name, value]) => value !== cases[0].fields[name]);
  assert.equal(changed.length, 1);
  return { variant: v.variant, changes: Object.fromEntries(changed) };
});

const projection = JSON.stringify({
  source: "quill-cloud-proxy/testdata/sealed-batches", revision,
  headerSource: headers.digest, sealingSource: sealing.digest, cases, refused,
}, null, 2) + "\n";
if (mode === "--print") {
  process.stdout.write(projection);
} else {
  const path = new URL("../test/fixtures/create-wire.json", import.meta.url);
  if (!(await readFile(path)).equals(Buffer.from(projection))) {
    throw new Error("Stale sealed create vectors");
  }
}
