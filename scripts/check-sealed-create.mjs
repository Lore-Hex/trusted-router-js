// Compare the SDK projection with a local copy of the gateway's public
// testdata/sealed-batches. Use --print or --print-replies for review.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

const [directory, mode] = process.argv.slice(2);
if (!directory || (mode !== undefined && mode !== "--print" && mode !== "--print-replies") || process.argv.length > 4) {
  throw new Error("Expected the vector directory and optional --print or --print-replies");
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
} else if (!mode) {
  const path = new URL("../test/fixtures/create-wire.json", import.meta.url);
  if (!(await readFile(path)).equals(Buffer.from(projection))) {
    throw new Error("Stale sealed create vectors");
  }
}

// Preserve the exact raw reply, including invalid UTF-8. Represent large runs
// of spaces after the opening brace by their length for the boundary cases.
function received({ variant, answer, status, case: name, body_b64, expect }) {
  const raw = Buffer.from(body_b64, "base64");
  let spaces = 0;
  while (raw[0] === 123 && raw[1 + spaces] === 32) spaces++;
  const body = Buffer.concat([raw.subarray(0, 1), raw.subarray(1 + spaces)]).toString("base64");
  return { variant, name, status: status ?? (answer === "handed_on" ? 200 : Number(answer)), spaces, body, expect };
}

const b64 = (text) => Buffer.from(text).toString("base64");
async function replies() {
  const epochs = await read("epochs.json");
  const answers = await read("answers.json");
  const data = await read("receipt-refusal-detail.json");
  assert.equal(epochs.digest, "58390696fb52fe8e1d10eed46a499bca89d66357f827abf0c16576dacd8211e5");
  assert.equal(answers.digest, "53eee3c85bf453ead49e831198ad0c7a75267d14e28ab1609adc08e408c5cb49");
  assert.equal(data.digest, "d5d4cc8c457c17da5719a1c2aab32693b81ce03a0a443e27950c0c4640a79aae");
  const signers = Object.fromEntries(Object.entries(epochs.data.epochs).map(([name, e]) => {
    assert.equal(e.result_signing.alg, "Ed25519");
    return [name, e.result_signing.public_b64];
  }));
  const rows = data.data.cases.map((c, i) => {
    const a = answers.data.cases[i];
    const frame = cases[i];
    assert.equal(a.name, c.name);
    assert.equal(frame.name, c.name);
    assert.equal(a.signing_key, "epoch");
    assert.equal(a.epoch, c.epoch);
    assert.equal(c.epoch, epochs.data.epochs.epoch.record.epoch_id);
    assert.equal(frame.fields.sealingId, epochs.data.epochs.epoch.suites[frame.fields.suite].id);
    assert.equal(a.batch_id, frame.batchId);
    assert.equal(c.this_batch.batch_id, frame.batchId);
    assert.equal(c.this_batch.header_hash_hex, frame.headerHash);
    assert.equal(a.header_hash_hex, frame.headerHash);
    assert.equal(a.count, frame.fields.count);
    assert.equal(a.result_key.suite, frame.fields.resultSuite);
    assert.equal(a.result_key.public_b64, frame.fields.resultPublic);
    const d = c.validation_detail;
    const stored = c.stored_receipt;
    return {
      name: c.name,
      other: { batchId: c.another_batch.batch_id, headerHash: c.another_batch.header_hash_hex },
      receipt: c.receipt.receipt_b64,
      wrongReceipts: c.receipts_that_must_not_verify.map((item) => ({
        variant: item.variant, batchId: item.batch_id, headerHash: item.header_hash_hex,
        signer: item.signing_key, receipt: item.receipt_b64,
      })),
      handedOn: [stored.handed_on_json, stored.handed_on_out_of_order_json],
      wrongHandedOn: c.handed_on_that_must_not_be_accepted,
      duplicates: c.answers_with_a_member_given_twice.map(({ variant, answer, json, expect }) =>
        ({ variant, status: answer === "409" ? 409 : 200, body: b64(json), expect })),
      refusals: c.refusals.map((r) => ({
        reason: r.reason, stored: r.job_file_refusal_b64,
        bodies: [r.answer_409_json, r.answer_409_out_of_order_json].map(b64),
      })),
      wrongSignatures: c.refusal_signatures_that_must_not_verify.map((item) => ({
        variant: item.variant, batchId: item.batch_id, headerHash: item.header_hash_hex,
        signer: item.signing_key, reason: item.reason, sig: item.sig_b64,
      })),
      wrongRefusals: c.refusals_that_must_not_be_accepted.map(({ variant, json, expect, signing_key }) =>
        ({ variant, json, expect, signer: signing_key })),
      // Only the public synthetic X25519 fixture scalar is needed for opening.
      recipient: a.result_key.suite.startsWith("x25519-") ? a.result_key.private_hex : undefined,
      details: [d.answer_400_json, d.answer_400_out_of_order_json],
      plaintext: { index: d.index, rule: d.rule, message: d.message },
      wrongDetails: d.details_that_must_not_be_shown.map(({ variant, detail_json, checked_by, expect }) =>
        ({ variant, detail_json, checked_by, expect })),
    };
  });
  return JSON.stringify({
    source: "quill-cloud-proxy/testdata/sealed-batches", revision,
    epochsSource: epochs.digest, answersSource: answers.digest, repliesSource: data.digest,
    epoch: epochs.data.epochs.epoch.record.epoch_id, signers, cases: rows, plaintexts: data.data.detail_plaintexts,
    received: [...data.data.answers_as_received, ...data.data.replies_as_received].map(received),
  }, null, 2) + "\n";
}

if (mode === "--print-replies") {
  process.stdout.write(await replies());
} else if (!mode) {
  const path = new URL("../test/fixtures/create-replies.json", import.meta.url);
  if (!(await readFile(path)).equals(Buffer.from(await replies()))) {
    throw new Error("Stale sealed reply vectors");
  }
}
