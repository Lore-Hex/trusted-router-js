// The shared vectors of sealed batches, run by this library. Every file and
// every set in it is run here or named with the reason, and so is every case of
// a set. A set or case that the inventory does not know fails.
import assert from "node:assert/strict";
import crypto, { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { canonical, createFrame, createOwner, itemAAD, labelled, u64 } from "../dist/internal/sealed-create.js";
import { SealedCryptoUnavailableError, SealedFormatError } from "../dist/internal/sealed-errors.js";
import {
  answerInfo, answerMessage, API_SEAL, checkRun, computeBatchId, createErrorInfo, createErrorMessage,
  encodeHeader, FINAL_SUMMARY, finishedRead, keyId, parseDetailPlaintext, parseHeader, parseSealBlock,
  parseSealedCreate, readApiAnswer, readOneSpelling, rebuild, receiptMessage, refusalMessage, RETURNED_ANSWER,
  SEAL_BLOCK, SEALED_DETAIL, SIGNED_REFUSAL, summaryMessage, writeOneSpelling,
} from "../dist/internal/sealed-formats.js";
import { beginX25519, x25519FromSeed, x25519Public, x25519Schedule } from "../dist/internal/sealed-hpke.js";
import { checkPublicHalf, publicFromSeed } from "../dist/internal/sealed-recipient.js";
import { checkAnswers, checkSingleAnswer, checkSummary, openAnswer } from "../dist/internal/sealed-results.js";
import {
  verifyBatchObject, verifyCreateReply, verifyDetail, verifyStoredReceipt, verifyStoredRefusal,
} from "../dist/internal/sealed-reply.js";
import {
  b64, caseSets, epochId, epochs, hex, openCreate, opensWith, signing, taken, takenCases, vectorBytes, vectorFiles,
  vectors, viewOf, X25519, XWING,
} from "./support/sealed-vectors.js";

const sha = (data) => createHash("sha256").update(data).digest();
const refusedByName = (call) => assert.throws(call, (error) => error instanceof SealedCryptoUnavailableError
  && error.reason === "xwing_unavailable" && /X-Wing.*ML-KEM-768/.test(error.message));

const files = {
  "epochs.json": ["set", "about", "epochs"],
  "header-and-id.json": ["set", "about", "cases", "refused_inputs"],
  "sealing.json": ["set", "about", "cases", "bodies_that_are_refused"],
  "receipt-refusal-detail.json": ["set", "about", "cases", "detail_plaintexts", "answers_as_received", "replies_as_received"],
  "answers.json": ["set", "about", "cases", "run_names", "reads_as_received", "partial_read"],
  "spelling.json": ["set", "about", "objects"],
};
const notRun = {
  "README.md": "the vectors' documentation",
  "deletion-marker.json": "a stored object that only the gateway reads",
  "gateway/pool-job.json": "run whole by sealed-pool.test.js",
  "job-file.json": "run whole by sealed-job.test.js",
  "sealing-document.json": "run whole by sealed-custody.test.js",
  "tool.json": "run by sealed-tool-vectors.test.js",
  "primitives/hpke-rfc9180.json": "run by sealed-hpke.test.js from its own copy, which must equal it",
  "primitives/hpke-pq.json": "ML-KEM-768 and X-Wing, which this library does not carry",
  "primitives/mlkem768-accumulated.json": "ML-KEM-768, which this library does not carry",
};
// Objects of spelling.json that only the gateway reads or writes.
const storageOnly = ["stored receipt", "manifest, v 2", "stored answer", "deletion marker"];
const schemas = {
  "seal block of a create": SEAL_BLOCK,
  "seal object in the API's answers": API_SEAL,
  "signed refusal": SIGNED_REFUSAL,
  "sealed detail of a validation error": SEALED_DETAIL,
  "answer as returned": RETURNED_ANSWER,
  "final summary": FINAL_SUMMARY,
};

test("the copy is the recorded one, whole", async () => {
  const record = JSON.parse(await readFile(new URL("fixtures/sealed-batches.source.json", import.meta.url)));
  assert.match(record.commit, /^[0-9a-f]{40}$/);
  assert.deepEqual(Object.fromEntries(vectorFiles().map((name) => [name, sha(vectorBytes(name)).toString("hex")])),
    record.files);
  const own = JSON.parse(await readFile(new URL("fixtures/hpke-rfc9180.json", import.meta.url)));
  assert.deepEqual(own.vectors, vectors("primitives/hpke-rfc9180.json").vectors);
});

// --- epochs ---------------------------------------------------------------------

for (const [name, epoch] of Object.entries(epochs)) {
  test(`epoch ${name}: key pairs from their seeds, and key ids`, () => {
    const { record } = epoch;
    const encoded = labelled("epoch", u64(record.version), hex(record.epoch_id), u64(record.created_at),
      u64(record.seal_not_after), u64(record.open_not_after), record.rule, record.genesis_digest,
      u64(record.genesis_list_issued_at));
    assert.equal(encoded.toString("hex"), epoch.record_canonical_hex);
    assert.deepEqual(Object.keys(epoch.suites).sort(), [X25519, XWING]);
    for (const [suite, key] of Object.entries(epoch.suites)) {
      assert.equal(keyId(suite, b64(key.public_b64)), key.id);
      if (suite === XWING) {
        refusedByName(() => publicFromSeed(suite, hex(key.derive_ikm_hex)));
        continue;
      }
      assert.equal(x25519FromSeed(hex(key.derive_ikm_hex)).toString("hex"), key.private_hex);
      assert.deepEqual(publicFromSeed(suite, hex(key.derive_ikm_hex)), b64(key.public_b64));
    }
  });
}
taken("epochs.json", "epochs");

// --- the header and the batch id ---------------------------------------------------

const headerOf = (inputs) => createFrame({
  suite: inputs.suite, keyId: inputs.key_id, endpoint: inputs.endpoint, model: inputs.model, count: inputs.count,
  owner: inputs.owner, sealId: hex(inputs.seal_id), resultSuite: inputs.result_suite,
  resultPublic: b64(inputs.result_public_b64), ...(inputs.pool_as_sent === null ? {} : { pool: inputs.pool_as_sent }),
}).header;

for (const c of taken("header-and-id.json", "cases")) {
  test(`header and id: ${c.name}`, () => {
    assert.equal(createOwner(c.inputs.api_key_preimage), c.inputs.owner);
    const header = headerOf(c.inputs);
    assert.equal(header.toString("hex"), c.header_hex);
    assert.equal(header.toString("base64"), c.header_b64);
    assert.equal(sha(header).toString("hex"), c.header_hash_hex);
    const enc = b64(c.enc_b64);
    assert.equal(sha(canonical("id", header, enc)).toString("hex"), c.batch_id_input_sha256_hex);
    assert.equal(computeBatchId(header, enc), c.batch_id);
    const parsed = parseHeader(header);
    assert.deepEqual(parsed.pool, c.pool_terms);
    assert.deepEqual(encodeHeader(parsed), header);
    assert.equal(parsed.count, c.inputs.count);
  });
}
for (const entry of taken("header-and-id.json", "refused_inputs")) {
  test(`header input refused: ${entry.variant}`, () => {
    assert.equal(entry.expect, "refused");
    assert.throws(() => headerOf(entry.inputs));
  });
}

// --- sealing ------------------------------------------------------------------------

for (const c of taken("sealing.json", "cases")) {
  test(`create body read back: ${c.name}`, () => {
    const header = hex(c.info_hex);
    const parsed = parseHeader(header);
    assert.equal(sha(header).toString("hex"), c.header_hash_hex);
    assert.equal(computeBatchId(header, b64(c.enc_b64)), c.batch_id);
    const body = parseSealedCreate(Buffer.from(c.create_body_json));
    assert.deepEqual(body.requests, c.requests.map(({ ciphertext_b64: ciphertext }) => b64(ciphertext)));
    assert.deepEqual(body.seal, parseSealBlock(Buffer.from(c.seal_block_json)));
    assert.deepEqual([body.endpoint, body.model, body.pool, body.seal.count, body.seal.suite, body.seal.keyId,
      body.seal.sealId, body.seal.resultSuite, body.seal.resultPublic], [parsed.endpoint, parsed.model, parsed.pool,
      parsed.count, parsed.suite, parsed.keyId, parsed.sealId, parsed.resultSuite, parsed.resultPublic]);
    assert.deepEqual(body.seal.enc, b64(c.enc_b64));
  });
  // The library seals to X25519, and it seals and opens nothing for X-Wing.
  if (c.recipient.suite !== X25519) continue;
  test(`create body sealed again with its randomness: ${c.name}`, (t) => {
    const { endpoint, model, seal } = parseSealedCreate(Buffer.from(c.create_body_json));
    const { suite, keyId, count, sealId, resultSuite, resultPublic } = seal;
    const { pool } = JSON.parse(c.create_body_json); // as it was sent, without the defaults
    const frame = createFrame({
      suite, keyId, endpoint, model, count, owner: c.owner, sealId, resultSuite, resultPublic, ...(pool ? { pool } : {}),
    });
    assert.equal(frame.header.toString("hex"), c.info_hex);
    t.mock.method(crypto, "randomBytes", (size) => {
      assert.equal(size, 32);
      return hex(c.sender_randomness.ikm_e_hex);
    });
    const sender = beginX25519(b64(c.recipient.public_b64), frame.header);
    const sealed = c.requests.map(({ index, plaintext, aad_hex: aad }) => {
      assert.equal(itemAAD(index).toString("hex"), aad);
      return sender.seal(itemAAD(index), Buffer.from(plaintext));
    });
    assert.deepEqual(frame.fitting(c.requests.map(({ plaintext }) => Buffer.byteLength(plaintext))), c.requests.length);
    const { batchId, body } = frame.encode(sender.enc, sealed);
    assert.deepEqual([batchId, body.toString()], [c.batch_id, c.create_body_json]);
  });
  test(`bodies that must not open: ${c.name}`, () => {
    const opened = (raw, owner) => openCreate(raw, owner, hex(c.recipient.private_hex)).requests;
    assert.deepEqual(opened(c.create_body_json, c.owner).map(String), c.requests.map(({ plaintext }) => plaintext));
    assert.equal(c.bodies_that_must_not_open.length, 12);
    for (const { variant, owner, body_json: raw, expect } of c.bodies_that_must_not_open) {
      assert.deepEqual({ opens: false, first_failing_index: opened(raw, owner).indexOf(null) }, expect, variant);
    }
  });
}
for (const entry of taken("sealing.json", "bodies_that_are_refused")) {
  test(`create body refused: ${entry.variant}`, () => {
    const read = () => parseSealedCreate(Buffer.from(entry.body_json));
    if (entry.expect.refused !== "result_key_unusable") {
      assert.throws(read, { name: "SealedFormatError", reason: entry.expect.refused });
      return;
    }
    const { resultSuite, resultPublic } = read().seal;
    if (resultSuite === XWING) refusedByName(() => checkPublicHalf(resultSuite, resultPublic));
    else assert.throws(() => checkPublicHalf(resultSuite, resultPublic), { reason: "public_key_unusable" });
  });
}

// --- receipts, refusals, validation details -------------------------------------------

const details = vectors("receipt-refusal-detail.json");
const answerCases = new Map(vectors("answers.json").cases.map((c) => [c.name, c]));
const recipientOf = (name) => {
  const { suite, private_hex: raw } = answerCases.get(name).result_key;
  return suite === X25519 ? opensWith(hex(raw)) : null;
};
const createOf = (view) => ({ ...view, count: view.parsed.count, resultSuite: view.parsed.resultSuite });

for (const c of taken("receipt-refusal-detail.json", "cases")) {
  const view = viewOf(c.this_batch);
  const other = viewOf(c.another_batch);
  test(`receipts and refusals: ${c.name}`, () => {
    assert.deepEqual([view.batchId, view.headerHash], [c.this_batch.batch_id, c.this_batch.header_hash_hex]);
    assert.deepEqual([other.batchId, other.headerHash], [c.another_batch.batch_id, c.another_batch.header_hash_hex]);
    assert.equal(receiptMessage(view.batchId, view.headerHash).toString("hex"), c.receipt.message_hex);
    const { receipt_b64: receipt } = c.receipt;
    assert.equal(verifyStoredReceipt(view, receipt), receipt);
    for (const entry of c.receipts_that_must_not_verify) {
      const checked = { ...view, batchId: entry.batch_id, headerHash: entry.header_hash_hex, signingPublic: signing[entry.signing_key] };
      assert.throws(() => verifyStoredReceipt(checked, entry.receipt_b64), { reason: "receipt_signature" }, entry.variant);
    }
    const seal = JSON.parse(c.api_seal_json);
    assert.equal(verifyBatchObject(view, { id: view.batchId, sealed: true, seal }), receipt);
    for (const refusal of c.refusals) {
      assert.equal(refusalMessage(view.batchId, view.headerHash, refusal.reason).toString("hex"), refusal.message_hex);
      assert.equal(b64(refusal.job_file_refusal_b64).toString(), refusal.json);
      assert.equal(verifyStoredRefusal(view, refusal.job_file_refusal_b64).reason, refusal.reason);
    }
    // As a receipt is handed on, and as each part comes inside an answer.
    const { stored_receipt: stored } = c;
    for (const raw of [stored.handed_on_json, stored.handed_on_out_of_order_json]) {
      assert.deepEqual(verifyCreateReply(createOf(view), 200, Buffer.from(raw)), { kind: "receipt", receipt });
    }
    for (const refusal of c.refusals) {
      for (const raw of [refusal.answer_409_json, refusal.answer_409_out_of_order_json]) {
        assert.deepEqual(verifyCreateReply(createOf(view), 409, Buffer.from(raw)),
          { kind: "holder-refusal", reason: refusal.reason, refusal: refusal.job_file_refusal_b64 });
      }
    }
    const outcome = (status, raw) => {
      try {
        verifyCreateReply(createOf(view), status, Buffer.from(raw));
        return { accepted: true };
      } catch (error) {
        if (!(error instanceof SealedFormatError)) throw error;
        return { accepted: false, reason: error.reason };
      }
    };
    for (const entry of c.handed_on_that_must_not_be_accepted) {
      assert.deepEqual(outcome(200, entry.handed_on_json), entry.expect, entry.variant);
    }
    for (const entry of c.answers_with_a_member_given_twice) {
      assert.deepEqual(outcome(entry.answer === "409" ? 409 : 200, entry.json), entry.expect, entry.variant);
    }
    for (const entry of c.refusal_signatures_that_must_not_verify) {
      const checked = { ...view, batchId: entry.batch_id, headerHash: entry.header_hash_hex, signingPublic: signing[entry.signing_key] };
      const raw = JSON.stringify({ batch_id: entry.batch_id, epoch: epochId, reason: entry.reason, sig: entry.sig_b64 });
      assert.throws(() => verifyStoredRefusal(checked, Buffer.from(raw).toString("base64")),
        { reason: "refusal_signature" }, entry.variant);
    }
    for (const entry of c.refusals_that_must_not_be_accepted) {
      const checked = viewOf(c.this_batch, entry.signing_key);
      assert.throws(() => verifyStoredRefusal(checked, Buffer.from(entry.json).toString("base64")),
        { reason: entry.expect.reason }, entry.variant);
    }
  });
  test(`validation detail: ${c.name}`, async () => {
    const { validation_detail: detail } = c;
    const raw = Buffer.from(detail.detail_json);
    const { enc, ciphertext } = JSON.parse(raw);
    for (const answer of [detail.answer_400_json, detail.answer_400_out_of_order_json]) {
      assert.equal(verifyCreateReply(createOf(view), 400, Buffer.from(answer)).kind, "signed-detail");
    }
    assert.equal(createErrorInfo(view.batchId, view.headerHash).toString("hex"), detail.info_hex);
    assert.equal(createErrorMessage(view.batchId, view.headerHash, b64(enc), b64(ciphertext)).toString("hex"),
      detail.signature_message_hex);
    const open = recipientOf(c.name);
    const verified = verifyDetail(createOf(view), raw);
    if (open) {
      const { index, rule, message } = detail;
      assert.deepEqual(await verified.open(open), { index, rule, message });
    }
    for (const entry of detail.details_that_must_not_be_shown) {
      const checked = createOf(entry.checked_by === "this_batch" ? view : other);
      const shown = async () => {
        const held = verifyDetail(checked, Buffer.from(entry.detail_json));
        if (open) return held.open(open);
        throw new SealedFormatError("detail_plaintext"); // what is left needs X-Wing
      };
      await assert.rejects(shown, { reason: entry.expect.reason }, entry.variant);
    }
  });
}
for (const entry of taken("receipt-refusal-detail.json", "detail_plaintexts")) {
  test(`detail plaintext: ${entry.variant}`, () => {
    const read = () => parseDetailPlaintext(b64(entry.plaintext_b64), entry.count);
    if (entry.expect.shown) assert.deepEqual({ shown: true, ...read() }, entry.expect);
    else assert.throws(read, SealedFormatError);
  });
}
const statusOf = { 409: 409, 400: 400, handed_on: 200 };
for (const entry of [...taken("receipt-refusal-detail.json", "answers_as_received"),
  ...taken("receipt-refusal-detail.json", "replies_as_received")]) {
  const { case: name, answer, body_b64: body, expect } = entry;
  test(`answer as received: ${name} ${entry.variant}`, async () => {
    const view = viewOf(details.cases.find((c) => c.name === name).this_batch);
    const read = () => verifyCreateReply(createOf(view), entry.status ?? statusOf[answer], b64(body));
    if (!expect.accepted) {
      assert.throws(read, { reason: expect.reason });
      return;
    }
    const checked = read();
    if (checked.kind === "signed-detail" && recipientOf(name)) assert.ok((await checked.open(recipientOf(name))).rule);
    if (expect.code) assert.deepEqual(checked, { kind: "unsigned", code: expect.code });
  });
}

// --- answers: the four checks -------------------------------------------------------------

const result = (error) => {
  if (!(error instanceof SealedFormatError)) throw error;
  const { check, reason, index } = error;
  return { accepted: false, ...(check === undefined ? {} : { check }), reason, ...(index === null ? {} : { index }) };
};
const readOf = (summary, answers) => finishedRead({
  sealed: true, final: JSON.parse(summary), results: answers.map((raw) => JSON.parse(raw)),
});

for (const c of taken("answers.json", "cases")) {
  const view = viewOf(c, c.signing_key);
  const { suite, seed_hex: seed, private_hex: raw } = c.result_key;
  const open = suite === X25519 ? opensWith(hex(raw)) : null;
  test(`answers: ${c.name}, every message and key schedule`, () => {
    assert.deepEqual([view.batchId, view.headerHash, view.parsed.count, view.epoch],
      [c.batch_id, c.header_hash_hex, c.count, c.epoch]);
    if (open) assert.deepEqual(x25519FromSeed(hex(seed)), hex(raw));
    if (open) assert.deepEqual(x25519Public(hex(raw)), b64(c.result_key.public_b64));
    assert.equal(summaryMessage(view.batchId, Buffer.from(c.summary.json)).toString("hex"), c.summary.signature_message_hex);
    assert.deepEqual(rebuild(JSON.parse(c.summary.json), FINAL_SUMMARY), Buffer.from(c.summary.json));
    for (const { index, run, returned_json: json, info_hex: info, signature_message_hex: message, hpke } of c.answers) {
      const { enc, ciphertext } = JSON.parse(json);
      const place = { batchId: view.batchId, headerHash: view.headerHash, index, count: c.count, run };
      assert.equal(answerInfo(place).toString("hex"), info);
      assert.equal(answerMessage(place, b64(enc), b64(ciphertext)).toString("hex"), message);
      if (!open) continue;
      const schedule = x25519Schedule(hex(hpke.shared_secret_hex), hex(info));
      assert.deepEqual([schedule.key, schedule.baseNonce, schedule.exporter],
        [hpke.key_hex, hpke.base_nonce_hex, hpke.exporter_secret_hex].map(hex));
    }
  });
  const summaries = { summary: c.summary.json, ...c.extra_summaries };
  const answers = { ...Object.fromEntries(c.answers.map((a) => [`answer-${a.index}`, a.returned_json])), ...c.extra_answers };
  for (const entry of c.client_checks) {
    test(`finished job: ${c.name} ${entry.variant}`, async () => {
      const read = readOf(summaries[entry.summary], entry.answers.map((name) => answers[name]));
      let opened;
      try {
        const checked = checkAnswers(read.summary, read.answers, view);
        // Only check 4 needs the result key's suite.
        if (!open) return assert.ok([undefined, 4].includes(entry.expect.check));
        opened = [];
        for (const answer of checked.answers) opened.push(await openAnswer(answer, view, open));
      } catch (error) {
        return assert.deepEqual(result(error), entry.expect);
      }
      assert.deepEqual(entry.expect, { accepted: true });
      return assert.deepEqual(opened.map(String), c.answers.map(({ plaintext }) => plaintext));
    });
  }
  test(`reads of a finished job: ${c.name}`, () => {
    const parse = (json) => finishedRead(readApiAnswer(Buffer.from(json), null, "read answer"));
    const whole = parse(c.read_response_json);
    assert.equal(whole.summary.toString(), c.summary.json);
    assert.deepEqual(whole, readOf(c.summary.json, c.answers.map((a) => a.returned_json)));
    assert.deepEqual(parse(c.read_response_out_of_order_json), whole);
    for (const entry of c.reads_with_a_member_given_twice) {
      const twice = parse(entry.json);
      const read = () => checkAnswers(twice.summary, twice.answers, view);
      if (entry.expect.accepted) read();
      else assert.throws(read, (error) => assert.deepEqual(result(error), entry.expect) === undefined, entry.variant);
    }
  });
}
for (const entry of taken("answers.json", "reads_as_received")) {
  test(`read as received: ${entry.case} ${entry.variant}`, () => {
    const c = answerCases.get(entry.case);
    const read = () => {
      const { summary, answers } = finishedRead(readApiAnswer(b64(entry.body_b64), null, "read answer"));
      return checkAnswers(summary, answers, viewOf(c, c.signing_key));
    };
    if (entry.expect.accepted) assert.equal(read().answers.length, c.count);
    else assert.throws(read, (error) => assert.deepEqual(result(error), entry.expect) === undefined);
  });
}
test("a partial read: one answer that verifies is evidence, one that does not is not", async () => {
  const { partial_read: entry } = vectors("answers.json");
  const c = answerCases.get(entry.case);
  const view = viewOf(c, c.signing_key);
  const [{ index, run, plaintext }] = taken("answers.json", "partial_read.expect.opened");
  const [reported] = taken("answers.json", "partial_read.expect.reported");
  // The answers alone: this library makes no partial read.
  const { results } = JSON.parse(entry.read_json);
  const { answers } = finishedRead({ sealed: true, final: JSON.parse(c.summary.json), results });
  checkSingleAnswer(answers[0], view);
  assert.deepEqual([answers[0].index, answers[0].run], [index, run]);
  assert.equal(String(await openAnswer(answers[0], view, opensWith(hex(c.result_key.private_hex)))), plaintext);
  assert.throws(() => checkSingleAnswer(answers[reported.position], view),
    { check: reported.check, reason: reported.reason, index: reported.index });
});
for (const entry of taken("answers.json", "run_names")) {
  test(`run name: ${entry.variant}`, () => {
    const read = () => checkRun(entry.run, "run", false);
    if (entry.expect.accepted) assert.equal(read(), entry.run);
    else assert.throws(read, { reason: "invalid_value" });
  });
}
test("a summary signed for another header is refused by name", async () => {
  const c = answerCases.get("managed-x25519");
  const { createPrivateKey, sign } = await import("node:crypto");
  const seed = hex(epochs.epoch.result_signing.seed_hex);
  const key = createPrivateKey({ format: "der", type: "pkcs8", key: Buffer.concat([hex("302e020100300506032b657004220420"), seed]) });
  const value = { ...JSON.parse(c.summary.json), header_hash: "00".repeat(32) };
  const unsigned = writeOneSpelling({ ...value, sig: Buffer.alloc(64).toString("base64") }, FINAL_SUMMARY);
  const sig = sign(null, summaryMessage(c.batch_id, unsigned), key).toString("base64");
  assert.throws(() => checkSummary(writeOneSpelling({ ...value, sig }, FINAL_SUMMARY), viewOf(c)),
    { check: 1, reason: "summary_header_hash" });
});

// --- the one spelling ------------------------------------------------------------------------

for (const entry of taken("spelling.json", "objects", (o) => Object.hasOwn(schemas, o.object))) {
  const schema = schemas[entry.object];
  test(`one spelling: ${entry.object}`, () => {
    assert.equal(schema.limit, entry.limit);
    const valid = Buffer.from(entry.valid_json);
    assert.deepEqual(writeOneSpelling(readOneSpelling(valid, schema), schema), valid);
    assert.deepEqual(rebuild(JSON.parse(entry.valid_json), schema), valid);
    for (const variant of entry.invalid) {
      assert.equal(variant.expect, "refused");
      assert.throws(() => readOneSpelling(b64(variant.json_b64), schema), SealedFormatError, variant.variant);
    }
    assert.throws(() => readOneSpelling(Buffer.alloc(schema.limit + 1, 32), schema), { reason: "too_large" });
  });
}

// --- the inventory -----------------------------------------------------------------------------

test("every file, set and case is run or named with its reason", () => {
  assert.deepEqual(vectorFiles(), [...Object.keys(files), ...Object.keys(notRun)].sort());
  const objects = vectors("spelling.json").objects.map((entry) => entry.object);
  assert.deepEqual([...objects].sort(), [...Object.keys(schemas), ...storageOnly].sort());
  const named = new Map([["spelling.json objects", new Set(objects.flatMap((object, place) =>
    storageOnly.includes(object) ? [`${place}:${object}`] : []))]]);
  for (const [name, sets] of Object.entries(files)) {
    assert.deepEqual(Object.keys(vectors(name)).sort(), [...sets].sort(), name);
    for (const [path, ids] of caseSets(vectors(name))) {
      const key = `${name} ${path}`;
      const known = [...(takenCases.get(key) ?? []), ...(named.get(key) ?? [])];
      assert.deepEqual(known.sort(), [...ids].sort(), key);
    }
  }
});
