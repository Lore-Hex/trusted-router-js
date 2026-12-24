// The check of the sealing key on evidence that is given: every rule alone,
// and the final decision to seal.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import test from "node:test";
import {
  authenticatedDocument, checkedKey, checkListClock, checkListStanding, chooseKey, decideThen, documentBinding,
  parseCustodyList, parseEnvelope, parseSealingKeyDocument, verifyToken,
} from "../dist/internal/sealed-evidence.js";
import { SUITE_X25519, SUITE_XWING } from "../dist/internal/sealed-formats.js";
import { NOW } from "./support/sealed-authority.js";
import { digestOf, Holder, IMAGE } from "./support/sealed-evidence.js";
import { hex, vectors } from "./support/sealed-vectors.js";

const holder = new Holder();
const document = holder.document();
const suites = [SUITE_X25519];
const refusal = (step, reason) => (error) => {
  assert.equal(error.name, "SealingKeyError", String(error));
  assert.deepEqual([error.step, error.reason], [step, reason], error.message);
  assert.ok(error.message.startsWith(`sealing key check ${step} refused (${reason}): `), error.message);
  assert.equal(error.cause, undefined);
  return true;
};
const refused = (name, step, reason, run) =>
  test(`step ${step} refuses ${name}`, () => assert.throws(run, refusal(step, reason)));

test("the evidence of these tests passes every step", () => {
  const from = authenticatedDocument(holder.answer(), holder.keySet(), NOW);
  const raw = holder.list();
  const custody = parseCustodyList(raw);
  checkListClock(custody, NOW);
  checkListStanding(custody, NOW - 3500, from.document);
  const chosen = { custody, raw, bundle: Buffer.from("{}"), root: 0, lists: [custody] };
  const key = checkedKey(from, chosen, NOW, suites);
  assert.deepEqual([key.epoch.epochId, key.suite, key.imageDigest], [holder.epochId, SUITE_X25519, IMAGE]);
  assert.deepEqual(key.epoch.resultSigningKey, holder.signing.publicKey);
  assert.deepEqual(key.evidence.custodyList, raw);
  assert.deepEqual(key.evidence.document, document);
  assert.deepEqual(key.freshness.token, { iat: NOW - 60, exp: NOW + 3000, nbf: NOW - 60 });
});

test("the binding is the one of the shared vectors", () => {
  const { valid } = vectors("sealing-document.json");
  assert.equal(documentBinding(Buffer.from(valid.document_json)), valid.binding_hex);
});

// --- step 1 ---

const envelope = (edit) => {
  const value = JSON.parse(holder.answer());
  edit(value);
  return Buffer.from(JSON.stringify(value));
};
for (const [name, reason, raw] of [
  ["an answer over 1 MiB", "invalid_envelope", Buffer.concat([holder.answer(), Buffer.alloc(1024 * 1024, 32)])],
  ["what is not JSON", "invalid_envelope", Buffer.from("no")],
  ["a list", "invalid_envelope", Buffer.from("[]")],
  ["bytes that are not UTF-8", "invalid_envelope", Buffer.from(holder.answer().toString("latin1").replace('"att":"', '"att":"\xff'), "latin1")],
  ["a member given twice", "invalid_envelope", Buffer.from(holder.answer().toString().replace("{", '{"att":"x",'))],
  ["another member", "invalid_envelope", envelope((v) => { v.note = 1; })],
  ["a missing member", "invalid_envelope", envelope((v) => { delete v.att; })],
  ["another kind of attestation", "invalid_att_kind", envelope((v) => { v.att_kind = "other"; })],
  ["an empty attestation", "invalid_envelope", envelope((v) => { v.att = ""; })],
  ["a document that is not base64", "invalid_envelope", envelope((v) => { v.document = "*"; })],
  ["a document in another spelling", "invalid_envelope", envelope((v) => { v.document = "YR=="; })],
]) refused(name, 1, reason, () => parseEnvelope(raw));

// --- step 2 ---

const verified = (options, keySet = holder.keySet(), now = NOW) =>
  verifyToken(holder.att(document, options), keySet, now);
const claim = (edit) => () => verified({ edit });
const other = generateKeyPairSync("rsa", { modulusLength: 2048 });
const small = generateKeyPairSync("rsa", { modulusLength: 1024 });
const parts = holder.att(document).split(".");
// PKCS #1's padding of a hash, which is its own signature when the exponent is 1.
const padded = (data) => {
  const hash = createHash("sha256").update(data).digest("hex");
  return Buffer.from(`0001${"ff".repeat(202)}003031300d060960864801650304020105000420${hash}`, "hex");
};
for (const [name, reason, run] of [
  ["a letter outside ASCII", "invalid_token", () => verifyToken(holder.att(document) + "\u00e9", holder.keySet(), NOW)],
  ["a token over 64 KiB", "token_too_large", () => verifyToken("a".repeat(65_537), holder.keySet(), NOW)],
  ["two segments", "invalid_token", () => verifyToken(parts.slice(0, 2).join("."), holder.keySet(), NOW)],
  ["an empty segment", "invalid_token", () => verifyToken(`${parts[0]}.${parts[1]}.`, holder.keySet(), NOW)],
  ["four segments", "invalid_token", () => verifyToken([...parts, "x"].join("."), holder.keySet(), NOW)],
  ["a header that is not base64url", "invalid_token_header", () => verifyToken(`+${parts.join(".")}`, holder.keySet(), NOW)],
  ["a header that is no object", "invalid_token_header", () => verifyToken(["W10", parts[1], parts[2]].join("."), holder.keySet(), NOW)],
  ["a critical header", "unsupported_critical_header", () => verified({ header: { crit: [] } })],
  ["another algorithm", "invalid_token_alg", () => verified({ header: { alg: "RS384" } })],
  ["no algorithm", "invalid_token_alg", () => verified({ header: { alg: "none" } })],
  ["no key name", "missing_kid", () => verified({ header: { kid: "" } })],
  ["a key that is not in the set", "unknown_kid", () => verified({ header: { kid: "other" } })],
  ["a set without a list", "unknown_kid", () => verified({}, { keys: {} })],
  ["a key without a modulus", "invalid_jwk", () => verified({}, holder.keySet((v) => { delete v.keys[0].n; }))],
  ["a modulus that is not base64url", "invalid_jwk", () => verified({}, holder.keySet((v) => { v.keys[0].n += "="; }))],
  ["a key of 1024 bits", "rsa_key_too_small", () => verified({ key: small.privateKey },
    holder.keySet((v) => { v.keys[0].n = small.publicKey.export({ format: "jwk" }).n; }))],
  ["a key over 16384 bits", "invalid_jwk", () => verified({}, holder.keySet((v) => {
    v.keys[0].n = Buffer.alloc(2049, 255).toString("base64url"); }))],
  ["another key's signature", "invalid_signature", () => verified({ key: other.privateKey })],
  ["a signature that is not base64url", "invalid_signature", () => verifyToken(`${parts.join(".")}=`, holder.keySet(), NOW)],
  ["a key that is not RSA", "invalid_signature", () => verified({}, holder.keySet((v) => { v.keys[0].kty = "EC"; }))],
  ["an exponent of one", "invalid_signature", () => verifyToken(
    `${parts[0]}.${parts[1]}.${padded(`${parts[0]}.${parts[1]}`).toString("base64url")}`,
    holder.keySet((v) => { v.keys[0].e = "AQ"; }), NOW)],
  ["a set with an entry that is no key", "invalid_signature", () => verified({}, holder.keySet((v) => { v.keys.push(1); }))],
  ["claims that are not JSON", "invalid_token_payload", () => verified({ text: "no" })],
  ["a claim given twice", "invalid_token_payload", () => verified({
    text: JSON.stringify(holder.claims(document)).replace("{", '{"iss":"x",') })],
  ["another issuer", "invalid_issuer", claim((v) => { v.iss += "/"; })],
  ["another audience", "invalid_audience", claim((v) => { v.aud = "other"; })],
  ["two audiences", "invalid_audience", claim((v) => { v.aud = [v.aud, v.aud]; })],
  ["an expiry as text", "invalid_token_time", claim((v) => { v.exp = String(v.exp); })],
  ["an expiry spelled as a fraction", "invalid_token_time", () => verified({
    text: JSON.stringify(holder.claims(document)).replace(`"exp":${NOW + 3000}`, `"exp":${NOW + 3000}.0`) })],
  ["no issue time", "invalid_token_time", claim((v) => { delete v.iat; })],
  ["a start that is null", "invalid_token_time", claim((v) => { v.nbf = null; })],
  ["an expiry that has come", "token_expired", claim((v) => { v.exp = NOW; })],
  ["an issue time 61 seconds ahead", "token_from_future", claim((v) => { v.iat = NOW + 61; })],
  ["a token older than two hours", "token_too_old", claim((v) => { v.iat = NOW - 7201; })],
  ["a start 61 seconds ahead", "token_not_yet_valid", claim((v) => { v.nbf = NOW + 61; })],
  ["two nonces", "invalid_nonce", claim((v) => { v.eat_nonce = [v.eat_nonce, v.eat_nonce]; })],
  ["a nonce in upper case", "invalid_nonce", claim((v) => { v.eat_nonce = v.eat_nonce.toUpperCase(); })],
  ["another software", "invalid_swname", claim((v) => { v.swname = "GCE"; })],
  ["a workload with debugging", "debug_enabled", claim((v) => { v.dbgstat = "enabled"; })],
  ["no submods", "invalid_submods", claim((v) => { v.submods = []; })],
  ["an image that is not stable", "missing_stable_attribute", claim((v) => { v.submods.confidential_space.support_attributes = ["USABLE"]; })],
  ["attributes that are text", "missing_stable_attribute", claim((v) => { v.submods.confidential_space.support_attributes = "STABLE"; })],
  ["other hardware", "invalid_hardware", claim((v) => { v.hwmodel = "GCP_SHIELDED_VM"; })],
  ["another project", "invalid_project_number", claim((v) => { v.submods.gce.project_number = "1"; })],
  ["the project as a number", "invalid_project_number", claim((v) => { v.submods.gce.project_number = 44325983244; })],
  ["another service account", "invalid_service_account", claim((v) => { v.google_service_accounts = ["other"]; })],
  ["an image digest in upper case", "invalid_image_digest", claim((v) => { v.submods.container.image_digest = IMAGE.toUpperCase(); })],
  ["no instance id", "missing_vm_identity", claim((v) => { delete v.submods.gce.instance_id; })],
  ["an empty zone", "missing_vm_identity", claim((v) => { v.submods.gce.zone = ""; })],
]) refused(name, 2, reason, run);

test("a token may give its audience and its nonce as a list of one, no start and no zone", () => {
  const claims = verified({ edit(v) {
    v.aud = [v.aud]; v.eat_nonce = [v.eat_nonce]; delete v.nbf; delete v.submods.gce.zone; v.other = 1.5;
  } });
  assert.deepEqual([claims.nbf, claims.nonce, claims.imageDigest], [null, documentBinding(document), IMAGE]);
  for (const edit of [(v) => { v.exp = NOW + 1; }, (v) => { v.iat = NOW + 60; }, (v) => { v.iat = NOW - 7200; },
    (v) => { v.nbf = NOW + 60; }]) verified({ edit });
});

// --- step 3 ---

refused("a token over other bytes", 3, "document_binding_mismatch", () => authenticatedDocument(
  holder.answer({ document: holder.document((v) => { v.as_of -= 1; }), att: holder.att(document) }), holder.keySet(), NOW));
const edited = (edit) => () => parseSealingKeyDocument(holder.document(edit));
const epoch = (edit) => edited((v) => { edit(v.epochs[0]); });
const spelled = (from, to) => () => parseSealingKeyDocument(Buffer.from(document.toString().replace(from, to)));
for (const [name, run] of [
  ["what is not JSON", () => parseSealingKeyDocument(Buffer.from("no"))],
  ["a member given twice, deep inside", spelled('"alg":"Ed25519"', '"alg":"Ed25519","alg":"Ed25519"')],
  ["another version", edited((v) => { v.v = 2; })],
  ["a version spelled as a fraction", spelled('"v":1', '"v":1.0')],
  ["no list", edited((v) => { v.custody_list = []; })],
  ["a list hash in upper case", edited((v) => { v.custody_list.sha256 = "A".repeat(64); })],
  ["no list time", edited((v) => { delete v.custody_list.issued_at; })],
  ["no time of its own", edited((v) => { v.as_of = -1; })],
  ["epochs that are no list", edited((v) => { v.epochs = {}; })],
  ["an epoch that is no object", edited((v) => { v.epochs.push(1); })],
  ["two preferred epochs", edited((v) => { v.epochs.push({ ...v.epochs[0], epoch_id: "0".repeat(32) }); })],
  ["an epoch named twice", edited((v) => { v.epochs.push({ ...v.epochs[0], preferred: false }); })],
  ["an epoch id of another form", epoch((v) => { v.epoch_id = "x"; })],
  ["a time over 2^53", spelled(`"seal_not_after":${NOW + 86_400}`, '"seal_not_after":9007199254740993')],
  ["times out of order", epoch((v) => { v.seal_not_after = v.created_at; })],
  ["an end before the seal window's", epoch((v) => { v.open_not_after = v.seal_not_after; })],
  ["no keys", epoch((v) => { v.keys = []; })],
  ["a key that is no object", epoch((v) => { v.keys.push("x"); })],
  ["a key id of another form", epoch((v) => { v.keys[0].key_id = v.keys[0].key_id.toUpperCase().replace(/^/, "A").slice(0, 32); })],
  ["a key without a suite", epoch((v) => { v.keys[0].suite = ""; })],
  ["a public key that is not base64", epoch((v) => { v.keys[0].public_key = "*"; })],
  ["a preference that is not true or false", epoch((v) => { v.preferred = "yes"; })],
  ["no rule", epoch((v) => { delete v.rule; })],
  ["a genesis digest of another form", epoch((v) => { v.genesis_digest = "x"; })],
  ["no genesis list time", epoch((v) => { delete v.genesis_list_issued_at; })],
  ["another kind of signing key", epoch((v) => { v.result_signing_key.alg = "ES256"; })],
  ["a short signing key", epoch((v) => { v.result_signing_key.public_key = "AAAA"; })],
]) refused(`a document with ${name}`, 3, "invalid_document", run);

test("members that a document's reader does not know are ignored", () => {
  const read = parseSealingKeyDocument(holder.document((v) => {
    v.note = 1.5; v.epochs[0].note = [1e3]; delete v.epochs[0].preferred;
  }));
  assert.equal(read.epochs[0].preferred, false);
});

// --- step 4, the list itself ---

const list = (edit) => () => parseCustodyList(holder.list(edit));
for (const [name, run] of [
  ["over 16 KiB", () => parseCustodyList(Buffer.concat([holder.list(), Buffer.alloc(16 * 1024, 32)]))],
  ["with another member", list((v) => { v.note = 1; })],
  ["without a member", list((v) => { delete v.plane; })],
  ["of another schema", list((v) => { v.schema = "tr.stage-d-accepted/1"; })],
  ["of another plane", list((v) => { v.plane = "aws"; })],
  ["with a time as text", list((v) => { v.issued_at = String(v.issued_at); })],
  ["that ends when it starts", list((v) => { v.expires_at = v.issued_at; })],
  ["that lasts over 15 days", list((v) => { v.expires_at = v.issued_at + 15 * 86_400 + 1; })],
  ["without digests", list((v) => { v.image_digests = []; })],
  ["with 65 digests", list((v) => { v.image_digests = Array.from({ length: 65 }, (_, i) => digestOf(String(i))).sort(); })],
  ["with something that is no digest", list((v) => { v.image_digests = ["x"]; })],
  ["with digests out of order", list((v) => { v.image_digests.reverse(); })],
  ["with a digest twice", list((v) => { v.image_digests = [IMAGE, IMAGE]; })],
]) refused(`a list ${name}`, 4, "invalid_custody_list", run);

test("a list of 64 digests that lasts 15 days is taken", () => {
  assert.equal(list((v) => {
    v.expires_at = v.issued_at + 15 * 86_400;
    v.image_digests = Array.from({ length: 64 }, (_, i) => digestOf(String(i))).sort();
  })().imageDigests.length, 64);
});

const custody = parseCustodyList(holder.list());
const parsed = parseSealingKeyDocument(document);
const clock = (changes) => () => checkListClock({ ...custody, ...changes }, NOW);
const standing = (changes, logTime = NOW) => () => checkListStanding({ ...custody, ...changes }, logTime, parsed);
refused("an expired list", 4, "custody_list_expired", clock({ expiresAt: NOW }));
refused("a list 301 seconds ahead of the clock", 4, "custody_list_future_clock", clock({ issuedAt: NOW + 301 }));
refused("a list 301 seconds ahead of its log time", 4, "custody_list_future_log_time",
  standing({}, custody.issuedAt - 301));
refused("a list older than the document's", 4, "custody_list_older_than_document", standing({ issuedAt: custody.issuedAt - 1 }));
refused("other bytes at the document's time", 4, "custody_list_hash_mismatch", standing({ sha256: "0".repeat(64) }));
test("a list's times at their limits", () => {
  clock({ expiresAt: NOW + 1 })();
  clock({ issuedAt: NOW + 300 })();
  standing({}, custody.issuedAt - 300)();
  standing({ issuedAt: custody.issuedAt + 1, sha256: "0".repeat(64) })();
});

// --- steps 5 and 6 ---

const chosenWith = (changes = {}) => ({ custody: { ...custody, ...changes }, raw: holder.list(), bundle: Buffer.from("{}"), root: 0, lists: [] });
const from = authenticatedDocument(holder.answer(), holder.keySet(), NOW);
refused("an image that is not on the list", 5, "image_digest_not_in_custody_list",
  () => checkedKey(from, chosenWith({ imageDigests: [digestOf("another image")] }), NOW, suites));
const choose = (edit, wanted = suites) => () => chooseKey(parseSealingKeyDocument(holder.document(edit)), NOW, wanted);
refused("a document without a preferred epoch", 6, "no_preferred_epoch", choose((v) => { v.epochs[0].preferred = false; }));
refused("a seal window that ends in a minute", 6, "seal_window", choose((v) => { v.epochs[0].seal_not_after = NOW + 60; }));
refused("an epoch without a suite of this client", 6, "no_usable_suite", choose(() => {}, [SUITE_XWING]));
refused("a key that its id does not name", 3, "invalid_document", choose((v) => { v.epochs[0].keys[0].key_id = "0".repeat(32); }));
refused("a key of another length", 3, "invalid_document", choose((v) => { v.epochs[0].keys[0].public_key = "AAAA"; }));
test("the first suite that the client names is used, up to a minute before the window ends", () => {
  const { key } = choose((v) => {
    v.epochs[0].seal_not_after = NOW + 61;
    v.epochs[0].keys.unshift({ key_id: "0".repeat(32), suite: "of a later version", public_key: "AAAA" });
  }, [SUITE_XWING, SUITE_X25519])();
  assert.equal(key.suite, SUITE_X25519);
});

// --- the final decision ---

/** A checker that knows one list, as sealed-custody.ts keeps it. */
const holding = (known) => ({
  known, remembered: [], held: 0,
  deciding(key, run) {
    this.held += 1;
    return run((next) => {
      this.remembered.push(next);
      if (next === null && this.known !== key.freshness.list) throw Object.assign(new Error("superseded"), { reason: "superseded" });
    });
  },
});
const keyOf = (changes = {}, epochChanges = {}) => {
  const key = checkedKey(from, chosenWith(), NOW, suites);
  return { ...key, epoch: { ...key.epoch, ...epochChanges }, freshness: { ...key.freshness, ...changes } };
};
const decide = (key, times, then = () => "made") => {
  const checker = holding(key.freshness.list);
  const readings = [...times];
  let made = 0;
  try {
    return { checker, result: decideThen(checker, key, () => readings.shift(), () => { made++; return then(); }), made, left: readings.length };
  } catch (error) {
    return { checker, error, made, left: readings.length };
  }
};

test("the decision reads the clock twice, with the encapsulation between them", () => {
  const { result, made, left, checker } = decide(keyOf(), [NOW + 0.9, NOW + 1.9, NOW + 9]);
  assert.deepEqual([result, made, left, checker.held], ["made", 1, 1, 1]);
  assert.deepEqual(checker.remembered, [null, null]);
});
for (const [name, step, reason, key, late] of [
  ["the token expires", 2, "token_expired", keyOf(), NOW + 3000],
  ["the token grows too old", 2, "token_too_old", keyOf({ token: { iat: NOW, exp: NOW + 9000, nbf: null } }), NOW + 7201],
  ["the clock goes back before the token", 2, "token_from_future", keyOf(), NOW - 121],
  ["the token has not started", 2, "token_not_yet_valid", keyOf({ token: { iat: NOW - 200, exp: NOW + 9000, nbf: NOW } }), NOW - 61],
  ["the list expires", 4, "custody_list_expired", keyOf({ list: { ...custody, expiresAt: NOW + 100 } }), NOW + 100],
  ["the clock goes back before the list", 4, "custody_list_future_clock",
    keyOf({ list: { ...custody, issuedAt: NOW }, token: { iat: NOW - 600, exp: NOW + 9000, nbf: null } }), NOW - 301],
  ["the seal window closes", 6, "seal_window", keyOf({}, { sealNotAfter: NOW + 100 }), NOW + 40],
]) {
  test(`the decision is refused when ${name}, before the encapsulation or during it`, () => {
    const before = decide(key, [late, late]);
    refusal(step, reason)(before.error);
    assert.equal(before.made, 0);
    const during = decide(key, [NOW, late]);
    refusal(step, reason)(during.error);
    assert.equal(during.made, 1);
  });
}
test("the decision chooses the newest list again", () => {
  const newer = { ...custody, issuedAt: NOW + 301, sha256: "1".repeat(64) };
  const key = keyOf({ lists: [custody, newer] });
  assert.equal(decide(key, [NOW, NOW]).result, "made");
  const later = decide(key, [NOW + 1]);
  refusal(4, "custody_list_newer")(later.error);
  assert.deepEqual([later.checker.remembered, later.made], [[newer], 0]);
  const between = decide(key, [NOW, NOW + 1]);
  refusal(4, "custody_list_newer")(between.error);
  // A newer list that has expired is not chosen, and neither is an older one.
  const past = { ...newer, issuedAt: NOW - 10, expiresAt: NOW };
  const older = { ...newer, issuedAt: custody.issuedAt - 1 };
  assert.equal(decide(keyOf({ lists: [past, older] }), [NOW, NOW]).result, "made");
  const same = decide(keyOf({ lists: [{ ...custody, sha256: "2".repeat(64) }] }), [NOW]);
  refusal(4, "custody_list_conflict")(same.error);
});
test("the decision asks whether the list is still the newest known one, both times", () => {
  const key = keyOf();
  const checker = holding(custody);
  assert.throws(() => decideThen(checker, key, () => NOW, () => 1), { reason: "superseded" });
  const second = holding(key.freshness.list);
  assert.throws(() => decideThen(second, key, () => NOW, () => { second.known = null; }), { reason: "superseded" });
});
test("what the encapsulation throws goes on as it is", () => {
  assert.equal(decide(keyOf(), [NOW, NOW], () => { throw new RangeError("no"); }).error.name, "RangeError");
});

test("the shared vectors' document, token and policy are the ones compiled in", () => {
  const { valid, now, jwks_json: keySet, policy } = vectors("sealing-document.json");
  const checked = authenticatedDocument(Buffer.from(valid.answer_json), JSON.parse(keySet), now);
  assert.equal(checked.claims.nonce, hex(valid.binding_hex).toString("hex"));
  for (const [member, reason, name] of [["issuer", "invalid_issuer", "iss"], ["audience", "invalid_audience", "aud"]]) {
    assert.equal(holder.claims(document)[name], policy[member]);
    assert.throws(claim((v) => { v[name] = "other"; }), { reason });
  }
  assert.equal(holder.claims(document).submods.gce.project_number, policy.project_number);
  assert.deepEqual(holder.claims(document).google_service_accounts, [policy.service_account]);
});
