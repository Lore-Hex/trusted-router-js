// The custody list: its bundle's form, what the Sigstore packages must verify,
// the choice between the two hosts' lists, and the history of accepted ones.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { CustodyVerifier, HOSTS, ISSUER, loadSigstore, readBase64, SIGNER } from "../dist/internal/sealed-custody.js";
import { SUITE_X25519 } from "../dist/internal/sealed-formats.js";
import { Authority, installed, needsSigstore, NOW, standIn, verifierOf } from "./support/sealed-authority.js";
import { digestOf, Holder } from "./support/sealed-evidence.js";
import { taken, vectors } from "./support/sealed-vectors.js";

const authority = new Authority();
const holder = new Holder();
const list = holder.list();
const spell = (bundle) => Buffer.from(JSON.stringify(bundle));
const pairOf = (raw, options, edit = () => {}, by = authority) => {
  const bundle = by.bundle(raw, options);
  edit(bundle, bundle.verificationMaterial.tlogEntries[0]);
  return { raw, bundle: spell(bundle) };
};
const packages = () => new CustodyVerifier(installed.sigstore, verifierOf(authority.trustedRoot()), false);
const simple = (packaged = false) => new CustodyVerifier(standIn, standIn.verifierFor(authority), packaged);
const check = (verifier, pairs, { now = NOW, answer = holder.answer(), keySet = holder.keySet() } = {}) =>
  verifier.check(answer, keySet, now, [SUITE_X25519], pairs);
const refusal = (step, reason, text = /^/) => (error) => {
  assert.deepEqual([error.name, error.step, error.reason], ["SealingKeyError", step, reason], String(error));
  assert.match(error.message, text);
  assert.equal(error.cause, undefined);
  return true;
};
const refused = (step, reason, run, text) => assert.throws(run, refusal(step, reason, text));
// The digest beside the signature is a hint: a bundle may leave it out.
const noDigest = (bundle) => { delete bundle.messageSignature.messageDigest; };
const nullDigest = (bundle) => { bundle.messageSignature.messageDigest = null; };
const digestFor = (raw) => (bundle) => {
  bundle.messageSignature.messageDigest.digest = createHash("sha256").update(raw).digest("base64");
};
const lineFeed = (bundle) => { bundle.messageSignature.messageDigest.digest += "\n"; };
/** One list, its digest in many spellings, and the bytes that Python reads in each. `source` says how they were made. */
const spelled = JSON.parse(readFileSync(new URL("fixtures/digest-spellings.json", import.meta.url)));
/** The list's own digest, in ways that a decoder may let pass, and that the Python client does not take. */
const otherSpellings = [
  ["whose digest is spelled without its padding", (digest) => { digest.digest = digest.digest.replace(/=+$/, ""); }],
  ["whose digest is a list of one", (digest) => { digest.digest = [digest.digest]; }],
  ["with another member in its digest", (digest) => { digest.unit = 1; }],
].map(([name, edit]) => [name, {}, ({ messageSignature: { messageDigest } }) => { edit(messageDigest); }]);

test("the signer, its issuer and the two hosts are compiled in", () => {
  const { policy } = vectors("sealing-document.json");
  assert.deepEqual([SIGNER, ISSUER], [policy.custody_signer_identity, policy.custody_signer_issuer]);
  assert.deepEqual(HOSTS, ["https://trust.trustedrouter.com", "https://trust.quill.lorehex.co"]);
});

// --- the form of a bundle ---

const formCases = [
  ["over 64 KiB", (bundle) => { bundle.messageSignature.signature = "A".repeat(65_536); }],
  ["of another version", (bundle) => { bundle.mediaType = "application/vnd.dev.sigstore.bundle+json;version=0.2"; }],
  ["with another member", (bundle) => { bundle.note = 1; }],
  ["without a signature", (bundle) => { delete bundle.messageSignature; }],
  ["with an envelope in place of a signature", (bundle) => { bundle.dsseEnvelope = {}; delete bundle.messageSignature; }],
  ["with a signature that is a list", (bundle) => { bundle.messageSignature = []; }],
  ["with another member in its signature", (bundle) => { bundle.messageSignature.note = 1; }],
  ["with another digest", (bundle) => { bundle.messageSignature.messageDigest.algorithm = "SHA2_512"; }],
  ["with a digest of no algorithm", (bundle) => { delete bundle.messageSignature.messageDigest.algorithm; }],
  ["with a digest that is text", (bundle) => { bundle.messageSignature.messageDigest = "x"; }],
  ["without material", (bundle) => { bundle.verificationMaterial = null; }],
  ["with a public key", (bundle) => { bundle.verificationMaterial.publicKey = {}; }],
  ["without its certificate", (bundle) => { delete bundle.verificationMaterial.certificate; }],
  ["with a chain of certificates", ({ verificationMaterial: material }) => {
    material.x509CertificateChain = { certificates: [material.certificate] };
    delete material.certificate;
  }],
  ["without log entries", (bundle) => { delete bundle.verificationMaterial.tlogEntries; }],
  ["with two log entries", ({ verificationMaterial: { tlogEntries } }) => { tlogEntries.push(tlogEntries[0]); }],
  ["with a log entry that is no object", (bundle) => { bundle.verificationMaterial.tlogEntries = ["x"]; }],
  ["without the log's promise", (_, entry) => { delete entry.inclusionPromise; }],
  ["with a promise that is text", (_, entry) => { entry.inclusionPromise = "x"; }],
  ["without a log time", (_, entry) => { delete entry.integratedTime; }],
  ...["0", "-1", "01", "1e9", "", "9007199254740993", 0, -1, 9_007_199_254_740_994, true].map((at) =>
    [`with the log time ${JSON.stringify(at)}`, (_, entry) => { entry.integratedTime = at; }]),
];
for (const [name, edit] of formCases) {
  test(`a bundle ${name} is refused by its form`, () => {
    refused(4, "invalid_custody_bundle", () => check(simple(), [pairOf(list, {}, edit), null]));
  });
}
test("a bundle that is no strict JSON is refused by its form", () => {
  const { bundle } = pairOf(list);
  const text = bundle.toString();
  for (const changed of ["", "[]", text.slice(1), text.replace("{", '{"mediaType":"x",'),
    text.replace(`"integratedTime":"${NOW}"`, `"integratedTime":${NOW}.0`)]) {
    refused(4, "invalid_custody_bundle", () => check(simple(), [{ raw: list, bundle: Buffer.from(changed) }, null]));
  }
});
test("a list of no bytes, or of over 16 KiB, is refused before its signature", () => {
  for (const raw of [Buffer.alloc(0), Buffer.concat([list, Buffer.alloc(16 * 1024, 32)])]) {
    refused(4, "invalid_custody_list", () => check(simple(), [{ raw, bundle: Buffer.from("no bundle") }, null]),
      /the list must fit in 16 KiB/);
  }
});

// --- the signature, by the packages ---

test("a signed list verifies, and its exact bytes are the evidence", needsSigstore, () => {
  for (const edit of [undefined, noDigest, nullDigest, (_, entry) => { entry.integratedTime = NOW; },
    (bundle) => { bundle.verificationMaterial.timestampVerificationData = {}; }]) {
    const pair = pairOf(list, {}, edit);
    const key = check(packages(), [null, pair]);
    assert.deepEqual([key.evidence.custodyList, key.evidence.custodyBundle], [pair.raw, pair.bundle]);
    assert.equal(key.freshness.list.sha256, createHash("sha256").update(list).digest("hex"));
  }
});

const other = new Authority();
const otherBytes = Buffer.concat([list, Buffer.from(" ")]);
const flip = (text) => (text[5] === "A" ? "B" : "A").padStart(6, text.slice(0, 5)) + text.slice(6);
const signatureCases = [
  ["over other bytes", { brokenSignature: true }],
  ["whose certificate the certificate log did not sign", { brokenTimestamp: true }],
  ["whose certificate has no timestamp of that log", { withTimestamp: false }],
  ["whose certificate had ended at the log time", { signedAt: NOW - 1000 }],
  ["of another workflow", { identity: SIGNER.replace("custody-list-gcp", "another") }],
  ["of a name that the signer's name matches as a pattern", { identity: SIGNER.replace("github.com", "githubxcom") }],
  ["of a name that starts with the signer's", { identity: SIGNER + "-2" }],
  ["of another issuer", { issuer: ISSUER + "/" }],
  ["of another authority", {}, undefined, other],
  ["whose log entry records another certificate", { recorded: authority.root }],
  ["with another log time than the log signed", {}, (_, entry) => { entry.integratedTime = String(NOW + 1); }],
  ["with a changed promise", {}, (_, { inclusionPromise: promise }) => {
    promise.signedEntryTimestamp = flip(promise.signedEntryTimestamp);
  }],
  ["without a proof of inclusion", {}, (_, entry) => { delete entry.inclusionProof; }],
  ["with a changed checkpoint", {}, (_, { inclusionProof: { checkpoint } }) => {
    checkpoint.envelope = checkpoint.envelope.replace("\n1\n", "\n2\n");
  }],
  ["with the digest of other bytes", {}, digestFor(otherBytes)],
  ["with an empty digest", {}, (bundle) => { bundle.messageSignature.messageDigest.digest = ""; }],
  ["with a digest that has no value", {}, (bundle) => { delete bundle.messageSignature.messageDigest.digest; }],
  ...otherSpellings,
  ["whose digest and log entry are of other bytes", { logged: otherBytes }, digestFor(otherBytes)],
  ["without a digest, over other bytes", { brokenSignature: true }, noDigest],
  ["without a digest, whose log entry is of other bytes", { logged: otherBytes }, noDigest],
];
for (const [name, options, edit, by] of signatureCases) {
  test(`a bundle ${name} does not verify`, needsSigstore, () => {
    refused(4, "custody_signature_invalid", () => check(packages(), [pairOf(list, options, edit, by), null]),
      /: the signed list could not be verified$/);
  });
}
test("a bundle verifies for its own list only, and a root needs both logs", needsSigstore, () => {
  refused(4, "custody_signature_invalid",
    () => check(packages(), [{ raw: Buffer.concat([list, Buffer.from(" ")]), bundle: pairOf(list).bundle }, null]));
  for (const log of ["tlogs", "ctlogs", "certificateAuthorities"]) {
    const verifier = verifierOf({ ...authority.trustedRoot(), [log]: other.trustedRoot()[log] });
    refused(4, "custody_signature_invalid",
      () => check(new CustodyVerifier(installed.sigstore, verifier, false), [pairOf(list), null]));
  }
});
test("the package alone does not compare the log entry's certificate, nor the digest with the list's", needsSigstore, () => {
  const { sigstore } = installed;
  for (const [options, edit] of [[{ recorded: authority.root }, () => {}], [{ logged: otherBytes }, digestFor(otherBytes)]]) {
    const bundle = authority.bundle(list, options);
    edit(bundle);
    const entity = sigstore.toSignedEntity(sigstore.bundleFromJSON(bundle), list);
    assert.equal(verifierOf(authority.trustedRoot()).verify(entity).identity.subjectAlternativeName, SIGNER);
  }
});

for (const vector of taken("sealing-document.json", "cases")) {
  test(`shared key check: ${vector.variant}`, needsSigstore, () => {
    const file = vectors("sealing-document.json");
    const { answer_json: answer, custody_list_json: raw, custody_bundle_json: bundle } = { ...file.valid, ...vector };
    const verifier = new CustodyVerifier(installed.sigstore, verifierOf(JSON.parse(file.trusted_root_json)), false);
    const run = () => check(verifier, [{ raw: Buffer.from(raw), bundle: Buffer.from(bundle) }, null],
      { now: file.now, answer: Buffer.from(answer), keySet: JSON.parse(file.jwks_json) });
    const { accepted, check: step, rule, reason, ...expected } = vector.expect;
    if (!accepted) {
      // Python's names for the same refusals.
      const named = rule === "answer_members" ? "invalid_envelope" : rule === "bundle_form" ? "invalid_custody_bundle"
        : rule.startsWith("bundle_") ? "custody_signature_invalid" : rule === "list_form" ? "invalid_custody_list"
          : rule === "seal_window_margin" ? "seal_window" : reason;
      refused(step, named, run);
      return;
    }
    const key = run();
    assert.deepEqual({
      epoch_id: key.epoch.epochId, image_digest: key.imageDigest, list_issued_at: key.freshness.list.issuedAt,
      integrated_time: Number(JSON.parse(bundle).verificationMaterial.tlogEntries[0].integratedTime),
    }, expected);
  });
}

test("a real public bundle verifies under the packaged root, and is no custody list", needsSigstore, () => {
  const file = (name) => readFileSync(new URL(`fixtures/signed-release/${name}`, import.meta.url));
  const [raw, bundle] = [file("accepted-images.json"), file("accepted-images.json.bundle")];
  const { files } = JSON.parse(file("source.json"));
  for (const [name, digest] of Object.entries(files)) {
    assert.equal(createHash("sha256").update(file(name)).digest("hex"), digest);
  }
  const { sigstore } = installed;
  const root = sigstore.packagedRoot();
  const { identity } = root.verify(sigstore.toSignedEntity(sigstore.bundleFromJSON(JSON.parse(bundle)), raw));
  assert.equal(identity.extensions.issuer, ISSUER);
  assert.match(identity.subjectAlternativeName, /^https:\/\/github\.com\/Lore-Hex\/quill-cloud-proxy\/\.github\/workflows\//);
  assert.notEqual(identity.subjectAlternativeName, SIGNER);
  refused(4, "custody_signature_invalid", () => check(new CustodyVerifier(sigstore, root, true), [{ raw, bundle }, null]),
    /verified\. The Sigstore root could not be updated: the packaged Sigstore root may be outdated$/);
});

// --- the digest beside the signature ---

test("a digest's text is read as Python reads it", () => {
  for (const { name, digest, bytes } of spelled.cases) assert.equal(readBase64(digest)?.toString("hex") ?? null, bytes, name);
});

// --- the choice between the lists ---

const listAt = (seconds, edit = () => {}) => holder.list((value) => { value.issued_at += seconds; edit(value); });

test("the newest list that passes is used, whichever host has it", () => {
  const [older, newer] = [pairOf(list), pairOf(listAt(100))];
  for (const pairs of [[older, newer], [newer, older], [null, newer], [newer, null], [newer, newer]]) {
    assert.deepEqual(check(simple(), pairs).evidence.custodyList, newer.raw);
  }
  const bad = pairOf(listAt(200), { identity: "https://test.invalid" });
  for (const pairs of [[bad, newer], [newer, bad]]) {
    const { evidence, freshness } = check(simple(), pairs);
    assert.deepEqual([evidence.custodyList, freshness.lists.length], [newer.raw, 1]);
  }
});
for (const [name, options, verifier] of [["the packages", needsSigstore, packages], ["a stand-in for them", {}, simple]]) {
  test(`the newest list is used though a digest is left out or ends with a line feed, with ${name}`, options, () => {
    for (const edit of [noDigest, nullDigest, lineFeed]) {
      for (const [older, newer] of [
        [pairOf(list), pairOf(listAt(100), {}, edit)], [pairOf(list, {}, edit), pairOf(listAt(100))],
        [pairOf(list, {}, edit), pairOf(listAt(100), {}, edit)],
      ]) {
        for (const pairs of [[older, newer], [newer, older]]) {
          const { evidence, freshness } = check(verifier(), pairs);
          // The evidence is the bundle as the host gave it.
          assert.deepEqual([evidence.custodyList, evidence.custodyBundle], [newer.raw, newer.bundle]);
          assert.equal(freshness.lists.length, 2);
        }
      }
      // The older list still has the image. The newer one decides.
      const removed = pairOf(listAt(100, (value) => { value.image_digests = [digestOf("another image")]; }), {}, edit);
      for (const pairs of [[pairOf(list), removed], [removed, pairOf(list)]]) {
        refused(5, "image_digest_not_in_custody_list", () => check(verifier(), pairs));
      }
    }
  });
  test(`a list whose bundle names another digest is passed over, with ${name}`, options, () => {
    const [older, newer] = [pairOf(list), pairOf(listAt(100), {}, digestFor(list))];
    for (const pairs of [[older, newer], [newer, older]]) {
      const { evidence, freshness } = check(verifier(), pairs);
      assert.deepEqual([evidence.custodyList, freshness.lists.length], [list, 1]);
    }
    refused(4, "custody_signature_invalid", () => check(verifier(), [newer, null]));
  });
  test(`a list counts, or is passed over, as Python reads the digest of its bundle, with ${name}`, options, () => {
    const raw = Buffer.from(spelled.list);
    const own = createHash("sha256").update(raw).digest("hex");
    for (const { name: spelling, digest, bytes } of spelled.cases) {
      const [older, newer] = [pairOf(list), pairOf(raw, {}, (bundle) => { bundle.messageSignature.messageDigest.digest = digest; })];
      const expected = bytes === own ? [raw, 2] : [list, 1];
      for (const pairs of [[older, newer], [newer, older]]) {
        const { evidence, freshness } = check(verifier(), pairs);
        assert.deepEqual([evidence.custodyList, freshness.lists.length], expected, spelling);
      }
      if (bytes === own) assert.deepEqual(check(verifier(), [newer, null]).evidence.custodyBundle, newer.bundle, spelling);
      else refused(4, "custody_signature_invalid", () => check(verifier(), [newer, null]));
    }
  });
  test(`a list whose bundle spells its digest in another way is passed over, with ${name}`, options, () => {
    for (const [, given, edit] of otherSpellings) {
      const newer = pairOf(listAt(100), given, edit);
      assert.deepEqual(check(verifier(), [newer, pairOf(list)]).evidence.custodyList, list);
      refused(4, "custody_signature_invalid", () => check(verifier(), [newer, null]));
    }
  });
}
test("two lists of one time that differ are refused, whatever comes with them", () => {
  const pairs = [pairOf(list), pairOf(Buffer.concat([list, Buffer.from(" ")]))];
  // The document names the first one's bytes, so both must be newer to stand.
  refused(4, "custody_list_hash_mismatch", () => check(simple(), [null, pairs[1]]));
  const newer = [pairOf(listAt(100)), pairOf(Buffer.concat([listAt(100), Buffer.from(" ")]))];
  refused(4, "custody_list_conflict", () => check(simple(), newer));
});
test("without a usable list the last host's refusal is given", () => {
  refused(4, "custody_list_unavailable", () => check(simple(), [null, null]), /neither trust host returned a pair$/);
  const [expired, unsigned] = [pairOf(listAt(1, (value) => { value.expires_at = NOW; })), pairOf(list, { issuer: "x" })];
  refused(4, "custody_list_expired", () => check(simple(), [unsigned, expired]), /has expired$/);
  refused(4, "custody_signature_invalid", () => check(simple(), [expired, unsigned]), /could not be verified$/);
});
test("a refusal names the root that is a fallback when a signature did not verify", () => {
  const [expired, unsigned] = [pairOf(listAt(1, (value) => { value.expires_at = NOW; })), pairOf(list, { issuer: "x" })];
  const packaged = / The Sigstore root could not be updated: the packaged Sigstore root may be outdated$/;
  refused(4, "custody_signature_invalid", () => check(simple(true), [unsigned, null]), packaged);
  refused(4, "custody_list_expired", () => check(simple(true), [unsigned, expired]), packaged);
  refused(4, "custody_list_expired", () => check(simple(true), [expired, null]), /has expired$/);
  const verifier = simple(true);
  verifier.use(standIn.verifierFor(authority));
  refused(4, "custody_signature_invalid", () => check(verifier, [unsigned, null]), /could not be verified$/);
  verifier.updateFailed();
  refused(4, "custody_signature_invalid", () => check(verifier, [unsigned, null]),
    /\. The Sigstore root could not be updated: the root in use may be outdated$/);
});
test("the client's time must be whole seconds", () => {
  for (const now of [NOW + 0.5, -1, Number.NaN, 2 ** 60]) {
    refused(4, "invalid_clock", () => check(simple(), [pairOf(list), null], { now }));
  }
});

// --- the history ---

test("an older list is refused after a newer one, and so are other bytes of its time", () => {
  const verifier = simple();
  const [older, newer] = [pairOf(list), pairOf(listAt(100))];
  check(verifier, [older, null]);
  check(verifier, [newer, null]);
  check(verifier, [newer, older]);
  refused(4, "custody_list_rollback", () => check(verifier, [older, null]));
  refused(4, "custody_list_conflict", () => check(verifier, [pairOf(Buffer.concat([listAt(100), Buffer.from(" ")])), null]));
  // The history lasts when the root is updated.
  verifier.use(standIn.verifierFor(authority));
  refused(4, "custody_list_rollback", () => check(verifier, [older, null]));
});
test("a newer list counts even when it no longer has the image, and a refused one does not", () => {
  const removed = pairOf(listAt(100, (value) => { value.image_digests = [digestOf("another image")]; }));
  const verifier = simple();
  check(verifier, [pairOf(listAt(300), { issuer: "x" }), pairOf(list)]);
  refused(5, "image_digest_not_in_custody_list", () => check(verifier, [removed, pairOf(list)]));
  refused(4, "custody_list_rollback", () => check(verifier, [pairOf(list), null]));
  // A document that the token does not cover moves nothing.
  const fresh = simple();
  const answer = holder.answer({ document: holder.document((value) => { value.as_of -= 1; }), att: holder.att(holder.document()) });
  refused(3, "document_binding_mismatch", () => check(fresh, [pairOf(listAt(100)), null], { answer }));
  check(fresh, [pairOf(list), null]);
});
test("a check keeps every list that verified and stands, whatever its times", () => {
  const ahead = pairOf(listAt(3600 + 301), { at: NOW + 60 });
  const { freshness } = check(simple(), [ahead, pairOf(list)]);
  assert.deepEqual(freshness.lists.map(({ issuedAt }) => issuedAt - NOW), [301, -3600]);
  assert.equal(freshness.list.issuedAt, NOW - 3600);
  // One that is older than the document's list does not stand.
  assert.equal(check(simple(), [pairOf(listAt(-1)), pairOf(list)]).freshness.lists.length, 1);
});
test("a decision holds the history as it is at that moment", () => {
  const verifier = simple();
  const key = check(verifier, [pairOf(list), null]);
  const decide = (other = null, of = key) => verifier.deciding(of, (remember) => { remember(other); return "held"; });
  assert.equal(decide(), "held");
  const newer = check(verifier, [pairOf(listAt(100)), null]);
  refused(4, "custody_list_superseded", () => decide());
  assert.equal(decide(null, newer), "held");
  // A still newer list that the decision itself selects becomes the newest known one.
  const newest = { ...newer.freshness.list, issuedAt: newer.freshness.list.issuedAt + 50, sha256: "1".repeat(64) };
  assert.equal(decide(newest, key), "held");
  refused(4, "custody_list_superseded", () => decide(null, newer));
  refused(4, "custody_list_conflict", () => decide({ ...newest, sha256: "2".repeat(64) }));
  refused(4, "custody_list_superseded", () => decide(newer.freshness.list, newer));
  refused(4, "custody_list_rollback", () => check(verifier, [pairOf(listAt(100)), null]));
  // A key whose list an earlier root verified is not decided on, and nothing runs.
  verifier.updateFailed();
  refused(4, "custody_list_superseded", () => decide());
  verifier.use(standIn.verifierFor(authority));
  assert.throws(() => verifier.deciding(newer, () => assert.fail("it ran")), refusal(4, "sigstore_root_changed"));
});

// --- the packages, as the library loads them ---

test("the packages are loaded from beside the library, and an update starts in an empty folder", () => {
  const folder = mkdtempSync(join(tmpdir(), "sigstore-test-"));
  const main = join(folder, "main.js");
  const place = (name, text) => {
    mkdirSync(join(folder, "node_modules", name), { recursive: true });
    writeFileSync(join(folder, "node_modules", name, "index.js"), text);
  };
  const missing = refusal(4, "sigstore_missing",
    /needs the optional packages @sigstore\/bundle, @sigstore\/tuf and @sigstore\/verify; install them$/);
  try {
    assert.throws(() => loadSigstore(main), missing);
    place("@sigstore/verify", `exports.toTrustMaterial = (root) => ({ root }); exports.toSignedEntity = () => {};
      exports.Verifier = class { constructor(...given) { this.given = given; } verify() {} };`);
    place("@sigstore/bundle", "exports.bundleFromJSON = () => {};");
    assert.throws(() => loadSigstore(main), missing);
    place("@sigstore/tuf", "exports.other = 1;");
    assert.throws(() => loadSigstore(main), missing);
  } finally {
    rmSync(folder, { recursive: true });
  }
});

test("an update of the root is given a private new folder, which is removed after it", async () => {
  const folder = mkdtempSync(join(tmpdir(), "sigstore-test-"));
  const seen = globalThis.sigstoreUpdate = { calls: [], look: (path) => [readdirSync(path), statSync(path).mode & 0o777] };
  try {
    for (const [name, text] of [
      ["verify", `exports.toTrustMaterial = (root) => ({ root }); exports.toSignedEntity = () => {};
        exports.Verifier = class { constructor(...given) { this.given = given; } verify() {} };`],
      ["bundle", "exports.bundleFromJSON = () => {};"],
      ["tuf", `exports.getTrustedRoot = async (options) => {
        const { calls, look, fail } = globalThis.sigstoreUpdate;
        calls.push({ ...options, found: look(options.cachePath) });
        if (fail) throw new Error("no update");
        return "updated root";
      };`],
    ]) {
      mkdirSync(join(folder, "node_modules/@sigstore", name), { recursive: true });
      writeFileSync(join(folder, "node_modules/@sigstore", name, "index.js"), text);
    }
    const sigstore = loadSigstore(join(folder, "main.js"));
    const verifier = await sigstore.updatedRoot();
    assert.deepEqual(verifier.given, [{ root: "updated root" }, { ctlogThreshold: 1, tlogThreshold: 1, tsaThreshold: 0 }]);
    seen.fail = true;
    await assert.rejects(sigstore.updatedRoot(), /no update/);
    const paths = seen.calls.map(({ cachePath }) => cachePath);
    assert.equal(new Set(paths).size, 2);
    for (const { cachePath, found, ...options } of seen.calls) {
      assert.deepEqual(options, { forceInit: true, mirrorURL: "https://tuf-repo-cdn.sigstore.dev" });
      assert.deepEqual(found, [[], process.platform === "win32" ? found[1] : 0o700]);
      assert.throws(() => statSync(cachePath), { code: "ENOENT" });
    }
  } finally {
    delete globalThis.sigstoreUpdate;
    rmSync(folder, { recursive: true });
  }
});
