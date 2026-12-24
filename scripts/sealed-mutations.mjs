// The rows of mutation-check.mjs for sealed batches. Each row undoes one check
// and names the test that notices: [the check, that test's name as a pattern,
// what is replaced, its replacement]. Without a replacement the row names a
// condition, which becomes false.
const rows = [];
function group(file, test, list, needs) {
  for (const [name, pattern, before, after] of list) {
    rows.push({
      name: `${file.replace(/^internal\/|\.ts$/g, "")}: ${name}`, file, test, pattern, needs,
      ...(after === undefined ? { before: `if (${before})`, after: "if (false)" } : { before, after }),
    });
  }
}

// --- the check of the sealing key --------------------------------------------

const evidence = "internal/sealed-evidence.ts";
group(evidence, "sealed-evidence", [
  ["the size of an answer", "step 1 refuses an answer over 1 MiB", "raw.length > limit"],
  ["UTF-8", "step 1 refuses bytes that are not UTF-8", "isUtf8(raw) ?", "true ?"],
  ["a member given twice", "step 1 refuses a member given twice", 'integerJson(raw.toString("utf8"), true)', 'integerJson(raw.toString("utf8"), false)'],
  ["one object", "step 2 refuses a header that is no object", "!isRecord(value)) throw refuse(step, reason, `${what} is not one", "value === undefined) throw refuse(step, reason, `${what} is not one"],
  ["whole numbers", "step 2 refuses an expiry spelled as a fraction", "!Number.isInteger(value) || value < 0 ||", "value < 0 ||"],
  ["numbers below zero", "step 3 refuses a document with no time of its own", "!Number.isInteger(value) || value < 0 ||", "!Number.isInteger(value) ||"],
  ["an empty text", "step 1 refuses an empty attestation", 'typeof value !== "string" || !value) throw refuse(step, reason, `${what} must be a non-empty', 'typeof value !== "string") throw refuse(step, reason, `${what} must be a non-empty'],
  ["base64url in its one spelling", "step 2 refuses a modulus that is not base64url", '!segment || decoded.toString("base64url") !== segment'],
  ["hexadecimal", "step 3 refuses a document with a list hash in upper case", 'typeof value !== "string" || value.length !== digits || /[^0-9a-f]/.test(value)'],
  ["an image digest's form", "step 2 refuses an image digest in upper case", 'typeof value !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value)'],
  ["the answer's members", "step 1 refuses another member", '!hasFields(value, ["document", "att", "att_kind"])'],
  ["the kind of attestation", "step 1 refuses another kind of attestation", "value.att_kind !== attestationKind"],
  ["the order of an epoch's times", "step 3 refuses a document with times out of order", "!(createdAt < sealNotAfter && sealNotAfter < openNotAfter)"],
  ["an epoch's last time", "step 3 refuses a document with an end before the seal window's", "createdAt < sealNotAfter && sealNotAfter < openNotAfter", "createdAt < sealNotAfter"],
  ["an epoch's keys", "step 3 refuses a document with no keys", "!Array.isArray(raw) || raw.length === 0"],
  ["the preference", "step 3 refuses a document with a preference that is not true or false", 'typeof preferred !== "boolean"'],
  ["the rule", "step 3 refuses a document with no rule", '  nonEmpty(read("rule"), 3, "invalid_document", "rule");\n', ""],
  ["the genesis digest", "step 3 refuses a document with a genesis digest of another form", '  imageDigest(read("genesis_digest"), 3, "invalid_document", "genesis_digest");\n', ""],
  ["the genesis list's time", "step 3 refuses a document with no genesis list time", '  integer("genesis_list_issued_at");\n', ""],
  ["the signing key's kind", "step 3 refuses a document with another kind of signing key", 'memberOf(signing, "alg") !== "Ed25519"'],
  ["the signing key's length", "step 3 refuses a document with a short signing key", "resultSigningKey.length !== 32"],
  ["the document's version", "step 3 refuses a document with another version", 'memberOf(value, "v") !== 1'],
  ["one preferred epoch", "step 3 refuses a document with two preferred epochs", "epochs.filter(({ preferred }) => preferred).length > 1"],
  ["an epoch named once", "step 3 refuses a document with an epoch named twice", "new Set(epochs.map(({ epochId }) => epochId)).size !== epochs.length"],
  ["the token's key by name", "step 2 refuses a key that is not in the set", 'memberOf(entry, "kid") === kid', "true"],
  ["the token's key among those given", "step 2 refuses a set without a list", "key === undefined"],
  ["a key's modulus", "step 2 refuses a key without a modulus", 'typeof n !== "string"'],
  ["short keys", "step 2 refuses a key of 1024 bits", "bits < 2048"],
  ["long keys", "step 2 refuses a key over 16384 bits", "bits > 16_384"],
  ["the key's kind", "step 2 refuses a key that is not RSA", 'kty !== "RSA" || ', ""],
  ["the whole key set", "step 2 refuses a set with an entry that is no key", " || !keys.every(isRecord)", ""],
  ["a small exponent", "step 2 refuses an exponent of one", 'toInteger(Buffer.from(e, "base64url")) < 3n'],
  ["the token's signature", "step 2 refuses another key's signature", 'format: "jwk" }), signed);', 'format: "jwk" }), signed) || true;'],
  ["the token's end", "step 2 refuses an expiry that has come", "exp <= now"],
  ["a token from later", "step 2 refuses an issue time 61 seconds ahead", "iat > now + maxTokenSkew"],
  ["the token's age", "step 2 refuses a token older than two hours", "now - iat > maxTokenAge"],
  ["the token's start", "step 2 refuses a start 61 seconds ahead", "nbf !== null && nbf > now + maxTokenSkew"],
  ["the token's letters", "step 2 refuses a letter outside ASCII", "!isAscii(raw)"],
  ["the token's size", "step 2 refuses a token over 64 KiB", "raw.length > maxToken"],
  ["the token's segments", "step 2 refuses four segments", "parts.length !== 3 || !head", "!head"],
  ["an empty segment", "step 2 refuses an empty segment", " || !signature) {", ") {"],
  ["critical headers", "step 2 refuses a critical header", 'Object.hasOwn(header, "crit")'],
  ["the token's algorithm", "step 2 refuses another algorithm", 'memberOf(header, "alg") !== "RS256"'],
  ["the token's key name", "step 2 refuses no key name", 'typeof kid !== "string" || !kid', 'typeof kid !== "string"'],
  ["the issuer", "step 2 refuses another issuer", 'claim("iss") !== issuer'],
  ["the audience", "step 2 refuses another audience", 'single(claim("aud")) !== audience'],
  ["one audience and one nonce", "step 2 refuses two (audiences|nonces)", "Array.isArray(value) && value.length === 1 ? value[0]", "Array.isArray(value) ? value[0]"],
  ["the nonce's form", "step 2 refuses a nonce in upper case", 'typeof nonce !== "string" || !/^[0-9a-f]{64}$/.test(nonce)'],
  ["the software", "step 2 refuses another software", 'claim("swname") !== "CONFIDENTIAL_SPACE"'],
  ["debugging", "step 2 refuses a workload with debugging", 'claim("dbgstat") !== "disabled-since-boot"'],
  ["submods", "step 2 refuses no submods", "!isRecord(submods)"],
  ["the image's support", "step 2 refuses an image that is not stable", '"support_attributes"), "STABLE")', '"support_attributes"), "STABLE") && false'],
  ["the list of support attributes", "step 2 refuses attributes that are text", "Array.isArray(value) && value.includes(entry)", "String(value).includes(entry)"],
  ["the hardware", "step 2 refuses other hardware", '!hardwareModels.includes(claim("hwmodel"))'],
  ["the project", "step 2 refuses another project", 'memberOf(gce, "project_number") !== projectNumber'],
  ["the service account", "step 2 refuses another service account", '!holds(claim("google_service_accounts"), serviceAccount)'],
  ["the instance", "step 2 refuses no instance id", '  nonEmpty(memberOf(gce, "instance_id"), 2, "missing_vm_identity", "submods.gce.instance_id");\n', ""],
  ["the zone", "step 2 refuses an empty zone", 'isRecord(gce) && Object.hasOwn(gce, "zone")'],
  ["the document's binding", "step 3 refuses a token over other bytes", "claims.nonce !== documentBinding(envelope.document)"],
  ["the list's members", "step 4 refuses a list with another member", '!hasFields(value, ["schema", "plane", "issued_at", "expires_at", "image_digests"])'],
  ["the list's schema", "step 4 refuses a list of another schema", 'value.schema !== "tr.custody-accepted/1" || ', ""],
  ["the list's plane", "step 4 refuses a list of another plane", ' || value.plane !== "gcp"', ""],
  ["a list without a life", "step 4 refuses a list that ends when it starts", "lifetime <= 0 || ", ""],
  ["the list's longest life", "step 4 refuses a list that lasts over 15 days", " || lifetime > maxListLifetime", ""],
  ["an empty list", "step 4 refuses a list without digests", "digests.length < 1 || ", ""],
  ["a list's length", "step 4 refuses a list with 65 digests", " || digests.length > maxListDigests", ""],
  ["the order of the digests", "step 4 refuses a list with digests out of order", 'imageDigests.some((entry, place) => place > 0 && entry <= (imageDigests[place - 1] ?? ""))'],
  ["a digest once", "step 4 refuses a list with a digest twice", 'entry <= (imageDigests[place - 1] ?? "")', 'entry < (imageDigests[place - 1] ?? "")'],
  ["the list's end", "step 4 refuses an expired list", "now >= expiresAt"],
  ["a list from later", "step 4 refuses a list 301 seconds ahead of the clock", "issuedAt > now + maxListSkew"],
  ["a list from after its log time", "step 4 refuses a list 301 seconds ahead of its log time", "custody.issuedAt > logTime + maxListSkew"],
  ["the document's list or a later one", "step 4 refuses a list older than the document's", "custody.issuedAt < document.custodyListIssuedAt"],
  ["the document's list at its time", "step 4 refuses other bytes at the document's time", "custody.issuedAt === document.custodyListIssuedAt && custody.sha256 !== document.custodyListSha256"],
  ["the image on the list", "step 5 refuses an image that is not on the list", "!custody.imageDigests.includes(claims.imageDigest)"],
  ["a preferred epoch", "step 6 refuses a document without a preferred epoch", "document.epochs.find(({ preferred }) => preferred)", "document.epochs[0]"],
  ["the seal window", "step 6 refuses a seal window that ends in a minute", "now + sealWindowSpare >= sealNotAfter"],
  ["the key by its id", "step 3 refuses a key that its id does not name", " || keyId(suite, key.publicKey) !== key.keyId", ""],
  ["the key's length", "step 3 refuses a key of another length", "key.publicKey.length !== suiteInfo(suite).public || keyId(suite, key.publicKey) !== key.keyId"],
  ["the decision's token", "the decision is refused when the token expires", "  checkTokenTimes(freshness.token, now);\n", ""],
  ["the decision's list", "the decision is refused when the list expires", "  checkListClock(freshness.list, now);\n", ""],
  ["the decision's seal window", "the decision is refused when the seal window closes", "  checkSealWindow(epoch, now);\n}", "}"],
  ["the decision before the encapsulation", "the decision is refused when the token expires", "    holding(key, Math.floor(clock()), remember);\n    const made", "    const made"],
  ["the decision after the encapsulation", "the decision is refused when the token expires", "then();\n    holding(key, Math.floor(clock()), remember);", "then();"],
  ["the newest list at the decision", "the decision chooses the newest list again", "  checkNewestList(freshness, now, remember);\n", ""],
  ["two lists of one time at the decision", "the decision chooses the newest list again", "other.issuedAt === list.issuedAt"],
  ["a newer list is kept", "the decision chooses the newest list again", "    remember(other);\n", ""],
  ["the newest known list at the decision", "the decision asks whether the list is still the newest known one", "  remember(null);\n", ""],
]);

const trust = "internal/sealed-trust.ts";
group(trust, "sealed-trust", [
  ["the authorities", "a trust fetch takes the authorities that ship with Node", "ca: [...tls.rootCertificates], ", ""],
  ["the certificate", "a trust fetch checks the certificate against its own authorities", "rejectUnauthorized: true", "rejectUnauthorized: false"],
  ["the status", "a trust fetch gives nothing for another status", "response.statusCode !== 200 || ", ""],
  ["a compressed body", "a trust fetch gives nothing for a compressed body", ' || coding !== "identity"', ""],
  ["the size while it is read", "a trust fetch gives nothing for a body past the limit", "size > limit) stop();\n        else chunks", "false) stop();\n        else chunks"],
  ["the time of a fetch", "a trust fetch ends after 10 seconds", "setTimeout(stop, fetchMs)", "setTimeout(stop, 2 * fetchMs)"],
  ["the time at the end of a fetch", "a trust fetch that ends after its 10 seconds gives nothing", " && performance.now() - begun <= fetchMs", ""],
  ["an abort", "a trust fetch ends after 10 seconds", 'signal?.addEventListener("abort", stop, { once: true });\n    if', "if"],
  ["the packages before any fetch", "without the packages the check refuses at step 4", "    await this.ready();\n", ""],
  ["the answer's form before any fetch", "an answer out of its form is refused at step 1", "    parseEnvelope(answer); // step 1, before any evidence is fetched\n", ""],
  ["a missing key set", "a key set that cannot be used refuses at step 2", 'raw === null'],
  ["the key set's list", "a key set that cannot be used refuses at step 2", '!Array.isArray(memberOf(keySet, "keys"))'],
  ["both files of a host", "a host that fails either file supplies no pair", "raw === null || bundle === null ? null", "raw === null ? null"],
  ["a decision without a check", "nothing is decided before a list was checked", "this.#custody === null) throw", "false) throw"],
  ["the limit of the key set", "the check fetches Google's key set, then each host's list", "GCP_JWKS_URI, maxKeySet,", "GCP_JWKS_URI, 2 * maxKeySet,"],
  ["an update after 12 hours", "the root is updated at the first check, then after 12 hours", "elapsed >= (this.#lastUpdate.failed ? rootRetry : rootMaxAge)", "false"],
  ["an update when the clock has gone back", "the root is updated at the first check, then after 12 hours", "elapsed < 0 || ", ""],
  ["another update soon after a failed one", "an update that fails keeps the root in use", "this.#lastUpdate.failed ? rootRetry : rootMaxAge", "rootMaxAge"],
  ["a failed update is known", "an update that fails keeps the root in use", "else this.#custody.updateFailed();", ""],
  ["an updated root is used", "the root is updated at the first check, then after 12 hours", "      this.#custody.use(updated);\n", ""],
  ["one update at a time", "checks at the same time share one update and one history", "this.#updating ??= this", "this.#updating = this"],
  ["an aborted check", "an aborted check stops waiting", "await unlessAborted(this.#updating, signal);", "await this.#updating;"],
  ["the signal of the key set's fetch", "an abort of a create that waits for Google's key set", "maxKeySet, signal);", "maxKeySet);"],
  ["an abort while the key set is fetched", "an abort of a create that waits for Google's key set", "maxKeySet, signal);\n    signal?.throwIfAborted();", "maxKeySet, signal);"],
  ["the signal of a host's files", "an abort of a create that waits for both hosts' lists", "this.#pair(host, signal)", "this.#pair(host)"],
  ["the signal of a list's fetch", "an abort of a create that waits for both hosts' lists", "MAX_CUSTODY_LIST_BYTES, signal)", "MAX_CUSTODY_LIST_BYTES)"],
  ["the signal of a bundle's fetch", "an abort of a create that waits for both hosts' lists", "MAX_CUSTODY_BUNDLE_BYTES, signal)", "MAX_CUSTODY_BUNDLE_BYTES)"],
  ["an abort while the lists are fetched", "an abort of a create that waits for both hosts' lists", "this.#pair(host, signal)));\n    signal?.throwIfAborted();", "this.#pair(host, signal)));"],
]);
group("internal/sealed-engine.ts", "sealed-trust", [
  ["the signal of the key's check", "an abort of a create that waits for Google's key set", "suites, call.signal ?? undefined)", "suites)"],
]);

const custody = "internal/sealed-custody.ts";
const refusedForm = (name) => `a bundle ${name} is refused by its form`;
const digestText = "a digest's text is read as Python reads it";
const digestLeftOut = "the newest list is used though a digest is left out or ends with a line feed, with a stand-in";
group(custody, "sealed-custody", [
  ["the members of a bundle", refusedForm("with another member"), "Object.keys(document).length !== 3 || ", ""],
  ["the kind of a bundle", refusedForm("of another version"), "mediaType !== bundleMedia || ", ""],
  ["the material of a bundle", refusedForm("with a public key"), '\n      || !only(material, ["certificate", "tlogEntries", "timestampVerificationData"])', ""],
  ["the certificate of a bundle", refusedForm("without its certificate"), '\n      || !isRecord(memberOf(material, "certificate"))', ""],
  ["the members of a signature", refusedForm("with another member in its signature"), '!only(signature, ["messageDigest", "signature"])\n      || ', ""],
  ["the digest of a signature", refusedForm("with another digest"), '\n      || (digest !== null && memberOf(digest, "algorithm") !== "SHA2_256")', ""],
  ["a digest that is left out", digestLeftOut, "bundleFromJSON(withDigest(read, raw))", "bundleFromJSON(document)"],
  ["a digest that is null", digestLeftOut, '"messageDigest") ?? null', '"messageDigest")'],
  ["a digest of other bytes", "a list whose bundle names another digest is passed over, with a stand-in", 'digest !== null && !(isRecord(digest) && only(digest, ["algorithm", "digest"])\n      && typeof digest.digest === "string" && readBase64(digest.digest)?.equals(own))'],
  ["the members of a digest", "a list whose bundle spells its digest in another way is passed over, with a stand-in", ' && only(digest, ["algorithm", "digest"])', ""],
  ["a digest that is no text", "a list whose bundle spells its digest in another way is passed over, with a stand-in", 'typeof digest.digest === "string" && readBase64(digest.digest)', "readBase64(String(digest.digest))"],
  ["a digest by its bytes", "a list counts, or is passed over, as Python reads the digest of its bundle, with a stand-in", "readBase64(digest.digest)?.equals(own)", 'digest.digest === own.toString("base64")'],
  ["the decoder of a digest", "a list counts, or is passed over, as Python reads the digest of its bundle, with a stand-in", "readBase64(digest.digest)?.equals(own)", 'Buffer.from(digest.digest, "base64").equals(own)'],
  ["a digest beyond ASCII", digestText, String.raw`/[\u0080-\uffff]/.test(text)`],
  ["other characters in a digest", digestText, "} else if (alphabet.includes(letter)) {", "} else {"],
  ["the padding of a digest before its last letter", digestText, "      pads = 0;\n", ""],
  ["the letters of a digest after a padding", digestText, "      pads++;\n", "      if (letters.length % 4 > 1 && letters.length % 4 + ++pads > 3) break;\n"],
  ["a letter of a digest that is left over", digestText, "last === 1 || ", ""],
  ["the padding that a digest needs", digestText, " || (last > 1 && last + pads < 4)", ""],
  ["one log entry", refusedForm("with two log entries"), "entries.length === 1 ? entries[0]", "entries.length > 0 ? entries[0]"],
  ["the log's promise", refusedForm("without the log's promise"), '!isRecord(memberOf(entry, "inclusionPromise")) || ', ""],
  ["the log's time", refusedForm("without a log time"), 'typeof at !== "string" || !/^[1-9][0-9]{0,15}$/.test(at)\n      || BigInt(at) > maxSafe', "false"],
  ["a list's size", "a list of no bytes, or of over 16 KiB", "raw.length === 0 || raw.length > MAX_CUSTODY_LIST_BYTES"],
  ["a whole clock", "the client's time must be whole seconds", '    safeInteger(now, 4, "invalid_clock", "the client\'s time");\n', ""],
  ["an older list than the accepted one", "an older list is refused after a newer one", "custody.issuedAt < this.#newest.issuedAt"],
  ["another list of the accepted one's time", "an older list is refused after a newer one", "custody.issuedAt === this.#newest.issuedAt && custody.sha256 !== this.#newest.sha256"],
  ["an accepted list is kept", "an older list is refused after a newer one", "    this.#newest = custody;\n", ""],
  ["a list counts before the later steps", "a newer list counts even when it no longer has the image", "    this.#accept(chosen.custody);\n    return checkedKey(from, chosen, now, suites);", "    const key = checkedKey(from, chosen, now, suites);\n    this.#accept(chosen.custody);\n    return key;"],
  ["the clock of a list", "without a usable list the last host's refusal is given", "        checkListClock(custody, now);\n", ""],
  ["the standing of a list", "two lists of one time that differ are refused", "        checkListStanding(custody, logTime, document);\n", ""],
  ["two lists of one time", "two lists of one time that differ are refused", "best !== null && custody.issuedAt === best.custody.issuedAt && !pair.raw.equals(best.pair.raw)"],
  ["a disagreement ends the check", "two lists of one time that differ are refused", ' || error.reason === "custody_list_conflict"', ""],
  ["the newest of the lists", "the newest list that passes is used", "best === null || custody.issuedAt > best.custody.issuedAt", "best === null"],
  ["every list that stands is kept", "a check keeps every list that verified and stands", "if (stands(custody, logTime, document)) lists.push(custody);", "if (true) lists.push(custody);"],
  ["the root of a decision", "a decision holds the history as it is at that moment", "root !== this.#root.generation"],
  ["a newer list during a check", "a decision holds the history as it is at that moment", "newest === null || newest.issuedAt !== list.issuedAt || newest.sha256 !== list.sha256"],
  ["a list that differs at a decision", "a decision holds the history as it is at that moment", "other !== null && newest !== null && other.issuedAt === newest.issuedAt && other.sha256 !== newest.sha256"],
  ["a newer list at a decision is kept", "a decision holds the history as it is at that moment", "        this.#newest = other;\n", ""],
  ["what a refusal says of the root", "a refusal names the root that is a fallback", "if (!updateFailed) return", "if (true) return"],
  ["an update from the packaged root alone", "an update of the root is given a private new folder", "forceInit: true, ", ""],
  ["the folder of an update", "an update of the root is given a private new folder", "          fs.rmSync(cachePath, { recursive: true, force: true });\n", ""],
]);
group(custody, "sealed-custody", [
  ["the signature of a list", "a bundle over other bytes does not verify", "!verified"],
  ["the signer", "a bundle of another workflow does not verify", 'memberOf(identity, "subjectAlternativeName") === SIGNER', "true"],
  ["the whole name of the signer", "a bundle of a name that starts with the signer's does not verify", 'memberOf(identity, "subjectAlternativeName") === SIGNER', 'String(memberOf(identity, "subjectAlternativeName")).startsWith(SIGNER)'],
  ["the issuer of the signer's token", "a bundle of another issuer does not verify", 'memberOf(memberOf(identity, "extensions"), "issuer") === ISSUER', "true"],
  ["the certificate of the log entry", "a bundle whose log entry records another certificate does not verify", "\n      && logNamesCertificate(entry, document)", ""],
  ["the certificate log", "a bundle whose certificate has no timestamp of that log does not verify", "ctlogThreshold: 1", "ctlogThreshold: 0"],
  ["the transparency log", "an update of the root is given a private new folder", "tlogThreshold: 1", "tlogThreshold: 0"],
], "sigstore");

// --- formats, and the checks of a finished job ------------------------------------

const formats = "internal/sealed-formats.ts";
const kept = "the kept items of a run are ascending";
const runs = "the kept runs name each index once";
const headers = (name) => `a header is refused for ${name}`;
const objects = (name) => `an object is refused for ${name}`;
const stored = "stored bytes are refused by what breaks their spelling";
group(formats, "sealed-formats", [
  ["the characters of a text", "a text is taken in its one form", String.raw`/[^ -~]|["\\]/.test(value)`],
  ["the length of a text", "a text is taken in its one form", "value.length > limit"],
  ["base64 in its one spelling", "base64 is taken in its one form", 'decoded.toString("base64") !== value'],
  ["hexadecimal", "hexadecimal is taken in its one form", 'typeof value !== "string" || value.length !== digits || /[^0-9a-f]/.test(value)'],
  ["the form of a batch id", "a batch id is taken in its one form", 'typeof value !== "string" || !/^batch_(?:pool_)?[0-9a-f]{32}$/.test(value)'],
  ["the order of a kept range", kept, "match[2] !== undefined && first >= last"],
  ["the order of kept items", kept, "first <= previous + 1n"],
  ["a kept index beyond the count", runs, "last >= BigInt(count)"],
  ["an index kept twice", runs, "runs.has(index)"],
  ["an index that is not kept", runs, "runs.size !== count"],
  ["a header's label", headers("another label"), "!raw.subarray(0, prefix.length).equals(prefix)"],
  ["a header's lengths", headers("a length that is cut"), "at + 4 > raw.length"],
  ["a header's fields", headers("a field that is cut"), "end > raw.length"],
  ["bytes after a header", headers("a byte after its end"), "at !== raw.length"],
  ["a header's size", "a header over 4096 bytes is refused by its size", "raw.length > MAX_HEADER_BYTES"],
  ["a header's integers", headers("a version of one byte"), "value.length !== 8"],
  ["a header's version", headers("another version"), "integer(field(0)) !== 1"],
  ["the rules of a header's fields", headers("a count of no requests"), "    encodeHeader(header); // the writer checks every field\n", ""],
  ["the length of an encapsulation", "a batch id is only for an encapsulation of the suite's length", "enc.length !== suiteInfo(parsed.suite).enc"],
  ["the reasons of a refusal", "a refusal has one of two reasons", "!REFUSAL_REASONS.includes(reason)"],
  ["one signature in a summary", "a summary has one signature", "at < 0 || summary.indexOf(member, at + 1) >= 0", "at < 0"],
  ["the order of the members", stored, "names.every((name, index) => given[index] === name)", "names.every((name) => given.includes(name))"],
  ["the largest number", objects("a number over 2\\^53"), " || value > maxJsonInteger", ""],
  ["the smallest number", objects("a number below zero"), " || value < minimum", ""],
  ["the version of an object", objects("another version"), "value !== 1"],
  ["the length of a field", objects("an encapsulation of no suite"), "!fits(decodeBase64(value, what).length)"],
  ["the values of a field", objects("another status"), 'typeof value !== "string" || !values.includes(value)'],
  ["true or false", objects("a flag that is no flag"), 'typeof value !== "boolean"'],
  ["an empty list", objects("an empty list of runs"), "!Array.isArray(value) || value.length === 0", "!Array.isArray(value)"],
  ["the seal block's encapsulation", objects("another suite's encapsulation"), 'decodeBase64(enc, "seal.enc").length !== suiteInfo(suite).enc'],
  ["the seal block's result key", objects("another suite's result key"), '!isRecord(result) || decodeBase64(result.public_key, "seal.result_key.public_key").length\n        !== suiteInfo(result.suite).public'],
  ["the order of a summary's times", objects("an end after its record"), 'typeof ended !== "number" || typeof finalized !== "number" || ended > finalized'],
  ["kept exactly for a Pool job", objects("runs that no Pool job has"), 'isPoolBatch(checkBatchId(batchId)) !== Object.hasOwn(value, "kept")'],
  ["a run kept once", objects("a run named twice"), "new Set(entries.map(({ run }) => run)).size !== entries.length"],
  ["the order of the kept runs", objects("runs out of their order"), "first <= previous"],
  ["the letters of a stored object", stored, "!isAscii(raw)"],
  ["a member given twice in a stored object", stored, "scanJson(text).duplicate"],
  ["one spelling", stored, "JSON.stringify(result) !== text"],
  ["the size of an object that is written", "an object that is written again has its size as well", "const raw = Buffer.from(JSON.stringify(checked(value, schema)));\n  if (raw.length > schema.limit)", "const raw = Buffer.from(JSON.stringify(checked(value, schema)));\n  if (false)"],
  ["the code of an error answer", "an error answer is read for its own code", "errorCode(document) !== code || ", ""],
  ["the size of an answer to a request", "an answer to a request has a size limit too", "spelled > limit"],
  ["the list of answers", "a read has a summary and a list of answers", "!Array.isArray(results)"],
  ["the terms of a Pool order", "the terms of a Pool order are known and complete", "Object.keys(pool).some((name) => !names.includes(name))"],
  ["the required terms of a Pool order", "the terms of a Pool order are known and complete", "!Object.hasOwn(pool, name)"],
  ["the size of a create", "a create is refused by its size and by each request's form", "raw.length > maxBody"],
  ["the requests of a create", "a create is refused by its size and by each request's form", 'decoded.toString("base64") !== request || decoded.length < minCiphertext'],
]);
const received = (name) => `answer as received: .* ${name}$`;
const plaintext = (name) => `detail plaintext: ${name}$`;
const created = (name) => `create body refused: ${name}$`;
group(formats, "sealed-vectors", [
  ["the largest run", "run name: generation_one_above_the_largest_int64", '\n      || value.split("-").some((part) => BigInt(part) > maxInt64)', ""],
  ["the form of a run", "run name: n_with_a_leading_zero", '!/^(?:0|[1-9][0-9]{0,18})-[1-9][0-9]{0,18}$/.test(value)', '!/^[0-9]{1,19}-[0-9]{1,19}$/.test(value)'],
  ["the members of an object", received("409_with_a_member_name_in_another_case"), "!hasExactly(value, present.map(({ name }) => name))"],
  ["the size of a stored object", "one spelling: signed refusal", "raw.length > schema.limit) {\n    throw new SealedFormatError(\"too_large\", `${schema.what} exceeds ${schema.limit} bytes`);\n  }\n  if (!isAscii", "false) {\n    throw new SealedFormatError(\"too_large\", `${schema.what} exceeds ${schema.limit} bytes`);\n  }\n  if (!isAscii"],
  ["the bytes of an answer", received("409_with_a_byte_that_is_not_utf8"), "!isUtf8(raw)"],
  ["a byte order mark", received("409_with_a_byte_order_mark"), "raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf"],
  ["the size of an answer", received("409_one_byte_over_its_size_limit"), "limit !== null && raw.length > limit"],
  ["the id of a batch object", "receipts and refusals: managed-x25519", 'memberOf(document, "id") !== batchId'],
  ["sealed", received("handed_on_not_sealed"), 'memberOf(document, "sealed") !== true'],
  ["the index of a detail", plaintext("index_beyond_count"), 'typeof index !== "number" || !Number.isInteger(index) || index < 0 || index >= count'],
  ["the rule of a detail", plaintext("rule_upper_case"), 'typeof rule !== "string" || !/^[a-z0-9_]{1,64}$/.test(rule)'],
  ["the length of a detail's message", plaintext("message_of_4097_bytes"), "bytes.length > maxDetailMessage"],
  ["a member given twice in a create", created("a_duplicate_field"), "duplicate"],
  ["the members of a create", created("an_unknown_field"), "!hasExactly(document, names)"],
  ["escapes in a create's requests", created("an_escape_in_a_request"), String.raw`members.get("requests")?.includes("\\")`],
  ["the number of a create's requests", created("no_requests"), "ciphertexts.length < 1 || ciphertexts.length > maxRequests"],
  ["the count of a create", created("count_differs_from_the_requests"), "seal.count !== ciphertexts.length"],
]);

group("internal/sealed-json.ts", "sealed-json", [
  ["a name given twice", "members, and duplicates at any depth", "if (names.has(name)) facts.duplicate = true;", ""],
  ["names after their escapes", "members, and duplicates at any depth", "String(parseJson(text.slice(start, at + 1)))", "text.slice(start + 1, at)"],
  ["the largest integer", "a number is an integer only when it is spelled as one", " || (spelled.length > 15 && BigInt(spelled) > maxInteger)", ""],
  ["a number spelled as a fraction", "a number is an integer only when it is spelled as one", "found?.[1] !== undefined || ", ""],
  ["an escaped quotation mark", "the scan agrees with 3,000 generated texts", "slashes % 2 === 0", "true"],
]);

const replies = "internal/sealed-reply.ts";
group(replies, "sealed-vectors", [
  ["the receipt's signature", "receipts and refusals: managed-x25519", "!epochSigned(expected, receiptMessage(expected.batchId, expected.headerHash), signature)"],
  ["the receipt's header", "receipts and refusals: managed-x25519", "seal.header_hash !== expected.headerHash"],
  ["the refusal's batch", "receipts and refusals: managed-x25519", "value.batch_id !== expected.batchId"],
  ["the refusal's signature", "receipts and refusals: managed-x25519", "!epochSigned(expected, message, decodeBase64(value.sig, \"sig\"))"],
  ["the detail's encapsulation", "validation detail: managed-x25519", "enc.length !== suiteInfo(expected.resultSuite).enc"],
  ["the detail's signature", "validation detail: managed-x25519", "!epochSigned(expected, createErrorMessage(batchId, headerHash, enc, ciphertext), decodeBase64(value.sig, \"sig\"))"],
]);
const names = "a receipt and a refusal name the job's epoch";
group(replies, "sealed-formats", [
  ["the receipt's epoch", names, "seal.epoch !== expected.epoch"],
  ["the refusal's epoch", names, "value.epoch !== expected.epoch"],
  ["the length of the epoch's key", "the epoch's key has 32 bytes", "!types.isUint8Array(raw) || raw.length !== 32"],
]);

const finished = "internal/sealed-results.ts";
const job = (name) => `finished job: .* ${name}$`;
group(finished, "sealed-vectors", [
  ["the summary's batch", job("summary_of_another_batch"), "value.batch_id !== view.batchId"],
  ["the summary's header", "a summary signed for another header is refused by name", "value.header_hash !== view.headerHash"],
  ["the summary's epoch", job("summary_of_another_epoch"), "value.epoch !== view.epoch"],
  ["the summary's count", job("summary_with_another_count"), "value.count !== view.count"],
  ["the summary's signature", job("summary_signed_by_another_key"), '!epochSigned(view, summaryMessage(view.batchId, raw), decodeBase64(value.sig, "sig"))'],
  ["the whole set of answers", job("shortened_set"), "sorted.length !== view.count || sorted.some(({ index }, place) => index !== place)"],
  ["one answer for each index", job("answer_repeated_in_place_of_another"), " || sorted.some(({ index }, place) => index !== place)", ""],
  ["the answer's run", job("answer_of_another_run"), "!runFits"],
  ["the answer's encapsulation", job("answer_with_an_enc_of_another_length"), "enc.length !== suiteInfo(view.resultSuite).enc"],
  ["the answer's signature", job("changed_byte"), "!epochSigned(view, answerMessage(placeOf(view, answer), enc, ciphertext), sig)"],
]);
const alone = "one answer is evidence only at an index and in a run";
group(finished, "sealed-formats", [
  ["the index of one answer", alone, "answer.index >= view.count"],
  ["the run of one answer", alone, '(answer.run !== "") === isPoolBatch(view.batchId)', "true"],
]);

const hpke = "internal/sealed-hpke.ts";
group(hpke, "sealed-hpke", [
  ["an all-zero exchange", "a backend returning an all-zero exchange is refused", "crypto.timingSafeEqual(dh, Buffer.alloc(32))"],
  ["a sender that failed", "fresh contexts and authenticated", "closed) throw", "false) throw"],
  ["the last sequence number", "reject invalid X25519 inputs and sequence", "base.length !== 12 || sequence < 0n || sequence >= (1n << 96n) - 1n"],
  ["the opened answer's tag", "fresh contexts and authenticated", ", decipher.final()]", "]"],
]);
const recipients = "internal/sealed-recipient.ts";
group(recipients, "sealed-vectors", [
  ["the suites that this library has", "epoch epoch: key pairs from their seeds", "suite !== SUITE_X25519"],
]);
group(recipients, "sealed-batch-reads", [
  ["a public half of small order", "a result key with a public half of small order is refused", "    checkX25519Public(publicKey);\n", ""],
  ["an abort while a key elsewhere is asked", "an abort ends the wait for a result key that is kept elsewhere", "await unlessAborted(external.decapsulate(Buffer.from(enc)), signal)", "await external.decapsulate(Buffer.from(enc))"],
]);
group(recipients, "sealed-formats", [
  ["the length of a shared secret", "a key that is kept elsewhere gives a shared secret of 32 bytes", "!types.isUint8Array(shared) || shared.length !== 32"],
]);

// --- the job file -------------------------------------------------------------------

const jobFile = "internal/sealed-job.ts";
const shared = (name) => `shared job file: ${name}$`;
const other = (name) => `job file refused: ${name}`;
group(jobFile, "sealed-job", [
  ["it opens again before it is written", "a job that would not open again as itself is not written", "reopened = decodeJobFile(raw)", "reopened = job"],
  ["it opens again as the same job", "a job that would open again as another value is not written", "if (!isDeepStrictEqual(reopened, job))", "if (false)"],
  ["a name that is taken", "files are for their owner only, and a new one never replaces another", 'fs.openSync(file, "wx", 0o600)', 'fs.openSync(file, "w", 0o600)'],
  ["the mode of a new file", "files are for their owner only", 'fs.openSync(this.#temporary, "wx", 0o600)', 'fs.openSync(this.#temporary, "wx", 0o644)'],
  ["a synced file", "a new file has only a private name until it is whole and synced", "    fs.fsyncSync(this.#descriptor);\n", ""],
  ["the job that a file is changed for", "a job file is changed whole, and only while it holds its own job", "const before = readJobFile(place, batchId);", "const before = readJobFile(place);"],
  ["a file that needs no change", "a job file is changed whole, and only while it holds its own job", "if (after === null) return { before, after: before };", "if (after === null) return updateJobFile(place, batchId, (current) => ({ ...current }));"],
  ["what another program saves meanwhile", "what another program saves while the new file is written", "      written.file.write(written.data);\n", "      written.file.write(written.data);\n      written.file.replace();\n      return { before, after };\n"],
  ["a file that keeps changing", "a job file that another program changes again and again", "let left = 10;", "let left = Infinity;"],
  ["the folder that the system finds", "the system says where a job file is", "fs.realpathSync.native(path.dirname(whole))", "path.resolve(path.dirname(whole))"],
  ["the folder in front of a relative path", "the system says where a job file is", "folder + system.sep + given", "system.join(folder, given)"],
  ["a path that needs no folder in front", "a path that hangs on no folder and no drive needs none", "root && !needsDrive"],
  ["a path without a process", "a path that hangs on no folder and no drive needs none", "folder === null"],
  ["a folder that could not be found", "a path that hangs on no folder and no drive needs none", "  const folder = from();\n", "  let folder = null;\n  try { folder = from(); } catch { /* as it is */ }\n"],
  ["the drive of the call", "a path is tied to the folder and the drive of the call", "root && !needsDrive", "root"],
  ["the drive on Windows alone", "a path that hangs on no folder and no drive needs none", 'system.sep === "\\\\" && ', ""],
  ["the share of the call", "a path is tied to the folder and the drive of the call", String.raw`[^\\]+\\[^\\]+)/i`, String.raw`[^\\]+)/i`],
  ["a drive from a folder in the extended spelling", "on Windows a path without a drive is refused when the process's folder has the extended spelling", String.raw`(?![?.]\\)`, ""],
  ["a drive without its folder", "on Windows a drive without its folder is refused", 'root.endsWith(":")'],
  ["a share without a file", "on Windows a drive without its folder is refused, and so is a share without a file", "!base"],
  ["a separator at the end of a path", "on Windows a drive without its folder is refused", 'given.endsWith("/") || given.endsWith(system.sep) || ', ""],
  ["a dot at the end of a path", "on Windows a drive without its folder is refused", ' || base === "." || base === ".."', ""],
  ["what an error shows", "the system says where a job file is", "giveName(this.#temporary, this.#file, this.#shown);", "giveName(this.#temporary, this.#file, this.#file);"],
  ["a folder that is not there", "without its folder a job file is missing", 'errorCode(error) === "ENOENT" ? missingFile(given) : unfitFile(given)', "unfitFile(given)"],
  ["an empty job file", "an empty job file is named as one", "read.data.length === 0 && expected === null"],
  ["an empty file of a job that was open", "an empty job file is named as one", "read.data.length === 0 && expected === null", "read.data.length === 0"],
  ["the condition on an empty file", "an empty job file is named as one", ", and nothing else has touched the file, nothing", ", nothing"],
  ["a synced folder", "a folder is synced where the system can", "      fs.fsyncSync(folder);\n", ""],
  ["a folder that cannot be synced", "a folder is synced where the system can", "noFolderSync.includes(errorCode(error)) ? null : error", "null"],
  ["a system that cannot sync a folder", "a folder is synced where the system can", "noFolderSync.includes(errorCode(error)) ? null : error", "error"],
  ["folders on Windows", "a folder is synced where the system can", '  if (process.platform === "win32") return null;\n', ""],
  ["a regular file", "only a regular file that stays in place is read", "!named.isFile()"],
  ["the size of a file", "only a regular file that stays in place is read", "named.size > BigInt(limit)"],
  ["the file that was looked at", "only a regular file that stays in place is read", "!isUnchanged(named, info)"],
  ["a file that stays in place", "only a regular file that stays in place is read", "size !== Number(info.size) || !isUnchanged(info, fs.lstatSync(file, { bigint: true }))"],
  ["the checked file before it is moved", "cleanup removes the checked file, and only that one", "!isUnchanged(checked, fs.lstatSync(file, { bigint: true }))"],
  ["the checked file after it is moved", "cleanup removes the checked file, and only that one", "!isUnchanged(checked, moved)"],
  ["the members of an object", shared("with_an_unknown_member"), 'required.some((name) => !Object.hasOwn(value, name))\n      || Object.keys(value).some((name) => !required.includes(name) && !optional.includes(name))'],
  ["an empty text", other("an empty token"), 'typeof value !== "string" || !value) throw refused(`${what} must be a non-empty string`)', 'typeof value !== "string") throw refused(`${what} must be a non-empty string`)'],
  ["whole numbers", other("an epoch time as text"), 'typeof value !== "number" || !Number.isInteger(value) || value < 0'],
  ["the length of a member", other("a short seed"), "size !== null && decoded.length !== size"],
  ["a bare file name", other("a body outside the folder"), String.raw`typeof value !== "string" || !value || value === "." || value === ".." || /[/\\\0]/.test(value)`],
  ["the size of a job file", "a job file that does not parse carries nothing of itself", "raw.length > maxJobFile"],
  ["what an error says", "a job file that does not parse carries nothing of itself", 'if (document === undefined) throw refused("the job file is not JSON");', 'if (document === undefined) JSON.parse(raw.toString("utf8"));'],
  ["the version", shared("of_a_newer_version"), 'Object.hasOwn(document, "v") && document.v !== JOB_FILE_VERSION'],
  ["the batch id", shared("with_the_batch_id_of_another_batch"), "top.batch_id !== batchId"],
  ["the header's terms", shared("with_another_model"), "endpoint !== parsed.endpoint || model !== parsed.model || count !== parsed.count"],
  ["the header's result key", shared("with_a_result_key_the_header_does_not_name"), "resultKey.suite !== parsed.resultSuite || !resultKey.publicKey.equals(parsed.resultPublic)"],
  ["the state", other("an unknown state"), 'state !== "sealed" && state !== "accepted" && state !== "refused"'],
  ["the custom ids", other("a custom id that is no string"), "customIds.length !== parsed.count || ids.length !== parsed.count"],
  ["the epoch in the document", other("an epoch that the document does not name"), "epochs.find(({ epochId }) => epochId === epoch.id)", "epochs[0]"],
  ["the epoch's signing key", shared("with_an_epoch_whose_signing_key_is_not_the_documents"), "!named.resultSigningKey.equals(epoch.resultSigningKey)"],
  ["the epoch's times", shared("with_an_epoch_whose_times_are_not_the_documents"), "named.sealNotAfter !== epoch.sealNotAfter || named.openNotAfter !== epoch.openNotAfter"],
  ["the header's sealing key", shared("with_a_header_whose_sealing_key_the_epoch_does_not_hold"), "keys.length === 0"],
  ["the sealing key by its id", other("a sealing key that its id does not name"), 'keys.some(({ suite, publicKey }) => publicKey.length !== suiteInfo(suite).public\n      || keyId(suite, publicKey) !== parsed.keyId)'],
  ["what a sealed job holds", other("a sealed job without its body"), "body === null || receipt !== null || refusal !== null"],
  ["what an accepted job holds", shared("accepted_with_a_body"), "body !== null || refusal !== null"],
  ["the receipt", shared("with_a_receipt_that_does_not_verify"), "        verifyStoredReceipt(view, receipt);\n", ""],
  ["what a refused job holds", other("a refused job without its body"), "body === null || refusal === null || receipt !== null"],
  ["the refusal", other("a refusal in another spelling"), "        verifyStoredRefusal(view, refusal);\n", ""],
  ["one private half", other("neither a seed nor an external name"), 'Object.hasOwn(held, "private_seed") === Object.hasOwn(held, "external")'],
  ["the seed's public half", shared("x25519_seed_not_of_its_public_key"), "!publicFromSeed(record.suite, privateSeed).equals(record.publicKey)"],
  ["the replaced batch's id", shared("with_replaces_whose_id_is_not_its_header_and_enc"), "held.batch_id !== batchId"],
  ["a job that replaces itself", shared("replacing_itself"), "batchId === current"],
  ["the batch that a caller holds", "a job file is changed whole, and only while it holds its own job", "expected !== null && job.batchId !== expected"],
  ["the body's own name", "a job file is changed whole, and only while it holds its own job", "job.body !== null && job.body !== bodyFileName(file)"],
]);

// --- the create and the reads ------------------------------------------------------------

const engine = "internal/sealed-engine.ts";
group(engine, "sealed-batches", [
  ["a pause that would end too late", "a pause doubles up to 30 seconds", "machine.elapsed() + ms > deadline"],
  ["the clock after a pause", "a pause that ends late makes no further attempt", "return machine.elapsed() <= deadline;\n}", "return true;\n}"],
  ["the server's hint", "Retry-After: 7 is a floor under the pause", "Math.max(pause, (retryAfter ?? 0) * second)", "pause"],
  ["the client's own pause", "Retry-After: 0 is a floor under the pause", "Math.max(pause, (retryAfter ?? 0) * second)", "retryAfter === null ? pause : retryAfter * second"],
  ["a code that is not known", "a create that ends with a 500 may exist", "code === null || namedCodes.includes(code) ? code : unknownCode", "code"],
  ["the body that was sealed", "nothing is sent when, after the files were written, other bytes are in the body's place", "!sha256(read.data).equals(digest)"],
  ["the stored body's create", "a stored body that is another batch's create is not sent", "!header.equals(job.header) || !enc.equals(job.enc)"],
  ["the stored body's encapsulation", "a stored body that is another encapsulation is not sent", " || !enc.equals(job.enc)", ""],
  ["the body that is removed", "a file with the body's bytes that takes its name while the job is accepted stays", "held && isOneFile(original, held.info)", "held"],
  ["the job at its acceptance", "a job file that now holds another batch is not written", 'updateJobFile(place, job.batchId, (current) =>\n    current.state === "accepted" && (receipt', 'updateJobFile(place, readJobFile(place).batchId, (current) =>\n    current.state === "accepted" && (receipt'],
  ["the number of requests", "more than 50,000 requests are refused", "index >= maxRequests"],
  ["a request's form", "requests that cannot be sealed: a request that is no object", "!isRecord(request)"],
  ["a request's members", "requests that cannot be sealed: a request without a custom_id", 'typeof item.custom_id !== "string" || !isRecord(item.body)'],
  ["a number that JSON cannot say", "requests that cannot be sealed: a number that JSON cannot say", 'typeof value === "number" && !Number.isFinite(value)'],
  ["half of a surrogate pair", "requests that cannot be sealed: half of a surrogate pair", String.raw`/\p{Cs}/u.test(name) || (typeof value === "string" && /\p{Cs}/u.test(value))`],
  ["a batch without requests", "requests that cannot be sealed: none", "plaintexts.length === 0"],
  ["a batch without an API key", "a batch has no owner with no API key", "!apiKey"],
  ["the status of the key fetch", "without a sealing key nothing is sealed or left: the fetch is answered 503", "!answered(reply) || reply.status !== 200", "!answered(reply)"],
  ["one more key check", "when the evidence has gone stale at the decision", "again || !(error", "true || !(error"],
  ["only one more key check", "when the evidence has gone stale at the decision", "again || !(error", "!(error"],
  ["a disagreement is not asked about again", "an endless disagreement of two lists", ' || error.reason === "custody_list_conflict"', ""],
  ["a key answer that does not decode", "without a sealing key nothing is sealed or left: the fetch does not decode", "!answered(reply) && reply.undecoded"],
  ["a path that is tied to its call", "a path that ends with a separator or a dot names a folder", "[given, wholePath(given, from)]", "[given, given]"],
  ["both paths before a look at a folder", "a relative path has the system's error when the folder of the call is gone", "  const [paths, old] = [pathsOf(called), replaced && pathsOf(replaced)];\n  return [placeOf(...paths), old && placeOfJob(...old)];", "  return [placeOf(...pathsOf(called)), replaced && placeOfJob(...pathsOf(replaced))];"],
  ["the files of a new batch", "a file that exists is never written over", "if (!fs.existsSync(taken)) continue;", "continue;"],
  ["an empty file at a new batch's name", "where there are no hard links, what an ended create left is empty", "info?.isFile() && info.size === 0n"],
  ["the folder of the body", "when the body has its name and the folder cannot be synced", "const unsynced = syncFolder(place.body);", "const unsynced = null;"],
  ["the folder of the job file", "when the job file has its name and the folder cannot be synced", "unsynced ?? syncFolder(place.file)", "unsynced"],
  ["the folder of a stored body", "a stored body is sent again only once its folder is synced", '    requireSynced(syncFolder(place.file), place, "This call sent nothing");\n', ""],
  ["the size of the body", "a body over 10 MiB is refused before the key is fetched", "fitting < count"],
  ["the packages before anything is fetched", "a check that cannot be made here refuses before anything is fetched", "  await machine.checker.ready();\n", ""],
  ["nothing is left of a create that failed", "without a sealing key nothing is sealed or left", "    written.discard();\n", ""],
  ["the body goes with a job file that got no name", "a file that appears while the key is checked", "    if (!holds(place.file, encoded)) removeBody(place.body, job, original);\n", ""],
  ["the body on disk", "nothing is sent when, after the files were written, the body is gone", 'if (stored === null) throw new SealedJobFileError("the body just sealed is gone", "body_missing", place.body);', "if (stored === null) return job;"],
  ["the body that was written", "nothing is sent when, after the files were written, another file has the body's bytes", "!isOneFile(original, stored.info)"],
  ["the job file before the first send", "nothing is sent when, after the files were written, the job file holds something else", 'if (!holds(place.file, encoded)) {\n    throw new SealedJobFileError("the job file changed', 'if (false) {\n    throw new SealedJobFileError("the job file changed'],
  ["the owner of a stored body", "a stored body goes only with its owner's key", "ownerOf(call) !== viewOf(job).parsed.owner"],
  ["an accepted job is not sent again", "a later process sends the stored body", 'if (job.state === "accepted") return job;', ""],
  ["the key of each attempt", "a create whose key changes between attempts sends no more", 'sameKey(call, place, first ? "first" : "later");', ""],
  ["the key of a read inside a create", "the read after a refusal, or without the body", '  sameKey(call, place, bodyMissing ? "body_missing" : "later");\n', ""],
  ["the first attempt alone settles an unknown field", "after a lost answer, a gateway that does not know the seal block", "throw notTaken(file, first);", "throw notTaken(file, true);"],
  ["the field that is not known", "a 400 about another field does not say", 'memberOf(error, "param") === "seal" && ', ""],
  ["the code of a field that is not known", "a 400 about another code does not say", 'code === "bad_request" && sealIsUnknown(reply)', "true"],
  ["a reason that is an error of a detail", "an abort ends the wait for a result key that is kept elsewhere", "    call.signal?.throwIfAborted(); // the caller's reason can be an error of this kind too\n", ""],
  ["the size of a 400", "a 400 over its limit is not read for a code", "body.length > MAX_REJECTED_ANSWER_BYTES"],
  ["a signed refusal looks for the batch", "after a signed refusal, a receipt found by the id", "        if (found) return accept(place, job, found.receipt);\n        const { refusal }", "        const { refusal }"],
  ["an acceptance that is saved while a refusal is written", "an acceptance that another program saves while a refusal is written", 'current.state === "accepted" ? null : { ...current, state: "refused", refusal, receipt: null }', '({ ...current, state: "refused", refusal, receipt: null })'],
  ["a refused job accepted meanwhile", "a job accepted meanwhile by another process is not moved back", 'if (after.state === "accepted") return after;', ""],
  ["an acceptance right before the body goes", "the body stays when the job file does not say accepted", ' && readJobFile(place, job.batchId).state === "accepted") {', ") {"],
  ["a job not taken, accepted meanwhile", "a job accepted meanwhile by another process is not moved back", 'if (current.state === "accepted") return current; // another sending', "// another sending"],
  ["the hint of a gateway that is busy", "Retry-After on a 409 moves nothing", "status !== null && isBusy(status) ? retryAfterOf(reply) : null", "retryAfterOf(reply)"],
  ["evidence that says it is sealed", "after a signed refusal, a read that does not say that it is sealed", 'memberOf(document, "sealed") !== true'],
  ["an abort before the requests are taken", "an abort while the check's packages are looked for", "  call.signal?.throwIfAborted(); // the requests may come from something that can be read only once\n", ""],
  ["the key of a create's requests", "a create goes with the key that it was checked with", "...(call.apiKey === null ? {} : { apiKey: call.apiKey }),\n  };\n  let pause", "};\n  let pause"],
]);
group(engine, "sealed-batch-reads", [
  ["the summary of a finished job", "a summary that fails its check is refused", "({ summary } = checkSummary(summaryFromRead(document), view));", "summary = Object(memberOf(document, \"final\"));"],
  ["a receipt that is kept", "a receipt that is verified later is added", "(receipt === null || current.receipt !== null) ? null", "receipt === null ? null"],
  ["a read that is made again", "a read is made again after a 503", "![429, 502, 503, 504].includes(reply.status)", "true"],
  ["a read of a job that has not ended", "a job that has not ended has no results yet", '!isRecord(document) || !Object.hasOwn(document, "final")'],
  ["the checks before the first result", "nothing is given of a set with a missing answer", "({ answers } = checkAnswers(parts.summary, parts.answers, view));", "({ answers } = parts);"],
  ["what an unverified status says", "a status that the library does not name reaches no error", 'namedStatuses.includes(status.status) ? status.status : "unknown"', "status.status"],
  ["the replaced batch's own key", "the replaced batch is checked with its own epoch's key", "signingPublic: resultSigningKey });\n  const found", "signingPublic: readJobFile(place).epoch.resultSigningKey });\n  const found"],
  ["the replaced job's file", "the replaced batch's job file is looked for", "return old.epoch.id === epochId && old.epoch.resultSigningKey.equals(resultSigningKey);", "return true;"],
  ["a replaced job that is accepted", "only a job that is not known to be accepted can be replaced", 'old.state === "accepted"'],
  ["the replaced job once more", "a job that is accepted, or changes, while its replacement is prepared", "    if (replaces !== null && replaced !== null) stillReplaceable(replaces, replaced);\n", ""],
  ["the replaced job is the same", "a job that is accepted, or changes, while its replacement is prepared", "now.batchId !== before.batchId || now.epochId !== before.epochId\n      || !now.resultSigningKey.equals(before.resultSigningKey)"],
  ["the job of a job object", "a job object never follows a file that now holds another batch", "results: (call) => results(call, place, id)", "results: (call) => results(call, place, readJobFile(place).batchId)"],
  ["a missing external key", "a result key kept elsewhere", "external === null) {\n    throw new SealedJobFileError(`the job's result key", "false) {\n    throw new SealedJobFileError(`the job's result key"],
  ["the signal of a pause", "an abort during a pause ends it at once, and nothing more is asked", "await machine.sleep(ms, signal);", "await machine.sleep(ms, null);"],
  ["the clock before another read", "reading the job file again before a read takes", "      inTime = machine.elapsed() <= deadline;\n", ""],
  ["the gateway's hint for the next read", "wait pauses for as long as the gateway says", "pauseFor(status.retryAfter, pause)", "pause"],
  ["an abort between two results", "an abort between two results ends the iteration", "    call.signal?.throwIfAborted(); // since the answer before was given\n", ""],
  ["an abort while an answer is opened", "an abort while an answer is opened gives nothing of it", "      call.signal?.throwIfAborted(); // while this one was opened, whatever came of it\n", ""],
  ["a reason that is an error of an answer", "a reason that is an error of this library's own", "    } finally {\n      call.signal?.throwIfAborted(); // while this one was opened, whatever came of it\n    }\n", "      call.signal?.throwIfAborted();\n    } finally {}\n"],
  ["the folder of a replaced job's file", "the replaced batch's job file is looked for", "path.dirname(place.file) + path.sep + jobFile", "path.join(path.dirname(place.file), jobFile)"],
  ["the caller's own copy of a report", "a report is the caller's own copy", "return { ...report, jobFileFound };", "return Object.assign(report, { jobFileFound });"],
]);

// --- Pool orders ---------------------------------------------------------------------------

const gatewayJob = "a Pool job that the gateway made is sent, followed and read: pool-x25519-expired";
const readmeOrder = "the README's Pool order runs as it stands";
const term = (name) => `the error for a Pool order with ${name} names the term, and says what may be there`;
const namesAlone = "an error names only what the caller gave, and has rules for Pool orders alone";
const notNow = "a Pool order that is not taken now can go later, as the same bytes";
const sentBefore = (sender) => `a Pool order that ${sender} may have sent before is not denied, and a read says that it is running`;
const meanwhile = (what) => `a Pool order that another call made meanwhile is not denied: it recorded ${what}`;
const switchedOff = 'code === "sealed_pool_unavailable" && param === "pool"';
group(engine, "sealed-pool", [
  ["how long a Pool order can be read", "an answer that the time for reading a Pool order is over is told as the end of 25 days", "isPoolBatch(batchId) ? 25 : 28", "28"],
  ["how long a managed batch can be read", "an answer that the time for reading a managed batch is over is told as the end of 28 days", "isPoolBatch(batchId) ? 25 : 28", "25"],
  ["the header of a read", gatewayJob, '"TR-Sealed-Header": view.header.toString("base64"), ', ""],
  ["the encapsulation of a read", gatewayJob, ', "TR-Sealed-Enc": view.enc.toString("base64")', ""],
  ["the batch of a read", gatewayJob, "path: `${batchesPath}/${view.batchId}`", "path: batchesPath"],
  ["the receipt of a job that runs", "another job's receipt does not verify for a Pool job that runs", "receiptVerified = receipt !== null;", "receiptVerified = true;"],
  ["a pool without its form", "a pool with no max_price is refused before anything is sealed or sent", "poolAsSent(batch.pool)", "batch.pool as unknown as Pool"],
  ["the refused term in the message", term("no on_deadline"), '(param === null ? "" : `, param ${param}`)', '""'],
  ["what may be there", term("no on_deadline"), "hint = ` ${rule} The model", "hint = ` The model"],
  ["what a change of a term needs", term("a max_price without its sign"), "rule !== undefined && isPoolBatch(batchId)"],
  ["the rule for a model", namesAlone, '["model", \'A Pool order', '["grade", \'A Pool order'],
  ["the rule for a price", term("a max_price without its sign"), '["pool.max_price", ', '["pool.price", '],
  ["the form of a time", term("a finish_within under a minute"), '"A sealed Pool order takes a finish_within from 60 seconds to three days, as a whole number with "\n    + \'s, m, h or d ("4h", say), and', '"A sealed Pool order takes a finish_within from 60 seconds to three days, "\n    + \'and'],
  ["the rules are for Pool orders", namesAlone, "rule !== undefined && isPoolBatch(batchId)", "rule !== undefined"],
  ["the names that go into an error", namesAlone, '(param === "pool" || poolTakes.has(param))', "true"],
  ["a refused term is no order to send later", term("a finish_within over three days"), switchedOff, 'code === "sealed_pool_unavailable" && param !== null'],
  ["an answer about the form of the pool", namesAlone, switchedOff, 'param === "pool"'],
  ["an order that is not taken now", notNow, switchedOff],
  ["an earlier attempt of the same create", sentBefore("this call"), 'first && current.state === "sealed"', 'isNew && current.state === "sealed"'],
  ["an earlier create of a stored body", sentBefore("another call"), "for (let first = isNew; ;", "for (let first = true; ;"],
  ["a refusal that another call recorded", meanwhile("a refusal"), 'first && current.state === "sealed"', "first"],
  ["an acceptance that another call recorded", meanwhile("its acceptance"), 'if (current.state === "accepted") return current; // another sending', 'if (current.state === "accepted" && outcome.kind === "not_taken") return current; // another sending'],
  ["what may have been sent by another call", meanwhile("nothing"), '"refresh() the job first, once no other call is working on its job file. The job file and', '"The job file and'],
  ["a second charge", sentBefore("another call"), "once no other call is working on its job file. ${mayExist}", "once no other call is working on its job file."],
  ["the param of an order that is not taken now", notNow, 'reason, "stopped", file, 400, "pool")', 'reason, "stopped", file, 400)'],
  ["the param of an order that may have been sent before", sentBefore("this call"), 'reason, file, 400, "pool")', "reason, file, 400)"],
  ["the param of a refused term", term("another min_privacy"), "reason, kind, file, status, param)", "reason, kind, file, status)"],
  ["the answer to a repeated create", "a repeated create of a Pool order gives the job when the order is in_progress", "status === 200 || status === 202", "status === 202"],
  ["what to do without the stored body", "with the stored body gone, a refresh says what the gateway answers", ': refresh() the job to see "\n    + "what the gateway says of it"', '"'],
]);
group("internal/sealed-errors.ts", "sealed-pool", [
  ["the param of an error", term("no on_deadline"), "this.param = param;", "this.param = null;"],
  ["the param of an uncertain create", sentBefore("another call"), '"uncertain", jobFile, statusCode, param)', '"uncertain", jobFile, statusCode)'],
]);
group(finished, "sealed-pool", [
  ["the run of each answer", gatewayJob, "checked.runs[answer.index]", "checked.runs[0]"],
]);
group(formats, "sealed-pool", [
  ["what a stored order's min_privacy means when it is left out", gatewayJob, 'min_privacy: "confidential", ...terms', 'min_privacy: "any", ...terms'],
]);
group("internal/sealed-create.ts", "sealed-pool", [
  ["what a new order's min_privacy means when it is left out", readmeOrder, 'privacy ?? "confidential"', 'privacy ?? "any"'],
]);

const facade = "batches.ts";
const plainPool = "a pool that is no plain object is refused, sealed or not, and nothing is sent or written";
const callsPool = "the terms are those of the call, from any plain object";
group(facade, "sealed-pool", [
  ["a pool that is no plain object", plainPool, "prototype !== null && !isRootPrototype(prototype)"],
  ["a pool that is left out", plainPool, "if (pool == null) return null;", "if (!pool) return null;"],
  ["a pool that inherits a term", plainPool, 'isRecord(prototype) && Object.hasOwn(prototype, "isPrototypeOf")', "isRecord(prototype) && Object.getPrototypeOf(prototype) === null"],
  ["a pool of a built-in kind", plainPool, 'Object.prototype.toString.call(pool) === "[object Object]"', "isRecord(pool)"],
  ["a pool that is an array without a prototype", plainPool, 'Object.prototype.toString.call(pool) === "[object Object]"', 'typeof pool === "object"'],
  ["a pool of another realm", callsPool, 'Object.hasOwn(prototype, "isPrototypeOf")', "prototype === Object.prototype"],
  ["a pool without a prototype", callsPool, "prototype !== null && ", ""],
  ["the call's own copy of the terms", callsPool, "return { ...pool };", "return pool;"],
]);
group(facade, "sealed-batches", [
  ["a bare key fetch", "the sealing key is fetched without anything of the client's", "  if (anonymous) {\n    // Like", "  if (false) {\n    // Like"],
  ["a redirect", "no redirect is followed", 'method, redirect: "manual"', "method"],
  ["the body of a refused key answer", "nothing of a refused key answer's body is read", "anonymous && status !== 200"],
  ["user information in a URL", "a URL with user information is asked nothing", "username || password"],
  ["the batch's own key", "a create goes with the key that it was checked with", "apiKey ?? client.apiKey", "client.apiKey"],
  ["a default header with another key", "a create carries the client's headers, and no other key", '    sent.delete("x-api-key");\n', ""],
  ["a call that is given up", "a call that is given up ends with the signal's reason", "    signal?.throwIfAborted();\n    const { code, name }", "    const { code, name }"],
  ["what a failure may say", "a failure is named by its kind, and nothing of it is quoted", "failure: code ?? name,", "failure: String(error),"],
  ["an answer that does not decode", "over a real connection, a key answer that does not decode", "decoderCode.test(code)", "false"],
  ["a fetch that does not listen to an abort", "an abort ends the wait for an answer to the sealing key", "await unlessAborted(sent, signal, ({ body }) => { letGo(body); })", "await sent"],
  ["an answer that comes after an abort", "an abort ends the wait for an answer to a create", ", ({ body }) => { letGo(body); })", ")"],
  ["the folder at the call", "a relative path starts in the folder that the process is in at the call", "    const folder = process.cwd();\n    return () => folder;", "    return () => process.cwd();"],
  ["a folder that is gone at the call", "a relative path has the system's error when the folder of the call is gone", "return () => { throw error; };", "return () => null;"],
  ["a URL at the call", "a relative path starts in the folder that the process is in at the call", "file instanceof URL ? new URL(file) : file", "file"],
  ["an abort before a call", "a call whose signal has fired gets its reason", "  stop?.throwIfAborted();\n", ""],
  ["an abort while the engine is loaded", "an abort right after the call counts before", "    call.signal?.throwIfAborted();\n    let place;", "    let place;"],
  ["an abort before a request goes out", "an abort while the headers are built sends nothing", "  signal?.throwIfAborted();\n  try {", "  try {"],
  ["a time that is no number", "what does not go together is refused by name", 'typeof allowed !== "number" || !(allowed >= 0)'],
  ["a new batch's members", "what does not go together is refused by name", "endpoint != null || model != null || requests != null"],
  ["members without a new batch", "what does not go together is refused by name", "extra.length > 0"],
]);
group(facade, "unsealed-batches", [
  ["a private model's connection", "a private model is never sent on an ordinary connection", "!client.gatewayPolicy && needsVerifiedInference(client.baseUrl, body)"],
  ["the connection of a client with a policy", "a policy that cannot be met is no lost answer", "client.gatewayPolicy ? verifiedInference(url, init, client.gatewayPolicy) : client.fetch(url, init)", "client.fetch(url, init)"],
  ["a policy that is not met", "a policy that cannot be met is no lost answer", "code === null && client.gatewayPolicy && !anonymous"],
  ["the form of an id in a path", "an unsealed batch is read by its id, and nothing else goes into the path", 'typeof id !== "string" || !/^batch_(pool_)?[0-9a-f]{32}$/.test(id)'],
]);

// --- an abort, on every connection ------------------------------------------------------------

group("internal/abort.ts", "abort", [
  ["an abort during the wait", "an abort ends the wait with the signal's own reason", '  signal.addEventListener("abort", stop, { once: true });\n', ""],
  ["an abort before the wait", "an abort ends the wait with the signal's own reason", "  if (signal.aborted) stop();\n", ""],
  ["the listener after the wait", "work is waited for, with a signal and without one", '  signal.removeEventListener("abort", stop);\n', ""],
  ["an abort at the moment the work ends", "an abort counts also when the work ends at the same moment", "  signal.throwIfAborted();\n", ""],
  ["what comes after an abort", "what comes after an abort goes to .drop. alone", "  if (signal.aborted) result.then(drop).catch(() => {});\n", ""],
  ["a failure after an abort", "what comes after an abort goes to .drop. alone", ".catch(() => {})", ""],
]);
group("internal/body.ts", "sealed-batches", [
  ["the bytes that are read", "no more of an answer to the key fetch is read", "size <= limit;", ";"],
  ["a stream that does not listen to an abort", "an abort ends the reading of an answer to a create", "await unlessAborted(reader.read(), signal)", "await reader.read()"],
  ["a stream that does not end", "a stream that does not end when it is cancelled holds nothing up", "    letGo(reader);\n", "    await reader.cancel();\n"],
]);
group("internal/body.ts", "attestation", [
  ["a body of another library", "key set: an answer that is no success is given back unread", "(async () => rest?.cancel?.())().catch(() => {});", "rest?.cancel?.().catch(() => {});"],
]);
const setUp = (step) => `an abort ends the set-up of a session during the ${step}`;
group("session.ts", "session", [
  ["an abort before the set-up", setUp("handshake"), "  signal?.throwIfAborted();\n", ""],
  ["an abort in the handshake", setUp("handshake"), "await unlessAborted(waitForSecureConnect(socket, timeoutMs), signal);", "await waitForSecureConnect(socket, timeoutMs);"],
  ["an abort before the attestation response", setUp("attestation response"), "      timeoutMs,\n    }), signal);", "      timeoutMs,\n    }), null);"],
  ["the signal of the key set", setUp("fetch of the key set"), "      jwksUrl,\n      signal,\n", "      jwksUrl,\n"],
  ["an error that nobody else can hear", "a connection that is reset while the key set is fetched", '  socket.on("error", onError);\n', ""],
  ["an abort in the check of the token", "an abort closes the connection though the token's signature is still being checked", "await unlessAborted(checking, signal)", "await checking"],
  ["an abort in the last look at the socket", setUp("last look at the socket"), "await unlessAborted(assertSocketPinnable(socket, socketState), signal);", "await assertSocketPinnable(socket, socketState);"],
]);
group("attestation.ts", "session", [
  ["the signal of the key set's fetch", setUp("fetch of the key set"), "signal ? fetcher(url, { signal }) : fetcher(url)", "fetcher(url)"],
]);
group("attestation.ts", "attestation", [
  ["an abort before the key set's fetch", "key set: a signal that has fired already calls no fetch", "  signal?.throwIfAborted();\n", ""],
  ["an abort in the key set's fetch", "key set: an abort does not wait for a fetch that does not listen", "await unlessAborted(sent, signal, ({ body }) => { letGo(body); })", "await sent"],
  ["a key set that comes after an abort", "key set: an abort does not wait for a fetch that does not listen", "sent, signal, ({ body }) => { letGo(body); })", "sent, signal)"],
  ["an abort in the key set's body", "key set: an abort gives its stream back", 'if (!signal || typeof response.body?.getReader !== "function")', "if (true)"],
  ["a key set without a stream", "key set: it is read the same with a signal and without one", 'if (!signal || typeof response.body?.getReader !== "function")', "if (!signal)"],
  ["a letter of the key set in two parts", "key set: it is read the same with a signal and without one", "decoder.decode(chunk, { stream: true })", "decoder.decode(chunk)"],
  ["half a letter at the end of the key set", "key set: it is read the same with a signal and without one", "text + decoder.decode()", "text"],
  ["a key set without a global Response", "key set: a fetch of the caller's is enough where there is no global Response", "return JSON.parse(text + decoder.decode());", "return new Response(new Blob([text + decoder.decode()])).json();"],
  ["an unsuccessful answer with the key set", "key set: an answer that is no success is given back unread", "    letGo(response.body);\n", ""],
]);
const deaf = "an abort does not wait for a verification that does not listen to it";
group("internal/verified-inference.ts", "session", [
  ["the signal of a session's set-up", deaf, "policy, ...(init.signal ? {signal: init.signal} : {})});\n  // A session", "policy});\n  // A session"],
  ["an abort in a session's set-up", deaf, "await unlessAborted(opened, init.signal, late => { late.socket.destroy(); })", "await opened"],
  ["a session that comes after an abort", deaf, "init.signal, late => { late.socket.destroy(); })", "init.signal)"],
  ["the signal of a request on a session", "an abort closes a verified connection while the answer to its request is awaited", "Object.fromEntries(headers), ...(init.signal ? {signal:init.signal} : {})}", "Object.fromEntries(headers)}"],
]);

export const sealedMutations = rows;
