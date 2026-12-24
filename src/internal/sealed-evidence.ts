// What a client checks of the sealing key before it seals, on evidence that it
// is given. sealed-trust.ts fetches the evidence, and sealed-custody.ts checks
// the signature of the custody list. The steps, as SealingKeyError.step counts them:
//
//   1  The answer to GET /sealing-key and its form.
//   2  The attestation token: its signature by Google's key set, the issuer, the
//      audience, its times and the claims of a production Confidential Space.
//   3  The token's one nonce is the binding of the exact document bytes, and the
//      document is in its form.
//   4  A signed custody list: not expired, not issued ahead of the clock or of
//      its log time, and no older than the list that the document names.
//   5  The token's image digest is on that list.
//   6  The preferred epoch can still be sealed to, with a minute to spare.
//
// decideThen makes the one final decision to seal, at a fresh reading of the
// clock, with every rule that time can change applied again.
import { Buffer, isAscii, isUtf8 } from "node:buffer";
import { createPublicKey, verify } from "node:crypto";
import { isRecord } from "./records.js";
import { labelled } from "./sealed-create.js";
import { SealingKeyError } from "./sealed-errors.js";
import { decodeBase64, keyId, memberOf, sha256, suiteInfo, type Json } from "./sealed-formats.js";
import { integerJson } from "./sealed-json.js";

export type Step = SealingKeyError["step"];

const audience = "trustedrouter-sealing-key-v1";
const attestationKind = "gcp-cs-jwt";
const hardwareModels: readonly unknown[] = ["GCP_AMD_SEV", "GCP_AMD_SEV_ES", "GCP_INTEL_TDX"];
export const MAX_ENVELOPE_BYTES = 1024 * 1024;
const maxToken = 64 * 1024;
export const MAX_CUSTODY_LIST_BYTES = 16 * 1024;
const maxListDigests = 64;
const maxListLifetime = 15 * 86_400;
const maxListSkew = 300;
const maxTokenSkew = 60;
const maxTokenAge = 2 * 3600;
const sealWindowSpare = 60;
const maxSafe = 2 ** 53;

/** Who may have minted a sealing-key token. Compiled in, not an option. */
const issuer = "https://confidentialcomputing.googleapis.com";
const projectNumber = "44325983244";
const serviceAccount = "quill-workload@quill-cloud-proxy.iam.gserviceaccount.com";

export function refuse(step: Step, reason: string, message: string): SealingKeyError {
  return new SealingKeyError(`sealing key check ${step} refused (${reason}): ${message}`, reason, step);
}

/** One JSON object of at most `limit` bytes, with no member given twice. */
export function strictObject(raw: Buffer, limit: number, step: Step, reason: string, what: string): Json {
  if (raw.length > limit) throw refuse(step, reason, `${what} exceeds ${limit} bytes`);
  const value = isUtf8(raw) ? integerJson(raw.toString("utf8"), true) : undefined;
  if (!isRecord(value)) throw refuse(step, reason, `${what} is not one JSON object`);
  return value;
}

export function safeInteger(value: unknown, step: Step, reason: string, what: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > maxSafe) {
    throw refuse(step, reason, `${what} must be an integer from 0 to 2^53`);
  }
  return value;
}

function nonEmpty(value: unknown, step: Step, reason: string, what: string): string {
  if (typeof value !== "string" || !value) throw refuse(step, reason, `${what} must be a non-empty string`);
  return value;
}

function base64(value: unknown, step: Step, reason: string, what: string): Buffer {
  try {
    return decodeBase64(value, what);
  } catch {
    throw refuse(step, reason, `${what} is not canonical base64`);
  }
}

function base64url(segment: string, reason: string): Buffer {
  const decoded = Buffer.from(segment, "base64url");
  if (!segment || decoded.toString("base64url") !== segment) throw refuse(2, reason, "not canonical base64url");
  return decoded;
}

function hexDigits(value: unknown, digits: 32 | 64, step: Step, reason: string, what: string): string {
  if (typeof value !== "string" || value.length !== digits || /[^0-9a-f]/.test(value)) {
    throw refuse(step, reason, `${what} must be ${digits} lowercase hex digits`);
  }
  return value;
}

function imageDigest(value: unknown, step: Step, reason: string, what: string): string {
  if (typeof value !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value)) {
    throw refuse(step, reason, `${what} is not a sha256 image digest`);
  }
  return value;
}

function hasFields(value: Json, names: readonly string[]): boolean {
  return Object.keys(value).length === names.length && names.every((name) => Object.hasOwn(value, name));
}

/** The binding of a document's exact bytes, which is the token's nonce. */
export function documentBinding(document: Buffer): string {
  return sha256(labelled("sealing-key-document", document)).toString("hex");
}

// --- step 1, and the document ----------------------------------------------------

export interface SealingKeyEnvelope {
  document: Buffer;
  att: string;
}

export function parseEnvelope(raw: Buffer): SealingKeyEnvelope {
  const value = strictObject(raw, MAX_ENVELOPE_BYTES, 1, "invalid_envelope", "the /sealing-key answer");
  if (!hasFields(value, ["document", "att", "att_kind"])) {
    throw refuse(1, "invalid_envelope", "the answer must hold exactly document, att, att_kind");
  }
  if (value.att_kind !== attestationKind) {
    throw refuse(1, "invalid_att_kind", `att_kind must be ${attestationKind}`);
  }
  const att = nonEmpty(value.att, 1, "invalid_envelope", "att");
  return { document: base64(value.document, 1, "invalid_envelope", "document"), att };
}

export interface EpochKey {
  keyId: string;
  suite: string;
  publicKey: Buffer;
}

export interface SealingEpoch {
  epochId: string;
  createdAt: number;
  sealNotAfter: number;
  openNotAfter: number;
  keys: EpochKey[];
  resultSigningKey: Buffer;
  preferred: boolean;
}

export interface SealingKeyDocument {
  asOf: number;
  custodyListIssuedAt: number;
  custodyListSha256: string;
  epochs: SealingEpoch[];
}

const badDocument = (message: string) => refuse(3, "invalid_document", message);

function epochOf(value: unknown): SealingEpoch {
  if (!isRecord(value)) throw badDocument("an epoch must be an object");
  const read = (name: string) => memberOf(value, name);
  const integer = (name: string) => safeInteger(read(name), 3, "invalid_document", name);
  const epochId = hexDigits(read("epoch_id"), 32, 3, "invalid_document", "epoch_id");
  const [createdAt, sealNotAfter, openNotAfter] =
    [integer("created_at"), integer("seal_not_after"), integer("open_not_after")];
  if (!(createdAt < sealNotAfter && sealNotAfter < openNotAfter)) throw badDocument("an epoch's times are out of order");
  const raw = read("keys");
  if (!Array.isArray(raw) || raw.length === 0) throw badDocument("an epoch's keys must be a non-empty list");
  const keys = raw.map((key: unknown): EpochKey => {
    if (!isRecord(key)) throw badDocument("an epoch key must be an object");
    return {
      keyId: hexDigits(memberOf(key, "key_id"), 32, 3, "invalid_document", "key_id"),
      suite: nonEmpty(memberOf(key, "suite"), 3, "invalid_document", "suite"),
      publicKey: base64(memberOf(key, "public_key"), 3, "invalid_document", "public_key"),
    };
  });
  const preferred = Object.hasOwn(value, "preferred") ? value.preferred : false;
  if (typeof preferred !== "boolean") throw badDocument("preferred must be true or false");
  // Three members that nothing here uses, held to their form all the same.
  nonEmpty(read("rule"), 3, "invalid_document", "rule");
  imageDigest(read("genesis_digest"), 3, "invalid_document", "genesis_digest");
  integer("genesis_list_issued_at");
  const signing = read("result_signing_key");
  if (memberOf(signing, "alg") !== "Ed25519") throw badDocument("result_signing_key must be an Ed25519 key");
  const resultSigningKey = base64(memberOf(signing, "public_key"), 3, "invalid_document", "result_signing_key");
  if (resultSigningKey.length !== 32) throw badDocument("result_signing_key must be 32 bytes");
  return { epochId, createdAt, sealNotAfter, openNotAfter, keys, resultSigningKey, preferred };
}

/** The published document. Members that it does not know are ignored. */
export function parseSealingKeyDocument(document: Buffer): SealingKeyDocument {
  const value = strictObject(document, MAX_ENVELOPE_BYTES, 3, "invalid_document", "the sealing-key document");
  if (memberOf(value, "v") !== 1) throw badDocument("the document's v must be 1");
  const custody = memberOf(value, "custody_list");
  if (!isRecord(custody)) throw badDocument("custody_list must be an object");
  const sha = hexDigits(memberOf(custody, "sha256"), 64, 3, "invalid_document", "custody_list.sha256");
  const raw = memberOf(value, "epochs");
  if (!Array.isArray(raw)) throw badDocument("epochs must be a list");
  const epochs = raw.map(epochOf);
  if (epochs.filter(({ preferred }) => preferred).length > 1) throw badDocument("at most one epoch may be preferred");
  if (new Set(epochs.map(({ epochId }) => epochId)).size !== epochs.length) throw badDocument("an epoch is named twice");
  return {
    asOf: safeInteger(memberOf(value, "as_of"), 3, "invalid_document", "as_of"),
    custodyListIssuedAt: safeInteger(memberOf(custody, "issued_at"), 3, "invalid_document", "custody_list.issued_at"),
    custodyListSha256: sha, epochs,
  };
}

// --- step 2: the attestation token --------------------------------------------------

export interface TokenTimes {
  iat: number;
  exp: number;
  nbf: number | null;
}

export interface TokenClaims extends TokenTimes {
  imageDigest: string;
  nonce: string;
}

const toInteger = (raw: Buffer) => BigInt(`0x${raw.toString("hex") || "0"}`);

// The key that the token's header names, from the key set and never from the token.
function rsaVerifies(keySet: unknown, kid: string, input: Buffer, signature: () => Buffer): boolean {
  const listed = memberOf(keySet, "keys");
  const keys: unknown[] = Array.isArray(listed) ? listed : [];
  const key = keys.find((entry) => isRecord(entry) && memberOf(entry, "kid") === kid);
  if (key === undefined) throw refuse(2, "unknown_kid", "the token names a key that is not in the key set");
  const [kty, n, e] = [memberOf(key, "kty"), memberOf(key, "n"), memberOf(key, "e")];
  if (typeof n !== "string") throw refuse(2, "invalid_jwk", "the key's modulus");
  const modulus = toInteger(base64url(n, "invalid_jwk"));
  const bits = modulus === 0n ? 0 : modulus.toString(2).length;
  if (bits < 2048) throw refuse(2, "rsa_key_too_small", `an RSA key of ${bits} bits`);
  if (bits > 16_384) throw refuse(2, "invalid_jwk", `an RSA key of ${bits} bits`);
  const signed = signature();
  if (kty !== "RSA" || typeof e !== "string" || !keys.every(isRecord)) return false;
  const exponent = toInteger(Buffer.from(e, "base64url"));
  if (exponent < 3n || exponent % 2n === 0n) return false;
  try {
    return verify("RSA-SHA256", input, createPublicKey({ key: { kty, n, e }, format: "jwk" }), signed);
  } catch {
    return false;
  }
}

/** Every rule on a token's times. decideThen applies them again. */
export function checkTokenTimes({ exp, iat, nbf }: TokenTimes, now: number): void {
  if (exp <= now) throw refuse(2, "token_expired", "the token's exp is not in the future");
  if (iat > now + maxTokenSkew) throw refuse(2, "token_from_future", "the token's iat is more than 60s ahead");
  if (now - iat > maxTokenAge) throw refuse(2, "token_too_old", "the token's iat is older than 2 hours");
  if (nbf !== null && nbf > now + maxTokenSkew) {
    throw refuse(2, "token_not_yet_valid", "the token's nbf is more than 60s ahead");
  }
}

/** The signature first, then every claim at its documented place. */
export function verifyToken(token: string, keySet: unknown, now: number): TokenClaims {
  const raw = Buffer.from(token);
  if (!isAscii(raw)) throw refuse(2, "invalid_token", "the token is not ASCII");
  if (raw.length > maxToken) throw refuse(2, "token_too_large", `the token exceeds ${maxToken} bytes`);
  const parts = token.split(".");
  const [head = "", claims = "", signature = ""] = parts;
  if (parts.length !== 3 || !head || !claims || !signature) {
    throw refuse(2, "invalid_token", "a compact JWT has 3 non-empty segments");
  }
  const header = strictObject(base64url(head, "invalid_token_header"), maxToken, 2, "invalid_token_header",
    "the token header");
  if (Object.hasOwn(header, "crit")) {
    throw refuse(2, "unsupported_critical_header", "a critical JWT header is refused");
  }
  if (memberOf(header, "alg") !== "RS256") throw refuse(2, "invalid_token_alg", "the token's alg must be RS256");
  const kid = memberOf(header, "kid");
  if (typeof kid !== "string" || !kid) throw refuse(2, "missing_kid", "the token header must name a kid");
  if (!rsaVerifies(keySet, kid, Buffer.from(`${head}.${claims}`), () => base64url(signature, "invalid_signature"))) {
    throw refuse(2, "invalid_signature", "the token's RS256 signature does not verify");
  }
  return checkClaims(strictObject(base64url(claims, "invalid_token_payload"), maxToken, 2, "invalid_token_payload",
    "the token's claims"), now);
}

function checkClaims(payload: Json, now: number): TokenClaims {
  const claim = (name: string) => memberOf(payload, name);
  const holds = (value: unknown, entry: string) => Array.isArray(value) && value.includes(entry);
  // One string, or a list of exactly one.
  const single = (value: unknown): unknown => Array.isArray(value) && value.length === 1 ? value[0] : value;
  if (claim("iss") !== issuer) throw refuse(2, "invalid_issuer", "an unexpected token issuer");
  if (single(claim("aud")) !== audience) throw refuse(2, "invalid_audience", `the audience must be ${audience}`);
  const time = (name: string) => safeInteger(claim(name), 2, "invalid_token_time", name);
  const times = { exp: time("exp"), iat: time("iat"), nbf: Object.hasOwn(payload, "nbf") ? time("nbf") : null };
  checkTokenTimes(times, now);
  const nonce = single(claim("eat_nonce"));
  if (typeof nonce !== "string" || !/^[0-9a-f]{64}$/.test(nonce)) {
    throw refuse(2, "invalid_nonce", "eat_nonce must be one string of 64 lowercase hex");
  }
  if (claim("swname") !== "CONFIDENTIAL_SPACE") {
    throw refuse(2, "invalid_swname", "swname must be CONFIDENTIAL_SPACE");
  }
  if (claim("dbgstat") !== "disabled-since-boot") {
    throw refuse(2, "debug_enabled", "dbgstat must be disabled-since-boot");
  }
  const submods = claim("submods");
  if (!isRecord(submods)) throw refuse(2, "invalid_submods", "submods must be an object");
  if (!holds(memberOf(memberOf(submods, "confidential_space"), "support_attributes"), "STABLE")) {
    throw refuse(2, "missing_stable_attribute", "support_attributes must contain STABLE");
  }
  if (!hardwareModels.includes(claim("hwmodel"))) {
    throw refuse(2, "invalid_hardware", "hwmodel is not a confidential hardware model");
  }
  const gce = memberOf(submods, "gce");
  if (memberOf(gce, "project_number") !== projectNumber) {
    throw refuse(2, "invalid_project_number", "submods.gce.project_number");
  }
  if (!holds(claim("google_service_accounts"), serviceAccount)) {
    throw refuse(2, "invalid_service_account", "google_service_accounts");
  }
  const image = imageDigest(memberOf(memberOf(submods, "container"), "image_digest"), 2, "invalid_image_digest",
    "submods.container.image_digest");
  nonEmpty(memberOf(gce, "instance_id"), 2, "missing_vm_identity", "submods.gce.instance_id");
  if (isRecord(gce) && Object.hasOwn(gce, "zone")) {
    nonEmpty(gce.zone, 2, "missing_vm_identity", "submods.gce.zone");
  }
  return { ...times, imageDigest: image, nonce };
}

// --- step 4 on a list that is given -------------------------------------------------

export interface CustodyList {
  issuedAt: number;
  expiresAt: number;
  imageDigests: string[];
  sha256: string;
}

export function parseCustodyList(raw: Buffer): CustodyList {
  const bad = (message: string) => refuse(4, "invalid_custody_list", message);
  const value = strictObject(raw, MAX_CUSTODY_LIST_BYTES, 4, "invalid_custody_list", "the custody list");
  if (!hasFields(value, ["schema", "plane", "issued_at", "expires_at", "image_digests"])) {
    throw bad("the custody list's fields");
  }
  if (value.schema !== "tr.custody-accepted/1" || value.plane !== "gcp") {
    throw bad("the custody list's schema or plane");
  }
  const issuedAt = safeInteger(value.issued_at, 4, "invalid_custody_list", "issued_at");
  const expiresAt = safeInteger(value.expires_at, 4, "invalid_custody_list", "expires_at");
  const lifetime = expiresAt - issuedAt;
  if (lifetime <= 0 || lifetime > maxListLifetime) throw bad("the custody list's lifetime");
  const digests = value.image_digests;
  if (!Array.isArray(digests) || digests.length < 1 || digests.length > maxListDigests) {
    throw bad(`image_digests must hold 1 to ${maxListDigests} digests`);
  }
  const imageDigests = digests.map((entry) => imageDigest(entry, 4, "invalid_custody_list", "an image digest"));
  if (imageDigests.some((entry, place) => place > 0 && entry <= (imageDigests[place - 1] ?? ""))) {
    throw bad("image_digests must be sorted, without duplicates");
  }
  return { issuedAt, expiresAt, imageDigests, sha256: sha256(raw).toString("hex") };
}

type ListTimes = Pick<CustodyList, "issuedAt" | "expiresAt">;

/** A list's times against the clock. decideThen applies them again. */
export function checkListClock({ issuedAt, expiresAt }: ListTimes, now: number): void {
  if (now >= expiresAt) throw refuse(4, "custody_list_expired", "the custody list has expired");
  if (issuedAt > now + maxListSkew) {
    throw refuse(4, "custody_list_future_clock", "the custody list was issued more than 5 minutes ahead of this clock");
  }
}

/** The rules on a list, signed at `logTime`, that no reading of the clock changes. */
export function checkListStanding(custody: CustodyList, logTime: number, document: SealingKeyDocument): void {
  if (custody.issuedAt > logTime + maxListSkew) {
    throw refuse(4, "custody_list_future_log_time",
      "the custody list was issued more than 5 minutes ahead of its log time");
  }
  if (custody.issuedAt < document.custodyListIssuedAt) {
    throw refuse(4, "custody_list_older_than_document", "the custody list is older than the one the document names");
  }
  if (custody.issuedAt === document.custodyListIssuedAt && custody.sha256 !== document.custodyListSha256) {
    throw refuse(4, "custody_list_hash_mismatch",
      "the custody list differs from the one the document names at its issued_at");
  }
}

// --- the whole check -------------------------------------------------------------------

/** What the client verified before it sealed. The job file keeps it. */
export interface KeyEvidence {
  document: Buffer;
  att: string;
  custodyList: Buffer;
  custodyBundle: Buffer;
}

/** What a check selected that time can change, for the final decision to seal. */
export interface Freshness {
  token: TokenTimes;
  list: CustodyList;
  /** Which Sigstore root verified the list, by its number in the checker. */
  root: number;
  /**
   * Every list of the same check that verified and passed the rules that no
   * reading of the clock changes. The decision chooses among them again.
   */
  lists: readonly CustodyList[];
}

export interface CheckedSealingKey {
  epoch: SealingEpoch;
  suite: string;
  keyId: string;
  publicKey: Buffer;
  imageDigest: string;
  evidence: KeyEvidence;
  freshness: Freshness;
}

export function checkSealWindow({ sealNotAfter }: SealingEpoch, now: number): void {
  if (now + sealWindowSpare >= sealNotAfter) {
    throw refuse(6, "seal_window", "the preferred epoch's seal window ends within a minute");
  }
}

/** Of the preferred epoch's keys, the first of `suites`. */
export function chooseKey(document: SealingKeyDocument, now: number, suites: readonly string[]) {
  const epoch = document.epochs.find(({ preferred }) => preferred);
  if (!epoch) throw refuse(6, "no_preferred_epoch", "the document names no preferred epoch");
  checkSealWindow(epoch, now);
  for (const suite of suites) {
    const key = epoch.keys.find((entry) => entry.suite === suite);
    if (!key) continue;
    if (key.publicKey.length !== suiteInfo(suite).public || keyId(suite, key.publicKey) !== key.keyId) {
      throw badDocument("an epoch key does not match its key id");
    }
    return { epoch, key };
  }
  throw refuse(6, "no_usable_suite", "the preferred epoch has no key of a suite this client has");
}

export interface AuthenticatedDocument {
  envelope: SealingKeyEnvelope;
  claims: TokenClaims;
  document: SealingKeyDocument;
}

/** Steps 1 to 3. */
export function authenticatedDocument(answer: Buffer, keySet: unknown, now: number): AuthenticatedDocument {
  const envelope = parseEnvelope(answer);
  const claims = verifyToken(envelope.att, keySet, now);
  if (claims.nonce !== documentBinding(envelope.document)) {
    throw refuse(3, "document_binding_mismatch", "the token's nonce is not the binding of the document");
  }
  return { envelope, claims, document: parseSealingKeyDocument(envelope.document) };
}

export interface ChosenList {
  custody: CustodyList;
  raw: Buffer;
  bundle: Buffer;
  root: number;
  lists: readonly CustodyList[];
}

/** Steps 5 and 6, with the list that step 4 chose. */
export function checkedKey(from: AuthenticatedDocument, chosen: ChosenList, now: number,
                           suites: readonly string[]): CheckedSealingKey {
  const { envelope, claims, document } = from;
  const { custody, raw, bundle, root, lists } = chosen;
  if (!custody.imageDigests.includes(claims.imageDigest)) {
    throw refuse(5, "image_digest_not_in_custody_list", "the token's image digest is not in the custody list");
  }
  const { epoch, key } = chooseKey(document, now, suites);
  const { iat, exp, nbf } = claims;
  return {
    epoch, suite: key.suite, keyId: key.keyId, publicKey: key.publicKey, imageDigest: claims.imageDigest,
    evidence: { document: envelope.document, att: envelope.att, custodyList: raw, custodyBundle: bundle },
    freshness: { token: { iat, exp, nbf }, list: custody, root, lists },
  };
}

/**
 * Records a newer verified list that the decision selected, or (given null)
 * asks that the prepared list still be the newest that the checker knows.
 */
export type Remember = (other: CustodyList | null) => void;

/** Makes every step of the check on an answer to GET /sealing-key, or refuses. */
export interface SealingKeyChecker {
  /** Refuse when a step cannot be made in this installation, before anything is fetched. */
  ready(): Promise<void>;
  check(answer: Buffer, now: number, suites: readonly string[], signal?: AbortSignal): Promise<CheckedSealingKey>;
  /**
   * Run `held`, which must not wait for anything, with this checker's list
   * history as it is. Refuse first where what only the checker knows (the
   * newest list, the Sigstore root in use) no longer holds for `key`.
   */
  deciding<T>(key: CheckedSealingKey, held: (remember: Remember) => T): T;
}

// The newest list, chosen again: a list that was issued more than 5 minutes
// ahead of the check's clock can be within its times a moment later.
function checkNewestList({ list, lists }: Freshness, now: number, remember: Remember): void {
  for (const other of lists) {
    if (other.sha256 === list.sha256 || other.issuedAt < list.issuedAt) continue;
    try {
      checkListClock(other, now);
    } catch {
      continue;
    }
    if (other.issuedAt === list.issuedAt) {
      throw refuse(4, "custody_list_conflict", "the trust hosts' lists differ at one time");
    }
    // The other list now passes step 4. It becomes the newest known one here,
    // even if the check that follows cannot reach its host.
    remember(other);
    throw refuse(4, "custody_list_newer", "a newer custody list that verified is within its times at the decision");
  }
}

// Every rule that time can change, on the evidence that the check selected.
function holding({ epoch, freshness }: CheckedSealingKey, now: number, remember: Remember): void {
  checkNewestList(freshness, now, remember);
  remember(null);
  checkTokenTimes(freshness.token, now);
  checkListClock(freshness.list, now);
  checkSealWindow(epoch, now);
}

/**
 * The one final decision to seal with `key`, made after its check has returned,
 * and then `then`, which starts the seal with the encapsulation.
 *
 * The clock is read afresh and every rule that time can change is applied again.
 * `then` runs only once they pass. It must not wait for anything: all of this
 * is one uninterrupted piece of code, so nothing comes between the last look at
 * the evidence and the encapsulation. After it the clock is read and the rules
 * are applied once more, and where one no longer holds, what `then` made is
 * dropped unused. `clock` gives Unix seconds.
 */
export function decideThen<T>(checker: SealingKeyChecker, key: CheckedSealingKey, clock: () => number,
                              then: () => T): T {
  return checker.deciding(key, (remember) => {
    holding(key, Math.floor(clock()), remember);
    const made = then();
    holding(key, Math.floor(clock()), remember);
    return made;
  });
}
