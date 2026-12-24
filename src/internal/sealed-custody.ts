// Step 4 of the sealing key's check: the custody list that the two trust hosts
// serve, each with its own Sigstore bundle, and the history of the lists that
// were accepted. Nothing is fetched here.
//
// The Sigstore packages are optional peer dependencies. They are loaded when a
// sealed create needs them and at no other time.
import { Buffer } from "node:buffer";
import { createHash, X509Certificate } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { isRecord } from "./records.js";
import { SealingKeyError } from "./sealed-errors.js";
import { memberOf, type Json } from "./sealed-formats.js";
import {
  authenticatedDocument, checkedKey, checkListClock, checkListStanding, MAX_CUSTODY_LIST_BYTES, parseCustodyList,
  refuse, safeInteger, strictObject, type CheckedSealingKey, type ChosenList, type CustodyList, type Remember,
  type SealingKeyDocument,
} from "./sealed-evidence.js";

/** The only workflow whose signature a list can carry, on its main branch. */
export const SIGNER =
  "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main";
export const ISSUER = "https://token.actions.githubusercontent.com";
export const HOSTS = ["https://trust.trustedrouter.com", "https://trust.quill.lorehex.co"] as const;
export const LIST_PATH = "/gcp/custody-accepted.json";
export const BUNDLE_PATH = LIST_PATH + ".bundle";
export const MAX_CUSTODY_BUNDLE_BYTES = 64 * 1024;
const bundleMedia = "application/vnd.dev.sigstore.bundle.v0.3+json";
const maxSafe = 2n ** 53n;

/** The exact answers of one trust host. A failed read supplies no pair. */
export interface Pair {
  raw: Buffer;
  bundle: Buffer;
}

// --- the Sigstore packages ----------------------------------------------------

/** Verifies a signed entity, and gives who signed it. It throws when it does not verify. */
export interface BundleVerifier {
  verify(entity: unknown): unknown;
}

type Call = (...args: unknown[]) => unknown;
type VerifierClass = new (trust: unknown, options: Record<string, number>) => BundleVerifier;

/** What this library uses of @sigstore/bundle, @sigstore/verify and @sigstore/tuf. */
export interface Sigstore {
  bundleFromJSON: Call;
  toSignedEntity: Call;
  verifierFor(trustedRoot: unknown): BundleVerifier;
  /** The production root, updated by the TUF client from the root that ships with it. */
  updatedRoot(): Promise<BundleVerifier>;
  /** The production root that ships with @sigstore/tuf. */
  packagedRoot(): BundleVerifier;
}

const isCall = (value: unknown): value is Call => typeof value === "function";
const isVerifierClass = (value: unknown): value is VerifierClass => isCall(value) && isRecord(value.prototype)
  && isCall(value.prototype.verify);

function functionOf(found: unknown, name: string): Call {
  const member: unknown = isRecord(found) ? found[name] : undefined;
  if (!isCall(member)) throw new TypeError(`no ${name}`);
  return member;
}

const mirror = "https://tuf-repo-cdn.sigstore.dev";

type Load = (name: string) => unknown;
const loadFrom = (file: string): Load & { resolve: (name: string) => string } => createRequire(file);

/** The packages as `file` sees them. */
export function loadSigstore(file: string = import.meta.url): Sigstore {
  try {
    const load = loadFrom(file);
    const verifyPackage = load("@sigstore/verify");
    const toTrustMaterial = functionOf(verifyPackage, "toTrustMaterial");
    const Verifier: unknown = isRecord(verifyPackage) ? verifyPackage.Verifier : undefined;
    if (!isVerifierClass(Verifier)) throw new TypeError("no Verifier");
    const getTrustedRoot = functionOf(load("@sigstore/tuf"), "getTrustedRoot");
    // One signed certificate timestamp and one log entry, at least, must verify.
    const verifierFor = (root: unknown) =>
      new Verifier(toTrustMaterial(root), { ctlogThreshold: 1, tlogThreshold: 1, tsaThreshold: 0 });
    return {
      bundleFromJSON: functionOf(load("@sigstore/bundle"), "bundleFromJSON"),
      toSignedEntity: functionOf(verifyPackage, "toSignedEntity"),
      verifierFor,
      async updatedRoot() {
        // The client trusts the root.json that it finds in its folder. A new
        // folder each time holds only the one that ships with the package.
        const cachePath = fs.mkdtempSync(path.join(tmpdir(), "trustedrouter-sigstore-"));
        try {
          return verifierFor(await getTrustedRoot({ cachePath, forceInit: true, mirrorURL: mirror }));
        } finally {
          fs.rmSync(cachePath, { recursive: true, force: true });
        }
      },
      packagedRoot() {
        // Read as @sigstore/tuf reads it, with the copy of the format's package that it uses.
        const beside = loadFrom(load.resolve("@sigstore/tuf"));
        const seeds: unknown = memberOf(memberOf(beside("../seeds.json"), mirror), "targets");
        const root: unknown = JSON.parse(Buffer.from(String(memberOf(seeds, "trusted_root.json")), "base64").toString());
        const TrustedRoot: unknown = memberOf(beside("@sigstore/protobuf-specs"), "TrustedRoot");
        return verifierFor(functionOf(TrustedRoot, "fromJSON")(root));
      },
    };
  } catch {
    throw refuse(4, "sigstore_missing",
      "a sealed create needs the optional packages @sigstore/bundle, @sigstore/tuf and @sigstore/verify; install them");
  }
}

// --- one signed list ------------------------------------------------------------

const badBundle = (message: string) => refuse(4, "invalid_custody_bundle", message);

function only(value: Json, names: readonly string[]): boolean {
  return Object.keys(value).every((name) => names.includes(name));
}

interface Bundle {
  document: Json;
  signature: Json;
  /** What the bundle says of the list's digest, or null when it says nothing. */
  digest: unknown;
  entry: Json;
  /** The log time that the log's signed promise covers. */
  logTime: number;
}

/** The bundle in the one form that is taken. */
function readBundle(raw: Buffer): Bundle {
  const document = strictObject(raw, MAX_CUSTODY_BUNDLE_BYTES, 4, "invalid_custody_bundle", "the custody bundle");
  const { mediaType, verificationMaterial: material, messageSignature: signature } = document;
  if (Object.keys(document).length !== 3 || mediaType !== bundleMedia || !isRecord(signature) || !isRecord(material)
      || !only(material, ["certificate", "tlogEntries", "timestampVerificationData"])
      || !isRecord(memberOf(material, "certificate"))) {
    throw badBundle("expected a v0.3 certificate bundle");
  }
  const digest = memberOf(signature, "messageDigest") ?? null;
  if (!only(signature, ["messageDigest", "signature"])
      || (digest !== null && memberOf(digest, "algorithm") !== "SHA2_256")) {
    throw badBundle("expected a SHA-256 message signature");
  }
  const entries = memberOf(material, "tlogEntries");
  const entry: unknown = Array.isArray(entries) && entries.length === 1 ? entries[0] : undefined;
  if (!isRecord(entry)) throw badBundle("expected one log entry");
  // The decimal text of protobuf's JSON, or the same as a JSON integer.
  const given = memberOf(entry, "integratedTime");
  const at = typeof given === "number" ? String(given) : given;
  if (!isRecord(memberOf(entry, "inclusionPromise")) || typeof at !== "string" || !/^[1-9][0-9]{0,15}$/.test(at)
      || BigInt(at) > maxSafe) {
    throw badBundle("missing signed log time");
  }
  return { document, signature, digest, entry, logTime: Number(at) };
}

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/**
 * The bytes that the Python client reads in a base64 text, or null where it
 * refuses the text. It reads with `base64.b64decode`, as Python 3.13.15 has it:
 * what is not in the standard alphabet is passed over, "-" and "_" too, and so is
 * a "=" that a letter follows. The last group needs its padding, and may have
 * more of it. Bits that are left over count for nothing. (Some older versions,
 * 3.12.3 for one, read no further than the first complete padding.)
 */
export function readBase64(text: string): Buffer | null {
  if (/[\u0080-\uffff]/.test(text)) return null;
  let letters = "";
  let pads = 0; // since the last letter
  for (const letter of text) {
    if (letter === "=") {
      pads++;
    } else if (alphabet.includes(letter)) {
      letters += letter;
      pads = 0;
    }
  }
  const last = letters.length % 4;
  if (last === 1 || (last > 1 && last + pads < 4)) return null;
  return Buffer.from(letters, "base64");
}

/**
 * A copy of the bundle that names the digest of the list itself. Nothing signs
 * that member. A bundle may leave it out, as the Python client takes it, but the
 * package needs it: it compares it with the log entry's. One that is given has
 * its two members and no other, and its text gives the list's own digest, read
 * as the Python client reads it. If only one client took a spelling, the two
 * could go by different lists.
 */
function withDigest({ document, signature, digest }: Bundle, raw: Buffer): Json {
  const own = createHash("sha256").update(raw).digest();
  if (digest !== null && !(isRecord(digest) && only(digest, ["algorithm", "digest"])
      && typeof digest.digest === "string" && readBase64(digest.digest)?.equals(own))) {
    throw new Error("the bundle names another digest");
  }
  const messageDigest = { algorithm: "SHA2_256", digest: own.toString("base64") };
  return { ...document, messageSignature: { ...signature, messageDigest } };
}

/** The certificate that the log entry records is the one that the bundle gives. */
function logNamesCertificate(entry: Json, document: Json): boolean {
  const body: unknown = JSON.parse(Buffer.from(String(memberOf(entry, "canonicalizedBody")), "base64").toString());
  const recorded = memberOf(memberOf(memberOf(memberOf(body, "spec"), "signature"), "publicKey"), "content");
  const given = memberOf(memberOf(document.verificationMaterial, "certificate"), "rawBytes");
  return new X509Certificate(Buffer.from(String(recorded), "base64")).raw.equals(Buffer.from(String(given), "base64"));
}

interface Root {
  verifier: BundleVerifier;
  /** It is the root that ships with @sigstore/tuf, which is used only after an update has failed. */
  packaged: boolean;
  /** One more at each root put in use. */
  generation: number;
  updateFailed: boolean;
}

// What a refusal adds when a signature did not verify and the root in use is a
// fallback. It names no cause.
function rootNote({ packaged, updateFailed }: Root): string {
  if (!updateFailed) return "";
  const name = packaged ? "packaged Sigstore root" : "root in use";
  return `. The Sigstore root could not be updated: the ${name} may be outdated`;
}

/** The list's log time, once its bundle verified for the exact bytes, the signer and the issuer. */
function verifyPair({ bundleFromJSON, toSignedEntity }: Sigstore, { verifier }: Root, { raw, bundle }: Pair): number {
  if (raw.length === 0 || raw.length > MAX_CUSTODY_LIST_BYTES) {
    throw refuse(4, "invalid_custody_list", "the list must fit in 16 KiB");
  }
  const read = readBundle(bundle);
  const { document, entry, logTime } = read;
  let verified: boolean;
  try {
    const parsed = bundleFromJSON(withDigest(read, raw));
    const identity = memberOf(verifier.verify(toSignedEntity(parsed, raw)), "identity");
    // The package matches a name as a pattern, so the names are compared here.
    // The log time is the one of the entry that it verified, promise included.
    const entries = memberOf(memberOf(parsed, "verificationMaterial"), "tlogEntries");
    verified = memberOf(identity, "subjectAlternativeName") === SIGNER
      && memberOf(memberOf(identity, "extensions"), "issuer") === ISSUER
      && Array.isArray(entries) && entries.length === 1
      && String(memberOf(entries[0], "integratedTime")) === String(logTime)
      && logNamesCertificate(entry, document);
  } catch {
    // Nothing of the package's error, which can quote the bundle, goes on.
    verified = false;
  }
  if (!verified) throw refuse(4, "custody_signature_invalid", "the signed list could not be verified");
  return logTime;
}

function stands(custody: CustodyList, logTime: number, document: SealingKeyDocument): boolean {
  try {
    checkListStanding(custody, logTime, document);
    return true;
  } catch {
    return false;
  }
}

// --- the lists that this client has accepted ------------------------------------------

/**
 * Checks answers with the Sigstore root in use, and remembers the newest list
 * that it accepted: an older one is refused from then on. The memory lasts as
 * long as this object.
 */
export class CustodyVerifier {
  readonly #sigstore: Sigstore;
  #root: Root;
  #newest: CustodyList | null = null;

  constructor(sigstore: Sigstore, verifier: BundleVerifier, packaged: boolean) {
    this.#sigstore = sigstore;
    this.#root = { verifier, packaged, generation: 0, updateFailed: packaged };
  }

  /** Verify later lists with an updated root. A key whose list an earlier root verified is not decided on. */
  use(verifier: BundleVerifier): void {
    this.#root = { verifier, packaged: false, generation: this.#root.generation + 1, updateFailed: false };
  }

  /** An update of the root failed: the root in use stays, and a refusal for a signature says so. */
  updateFailed(): void {
    this.#root = { ...this.#root, updateFailed: true };
  }

  /** Steps 1 to 6 on an answer, with the lists of the trust hosts that gave one. Every call checks everything. */
  check(answer: Buffer, keySet: unknown, now: number, suites: readonly string[],
        pairs: readonly (Pair | null)[]): CheckedSealingKey {
    safeInteger(now, 4, "invalid_clock", "the client's time");
    const from = authenticatedDocument(answer, keySet, now);
    const chosen = this.#choose(pairs, from.document, now);
    // A newer list takes the place of an older one even when the image is no
    // longer on it, or when the epoch can no longer be used.
    this.#accept(chosen.custody);
    return checkedKey(from, chosen, now, suites);
  }

  #accept(custody: CustodyList): void {
    if (this.#newest !== null) {
      if (custody.issuedAt < this.#newest.issuedAt) {
        throw refuse(4, "custody_list_rollback", "a newer list was accepted");
      }
      if (custody.issuedAt === this.#newest.issuedAt && custody.sha256 !== this.#newest.sha256) {
        throw refuse(4, "custody_list_conflict", "the accepted list changed");
      }
    }
    this.#newest = custody;
  }

  // The newest list that verifies and passes every rule at `now`, and beside it
  // every list that verifies and passes the rules that no clock changes.
  #choose(pairs: readonly (Pair | null)[], document: SealingKeyDocument, now: number): ChosenList {
    const root = this.#root;
    const lists: CustodyList[] = [];
    let best: { custody: CustodyList; pair: Pair } | null = null;
    let failure = refuse(4, "custody_list_unavailable", "neither trust host returned a pair");
    let unverified = false;
    for (const pair of pairs) {
      if (pair === null) continue;
      try {
        const logTime = verifyPair(this.#sigstore, root, pair);
        const custody = parseCustodyList(pair.raw);
        if (stands(custody, logTime, document)) lists.push(custody);
        checkListClock(custody, now);
        checkListStanding(custody, logTime, document);
        if (best !== null && custody.issuedAt === best.custody.issuedAt && !pair.raw.equals(best.pair.raw)) {
          throw refuse(4, "custody_list_conflict", "the mirrors disagree at one time");
        }
        if (best === null || custody.issuedAt > best.custody.issuedAt) best = { custody, pair };
      } catch (error) {
        if (!(error instanceof SealingKeyError) || error.reason === "custody_list_conflict") throw error;
        if (error.reason === "custody_signature_invalid") unverified = true;
        failure = error;
      }
    }
    if (best === null) {
      if (!unverified) throw failure;
      throw new SealingKeyError(failure.message + rootNote(root), failure.reason, failure.step);
    }
    const { custody, pair: { raw, bundle } } = best;
    return { custody, raw, bundle, root: root.generation, lists };
  }

  /** See SealingKeyChecker.deciding. */
  deciding<T>(key: CheckedSealingKey, held: (remember: Remember) => T): T {
    const { list, root } = key.freshness;
    if (root !== this.#root.generation) {
      throw refuse(4, "sigstore_root_changed", "the Sigstore root changed while the key was checked");
    }
    return held((other) => {
      const newest = this.#newest;
      if (other !== null && newest !== null && other.issuedAt === newest.issuedAt && other.sha256 !== newest.sha256) {
        throw refuse(4, "custody_list_conflict", "the accepted list changed");
      }
      if (other !== null && (newest === null || other.issuedAt > newest.issuedAt)) {
        this.#newest = other;
        return;
      }
      if (newest === null || newest.issuedAt !== list.issuedAt || newest.sha256 !== list.sha256) {
        throw refuse(4, "custody_list_superseded", "a newer custody list was accepted during the check");
      }
    });
  }
}
