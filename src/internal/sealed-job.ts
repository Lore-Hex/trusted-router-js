// The job file of a sealed batch: one JSON file that holds everything needed to
// fetch, check and open the batch's answers. It is the same file in every client
// of sealed batches.
//
// The result key's private half is `private_seed`, 32 bytes in the clear. It is
// as secret as the answers, and it never goes into an error or a log. A result
// key that is kept elsewhere is named by `external` instead.
//
// The body file beside it holds the exact bytes of the create, so that a create
// whose outcome is not known can be sent again byte for byte.
//
// Both files are created with mode 0600 where the system keeps such modes
// (Linux, macOS). Windows does not: a file there takes the access rules of its
// folder. All file operations here are synchronous, so that nothing in this
// process comes between reading a job file again and replacing it. Nothing locks
// the file against another process.
import { Buffer, isUtf8 } from "node:buffer";
import crypto from "node:crypto";
import fs, { type BigIntStats } from "node:fs";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";
import { isRecord } from "./records.js";
import { SealedFormatError, SealedJobFileError } from "./sealed-errors.js";
import {
  checkBatchId, checkHex, computeBatchId, decodeBase64, keyId, parseHeader, suiteInfo, type Header, type Json,
} from "./sealed-formats.js";
import { integerJson } from "./sealed-json.js";
import { parseSealingKeyDocument, type KeyEvidence } from "./sealed-evidence.js";
import { publicFromSeed } from "./sealed-recipient.js";
import { verifyStoredReceipt, verifyStoredRefusal } from "./sealed-reply.js";
import { batchView } from "./sealed-results.js";

export const JOB_FILE_VERSION = 1;
const maxJobFile = 64 * 1024 * 1024;

/** The result key: its private seed, or the name of a key that is kept elsewhere. */
export interface ResultKeyRecord {
  suite: string;
  publicKey: Buffer;
  privateSeed: Buffer | null;
  external: string | null;
}

export interface EpochRef {
  id: string;
  resultSigningKey: Buffer;
  sealNotAfter: number;
  openNotAfter: number;
}

/**
 * What a job made by sealing another job's requests again keeps of that job:
 * enough to read its batch and check the answer, and nothing of its result key.
 */
export interface Replaces {
  batchId: string;
  header: Buffer;
  enc: Buffer;
  epochId: string;
  resultSigningKey: Buffer;
  jobFile: string;
}

export type JobState = "sealed" | "accepted" | "refused";

export interface JobFile {
  batchId: string;
  endpoint: string;
  model: string;
  count: number;
  header: Buffer;
  enc: Buffer;
  resultKey: ResultKeyRecord;
  epoch: EpochRef;
  keyEvidence: KeyEvidence;
  state: JobState;
  /** The name of the body file. */
  body: string | null;
  /** The epoch's receipt, in base64. */
  receipt: string | null;
  /** The epoch's signed refusal in its one spelling, in base64. */
  refusal: string | null;
  replaces: Replaces | null;
  customIds: string[] | null;
}

/** The body file's name beside the job file: `x.sealed.json` gives `x.sealed.body`. */
export function bodyFileName(jobFile: string): string {
  return path.basename(jobFile).replace(/\.json$/, "") + ".body";
}

/**
 * Where a job is. `given` is the job file's path as the caller spelled it, for
 * errors and for `replaces`. Everything that works with the files takes the two
 * other paths. Their folder is resolved once, by the system: Node's own joining
 * of paths would drop a link that a ".." follows, and part the two files.
 */
export interface JobPlace {
  readonly given: string;
  readonly file: string;
  readonly body: string;
}

/**
 * A job file's path, tied to the folder that the process was in at the call and,
 * on Windows, to that folder's drive. One that cannot be tied is refused. `from`
 * gives the folder, or null where there is no process. It is asked only for a
 * path that needs it, and its error goes to the caller. `system` is Node's path
 * module for the path's system.
 */
export function wholePath(given: string, from: () => string | null, system: path.PlatformPath = path): string {
  const unfit = (why: string) => new SealedJobFileError(`the path of a job file ${why}`, "job_file_invalid", given);
  const { root, base } = system.parse(given);
  // Taking such a path apart finds a file where the caller named a folder.
  if (given.endsWith("/") || given.endsWith(system.sep) || base === "." || base === "..") {
    throw unfit("ends with a separator, `.` or `..`, so it names a folder");
  }
  // On Windows the process has a folder on every drive, and each can change.
  if (root.endsWith(":")) throw unfit("has a drive without its folder: name that too, as in C:\\jobs\\batch.json");
  if (!base) throw unfit("names a share, and no file on it");
  const needsDrive = system.sep === "\\" && root.length === 1; // `\batch.json`
  if (root && !needsDrive) return given;
  const folder = from();
  if (folder === null) return given;
  if (!needsDrive) return folder + system.sep + given;
  // `C:` or `\\host\share`. A folder in the extended spelling (`\\?\C:\`) gives none: Node finds the wrong root in some.
  const front = /^(?:[a-z]:|\\\\(?![?.]\\)[^\\]+\\[^\\]+)/i.exec(folder);
  if (!front) {
    throw unfit("has no drive, and the process's folder does not begin with a plain drive or share: name the drive too, "
      + "as in C:\\jobs\\batch.json");
  }
  return front[0] + given;
}

/** `given` is the path as the caller spelled it, for what is shown, and `whole` the same one made whole. */
export function placeOf(given: string, whole = given): JobPlace {
  const folder = fs.realpathSync.native(path.dirname(whole));
  const name = path.basename(whole);
  return { given, file: path.join(folder, name), body: path.join(folder, bodyFileName(name)) };
}

/** The place of a job file that should be there: without its folder there is no job file. */
export function placeOfJob(given: string, whole = given): JobPlace {
  try {
    return placeOf(given, whole);
  } catch (error) {
    throw errorCode(error) === "ENOENT" ? missingFile(given) : unfitFile(given);
  }
}

const refused = (message: string, reason = "job_file_invalid") => new SealedJobFileError(message, reason);
const mismatch = (message: string) => refused(message, "job_file_mismatch");
const missingFile = (file: string) => new SealedJobFileError(`no job file at ${path.basename(file)}`, "job_file_missing", file);
const unfitFile = (file: string) =>
  new SealedJobFileError("the job file must be a readable regular file that stays in place", "job_file_invalid", file);

// --- writing ------------------------------------------------------------------

export function encodeJobFile(job: JobFile): Buffer {
  const { resultKey, epoch, keyEvidence, replaces } = job;
  const b64 = (data: Buffer) => data.toString("base64");
  const document = {
    v: JOB_FILE_VERSION, batch_id: job.batchId, endpoint: job.endpoint, model: job.model, count: job.count,
    header: b64(job.header), enc: b64(job.enc),
    result_key: {
      suite: resultKey.suite, public_key: b64(resultKey.publicKey),
      ...(resultKey.privateSeed === null ? {} : { private_seed: b64(resultKey.privateSeed) }),
      ...(resultKey.external === null ? {} : { external: resultKey.external }),
    },
    epoch: {
      id: epoch.id, result_signing_key: b64(epoch.resultSigningKey),
      seal_not_after: epoch.sealNotAfter, open_not_after: epoch.openNotAfter,
    },
    key_evidence: {
      document: b64(keyEvidence.document), att: keyEvidence.att,
      custody_list: b64(keyEvidence.custodyList), custody_bundle: b64(keyEvidence.custodyBundle),
    },
    state: job.state,
    ...(job.body === null ? {} : { body: job.body }),
    ...(job.receipt === null ? {} : { receipt: job.receipt }),
    ...(job.refusal === null ? {} : { refusal: job.refusal }),
    ...(replaces === null ? {} : {
      replaces: {
        batch_id: replaces.batchId, header: b64(replaces.header), enc: b64(replaces.enc),
        epoch: { id: replaces.epochId, result_signing_key: b64(replaces.resultSigningKey) },
        job_file: replaces.jobFile,
      },
    }),
    ...(job.customIds === null ? {} : { custom_ids: job.customIds }),
  };
  // Every client writes the file in ASCII, with the same escapes.
  return Buffer.from(JSON.stringify(document).replace(/[\u007f-\uffff]/g,
    (unit) => "\\u" + unit.charCodeAt(0).toString(16).padStart(4, "0")), "latin1");
}

/**
 * The job file's bytes, read back before they are written: a job that would not
 * open again as itself is refused here, before anything is written or sent.
 */
export function jobFileBytes(job: JobFile): Buffer {
  const raw = encodeJobFile(job);
  let reopened: JobFile;
  try {
    reopened = decodeJobFile(raw);
  } catch (error) {
    if (!(error instanceof SealedJobFileError)) throw error;
    throw refused(`the job file would not reopen (${error.message}); it is not written`, error.reason);
  }
  if (!isDeepStrictEqual(reopened, job)) {
    throw refused("the job file would not reopen as it was written; it is not written");
  }
  return raw;
}

export const errorCode = (error: unknown): unknown => isRecord(error) ? error.code : undefined;

function removeQuietly(file: string): void {
  try {
    fs.unlinkSync(file);
  } catch {
    // It is gone already, or it stays under its private name.
  }
}

function temporaryName(file: string): string {
  return path.join(path.dirname(file), `.${path.basename(file)}.${crypto.randomBytes(8).toString("hex")}.tmp`);
}

// What a system answers that cannot open a folder, or cannot sync one. Windows can do neither.
const noFolderSync: readonly unknown[] = ["EBADF", "EINVAL", "EISDIR", "ENOSYS", "ENOTSUP", "EOPNOTSUPP"];

/**
 * Sync the folder of `file`, so that the names in it outlast a crash. It gives
 * null once that is done, or where the system has no such thing, and otherwise
 * what went wrong, which is the caller's to weigh.
 */
export function syncFolder(file: string): unknown {
  if (process.platform === "win32") return null;
  try {
    const folder = fs.openSync(path.dirname(file), "r");
    try {
      fs.fsyncSync(folder);
    } finally {
      fs.closeSync(folder);
    }
    return null;
  } catch (error) {
    return noFolderSync.includes(errorCode(error)) ? null : error;
  }
}

const existsAlready = (file: string) =>
  new SealedJobFileError(`${path.basename(file)} exists already; it is not replaced`, "job_file_exists", file);

/**
 * For an empty file at one of the two names. A create that ended early can leave
 * one (see `giveName`), and then its batch had not been sent. A copy that broke
 * off, or a full disk, can leave one of a job that exists. The file does not say
 * which, so the caller is told both.
 */
export function emptyFile(empty: string, { given, file, body }: JobPlace): SealedJobFileError {
  return new SealedJobFileError(`${path.basename(empty)} is empty, and nothing in it says why. If a new batch was being `
    + "made at this name when its process ended, and nothing else has touched the file, nothing of that batch was sent, "
    + `and ${path.basename(file)} and ${path.basename(body)} can both go. If the file may ever have held a job (a copy `
    + "that broke off, a disk that was full, a name used before), keep both files and look for a copy first.",
  "job_file_empty", given);
}

// Give a written file its name, which fails if anything is there: a hard link,
// or, where there can be none, the name taken first and the written file then
// put in its place. A file that is there, or appears meanwhile, is never
// replaced. A process that ends between the last two steps leaves an empty file
// at the name.
function giveName(temporary: string, file: string, shown: string): void {
  try {
    fs.linkSync(temporary, file);
    return;
  } catch {
    // The file system has no hard links, or the name is taken, as the next step finds.
  }
  try {
    fs.closeSync(fs.openSync(file, "wx", 0o600));
  } catch (error) {
    throw errorCode(error) === "EEXIST" ? existsAlready(shown) : error;
  }
  try {
    fs.renameSync(temporary, file);
  } catch (error) {
    removeQuietly(file);
    throw error;
  }
}

/** A file that must not exist yet, open under a temporary name. An error calls it `shown`. */
export class NewFile {
  readonly #file: string;
  readonly #shown: string;
  readonly #temporary: string;
  #descriptor: number | null;

  constructor(file: string, shown = file) {
    this.#file = file;
    this.#shown = shown;
    this.#temporary = temporaryName(file);
    this.#descriptor = fs.openSync(this.#temporary, "wx", 0o600);
  }

  /** Write and sync the whole file. It has no name of its own yet. */
  write(data: Uint8Array): BigIntStats {
    if (this.#descriptor === null) throw new Error("The new file is closed");
    fs.writeFileSync(this.#descriptor, data);
    fs.fsyncSync(this.#descriptor);
    return fs.fstatSync(this.#descriptor, { bigint: true });
  }

  /** Give the file its name. It fails if anything is there. The folder is not synced yet. */
  publish(): void {
    this.#close();
    giveName(this.#temporary, this.#file, this.#shown);
    this.discard();
  }

  /**
   * Put the file in the place of the one that has its name. After a crash the
   * earlier one may be back, which says less and nothing that is wrong. So a
   * folder that cannot be synced ends nothing here, unlike before a send.
   */
  replace(): void {
    this.#close();
    fs.renameSync(this.#temporary, this.#file);
    syncFolder(this.#file);
  }

  /** Leave nothing under the temporary name. */
  discard(): void {
    this.#close();
    removeQuietly(this.#temporary);
  }

  #close(): void {
    if (this.#descriptor === null) return;
    const descriptor = this.#descriptor;
    this.#descriptor = null;
    fs.closeSync(descriptor);
  }
}

/** Write a job file that must not exist yet. Its folder is not synced yet. */
export function writeNewJobFile({ given, file }: JobPlace, data: Uint8Array): void {
  const created = new NewFile(file, given);
  try {
    created.write(data);
    created.publish();
  } finally {
    created.discard();
  }
}

/**
 * Change a job file, which must still hold the same batch. `change` gives what
 * the file is to say after what it says now, or null to leave it as it is. The
 * result is the file before and after.
 *
 * Writing a file takes time, and another program may save something meanwhile. So
 * the file is read again, whole, once the new one is written, and `change` is
 * asked again. The new file takes the name only if it is still what `change`
 * gives, and nothing in this process comes between that reading and the new name.
 */
export function updateJobFile(place: JobPlace, batchId: string,
                              change: (current: JobFile) => JobFile | null): { before: JobFile; after: JobFile } {
  let written: { data: Buffer; file: NewFile } | null = null;
  try {
    for (let left = 10; left > 0; left--) {
      const before = readJobFile(place, batchId);
      const after = change(before);
      if (after === null) return { before, after: before };
      if (written?.data.equals(encodeJobFile(after))) {
        written.file.replace();
        return { before, after };
      }
      written?.file.discard();
      written = { data: jobFileBytes(after), file: new NewFile(place.file) };
      written.file.write(written.data);
    }
  } finally {
    written?.file.discard();
  }
  throw new SealedJobFileError("the job file keeps changing while it is written", "job_file_changed", place.given);
}

export const isOneFile = (first: BigIntStats, second: BigIntStats): boolean =>
  first.dev === second.dev && first.ino === second.ino;
const isUnchanged = (first: BigIntStats, second: BigIntStats) =>
  isOneFile(first, second) && first.size === second.size && first.mtimeNs === second.mtimeNs;

export type FileRead =
  | { kind: "read"; data: Buffer; info: BigIntStats }
  | { kind: "missing" | "too_large" | "unfit" };

function readOpened(file: string, named: BigIntStats): FileRead {
  const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
  // Windows has neither of the last two, and undefined counts as 0 here.
  const descriptor = fs.openSync(file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  try {
    const info = fs.fstatSync(descriptor, { bigint: true });
    if (!isUnchanged(named, info)) return { kind: "unfit" };
    const data = Buffer.alloc(Number(info.size) + 1);
    let size = 0;
    for (;;) {
      const count = fs.readSync(descriptor, data, size, data.length - size, null);
      size += count;
      if (count === 0 || size === data.length) break;
    }
    if (size !== Number(info.size) || !isUnchanged(info, fs.lstatSync(file, { bigint: true }))) return { kind: "unfit" };
    return { kind: "read", data: data.subarray(0, size), info };
  } finally {
    fs.closeSync(descriptor);
  }
}

/**
 * A regular file of at most `limit` bytes. The name and the open file are both
 * looked at, so that a change in between cannot select another file.
 */
export function readRegularFile(file: string, limit: number): FileRead {
  try {
    const named = fs.lstatSync(file, { bigint: true });
    if (!named.isFile()) return { kind: "unfit" };
    if (named.size > BigInt(limit)) return { kind: "too_large" };
    return readOpened(file, named);
  } catch (error) {
    return { kind: errorCode(error) === "ENOENT" ? "missing" : "unfit" };
  }
}

/**
 * Remove a file that was checked, and only that one: it is moved to a private
 * name first, and looked at again there. What arrived at its name meanwhile is
 * put back. This counts on other writers leaving private temporary files alone.
 */
export function removeCheckedFile(file: string, checked: BigIntStats): void {
  if (!isUnchanged(checked, fs.lstatSync(file, { bigint: true }))) return;
  const temporary = temporaryName(file);
  fs.closeSync(fs.openSync(temporary, "wx", 0o600));
  try {
    fs.renameSync(file, temporary);
  } catch (error) {
    removeQuietly(temporary);
    throw error;
  }
  const moved = fs.lstatSync(temporary, { bigint: true });
  if (!isUnchanged(checked, moved)) {
    try {
      // A hard link to a symbolic link can follow it, so a link is made anew.
      if (moved.isSymbolicLink()) fs.symlinkSync(fs.readlinkSync(temporary), file);
      else fs.linkSync(temporary, file);
    } catch {
      throw new SealedJobFileError(
        `the stored body changed during cleanup. The moved file is ${path.basename(temporary)}`,
        "body_changed", temporary);
    }
  }
  removeQuietly(temporary);
  syncFolder(file);
}

// --- reading ------------------------------------------------------------------------

function objectOf(value: unknown, what: string, required: readonly string[], optional: readonly string[] = []): Json {
  if (!isRecord(value)) throw refused(`${what} must be an object`);
  if (required.some((name) => !Object.hasOwn(value, name))
      || Object.keys(value).some((name) => !required.includes(name) && !optional.includes(name))) {
    throw refused(`${what} must hold ${required.join(", ")}`
      + (optional.length > 0 ? ` and may hold ${optional.join(", ")}` : ""));
  }
  return value;
}

function textOf(value: unknown, what: string): string {
  if (typeof value !== "string" || !value) throw refused(`${what} must be a non-empty string`);
  return value;
}

function wholeOf(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) throw refused(`${what} must be a whole number`);
  return value;
}

function bytesOf(value: unknown, what: string, size: number | null = null): Buffer {
  let decoded: Buffer;
  try {
    decoded = decodeBase64(value, what);
  } catch {
    throw refused(`${what} must be standard base64`);
  }
  if (size !== null && decoded.length !== size) throw refused(`${what} must be ${size} bytes`);
  return decoded;
}

function hexOf(value: unknown, what: string): string {
  try {
    return checkHex(value, what, 32);
  } catch {
    throw refused(`${what} must be 32 lowercase hex digits`);
  }
}

function bareName(value: unknown, what: string): string {
  if (typeof value !== "string" || !value || value === "." || value === ".." || /[/\\\0]/.test(value)) {
    throw refused(`${what} must be a bare file name beside the job file`);
  }
  return value;
}

/**
 * A job file, checked to hold together: the id is the hash of the header and
 * `enc`; the endpoint, model, count and result key are the header's; the seed
 * gives the public half; the epoch and the header's sealing key agree with the
 * document in `key_evidence`; the state agrees with `body`, `receipt` and
 * `refusal`, whose signatures verify; `replaces` names another batch. As in
 * ordinary JSON, the last of a repeated member counts.
 */
export function decodeJobFile(raw: Buffer): JobFile {
  if (raw.length > maxJobFile) throw refused("the job file is too large");
  const document = isUtf8(raw) ? integerJson(raw.toString("utf8"), false) : undefined;
  if (document === undefined) throw refused("the job file is not JSON");
  if (!isRecord(document)) throw refused("the job file must be an object");
  if (Object.hasOwn(document, "v") && document.v !== JOB_FILE_VERSION) {
    const { v } = document;
    throw refused(typeof v === "number" && Number.isInteger(v) && v > JOB_FILE_VERSION
      ? `this job file is version ${v}, newer than this library's version ${JOB_FILE_VERSION}`
      : `this library reads job files of version ${JOB_FILE_VERSION}`, "job_file_version");
  }
  const top = objectOf(document, "the job file",
    ["v", "batch_id", "endpoint", "model", "count", "header", "enc", "result_key", "epoch", "key_evidence", "state"],
    ["body", "receipt", "refusal", "replaces", "custom_ids"]);
  const header = bytesOf(top.header, "header");
  const enc = bytesOf(top.enc, "enc");
  let parsed: Header;
  let batchId: string;
  try {
    parsed = parseHeader(header);
    batchId = computeBatchId(header, enc);
  } catch (error) {
    throw refused(`the header or enc is not a sealed batch's: ${error instanceof SealedFormatError ? error.reason : ""}`);
  }
  if (typeof top.batch_id !== "string") throw refused("batch_id must be a string");
  if (top.batch_id !== batchId) throw mismatch("batch_id is not the hash of the header and enc");
  const { endpoint, model, count } = top;
  if (typeof endpoint !== "string" || typeof model !== "string" || !Number.isInteger(count)) {
    throw refused("endpoint, model and count must be strings and a whole number");
  }
  if (endpoint !== parsed.endpoint || model !== parsed.model || count !== parsed.count) {
    throw mismatch("the endpoint, model or count is not the header's");
  }
  const resultKey = resultKeyOf(top.result_key);
  if (resultKey.suite !== parsed.resultSuite || !resultKey.publicKey.equals(parsed.resultPublic)) {
    throw mismatch("the result key is not the header's");
  }
  const held = objectOf(top.epoch, "epoch", ["id", "result_signing_key", "seal_not_after", "open_not_after"]);
  const epoch: EpochRef = {
    id: hexOf(held.id, "epoch.id"),
    resultSigningKey: bytesOf(held.result_signing_key, "epoch.result_signing_key", 32),
    sealNotAfter: wholeOf(held.seal_not_after, "epoch.seal_not_after"),
    openNotAfter: wholeOf(held.open_not_after, "epoch.open_not_after"),
  };
  const kept = objectOf(top.key_evidence, "key_evidence", ["document", "att", "custody_list", "custody_bundle"]);
  const keyEvidence: KeyEvidence = {
    document: bytesOf(kept.document, "key_evidence.document"), att: textOf(kept.att, "key_evidence.att"),
    custodyList: bytesOf(kept.custody_list, "key_evidence.custody_list"),
    custodyBundle: bytesOf(kept.custody_bundle, "key_evidence.custody_bundle"),
  };
  checkEpoch(epoch, parsed, keyEvidence);
  const { state } = top;
  if (state !== "sealed" && state !== "accepted" && state !== "refused") {
    throw refused("state must be sealed, accepted or refused");
  }
  const has = (name: string) => Object.hasOwn(top, name);
  const proofs: Proofs = {
    state,
    body: has("body") ? bareName(top.body, "body") : null,
    receipt: has("receipt") ? bytesOf(top.receipt, "receipt", 64).toString("base64") : null,
    refusal: has("refusal") ? bytesOf(top.refusal, "refusal").toString("base64") : null,
  };
  checkState(proofs, { header, enc, epoch });
  let customIds: string[] | null = null;
  if (has("custom_ids")) {
    const ids: unknown[] = Array.isArray(top.custom_ids) ? top.custom_ids : [];
    customIds = ids.filter((id) => typeof id === "string");
    if (customIds.length !== parsed.count || ids.length !== parsed.count) {
      throw refused("custom_ids must be one string for each request");
    }
  }
  return {
    batchId, endpoint, model, count: parsed.count, header, enc, resultKey, epoch, keyEvidence, ...proofs,
    replaces: has("replaces") ? replacesOf(top.replaces, batchId) : null, customIds,
  };
}

function checkEpoch(epoch: EpochRef, parsed: Header, evidence: KeyEvidence): void {
  let epochs;
  try {
    ({ epochs } = parseSealingKeyDocument(evidence.document));
  } catch {
    throw refused("key_evidence.document is not a sealing-key document");
  }
  const named = epochs.find(({ epochId }) => epochId === epoch.id);
  if (!named) throw mismatch("epoch is not named in key_evidence.document");
  if (!named.resultSigningKey.equals(epoch.resultSigningKey)) {
    throw mismatch("epoch.result_signing_key is not key_evidence.document's");
  }
  if (named.sealNotAfter !== epoch.sealNotAfter || named.openNotAfter !== epoch.openNotAfter) {
    throw mismatch("epoch times are not key_evidence.document's");
  }
  const keys = named.keys.filter((key) => key.suite === parsed.suite && key.keyId === parsed.keyId);
  if (keys.length === 0) throw mismatch("the header's sealing key is not in the epoch");
  if (keys.some(({ suite, publicKey }) => publicKey.length !== suiteInfo(suite).public
      || keyId(suite, publicKey) !== parsed.keyId)) {
    throw mismatch("the epoch's sealing key does not match its key_id");
  }
}

type Proofs = Pick<JobFile, "state" | "body" | "receipt" | "refusal">;

function checkState({ state, body, receipt, refusal }: Proofs,
                    { header, enc, epoch }: Pick<JobFile, "header" | "enc" | "epoch">): void {
  const view = batchView({ header, enc, epoch: epoch.id, signingPublic: epoch.resultSigningKey });
  switch (state) {
    case "sealed":
      if (body === null || receipt !== null || refusal !== null) {
        throw refused("a sealed job file must hold body and neither receipt nor refusal");
      }
      return;
    case "accepted":
      if (body !== null || refusal !== null) throw refused("an accepted job file must not hold body or refusal");
      if (receipt === null) return;
      try {
        verifyStoredReceipt(view, receipt);
      } catch {
        throw refused("receipt does not verify");
      }
      return;
    case "refused":
      if (body === null || refusal === null || receipt !== null) {
        throw refused("a refused job file must hold body and refusal, and no receipt");
      }
      try {
        verifyStoredRefusal(view, refusal);
      } catch (error) {
        if (error instanceof SealedFormatError && error.reason === "refusal_epoch") {
          throw mismatch("refusal names another epoch");
        }
        throw refused("refusal is not a valid signed refusal for this batch in its one spelling");
      }
  }
}

function resultKeyOf(value: unknown): ResultKeyRecord {
  const held = objectOf(value, "result_key", ["suite", "public_key"], ["private_seed", "external"]);
  let size: number;
  try {
    size = suiteInfo(held.suite).public;
  } catch {
    throw refused("result_key.suite is not a suite of sealed batches");
  }
  const record = { suite: String(held.suite), publicKey: bytesOf(held.public_key, "result_key.public_key", size) };
  if (Object.hasOwn(held, "private_seed") === Object.hasOwn(held, "external")) {
    throw refused("result_key holds exactly one of private_seed and external");
  }
  if (Object.hasOwn(held, "external")) {
    return { ...record, privateSeed: null, external: textOf(held.external, "result_key.external") };
  }
  const privateSeed = bytesOf(held.private_seed, "result_key.private_seed", 32);
  if (!publicFromSeed(record.suite, privateSeed).equals(record.publicKey)) {
    throw refused("the job file's private_seed does not give its public_key; the file is refused",
      "job_file_seed_mismatch");
  }
  return { ...record, privateSeed, external: null };
}

function replacesOf(value: unknown, current: string): Replaces {
  const held = objectOf(value, "replaces", ["batch_id", "header", "enc", "epoch", "job_file"]);
  const header = bytesOf(held.header, "replaces.header");
  const enc = bytesOf(held.enc, "replaces.enc");
  let batchId: string;
  try {
    batchId = computeBatchId(header, enc);
    checkBatchId(held.batch_id);
  } catch {
    throw refused("replaces does not hold a sealed batch's header and enc");
  }
  if (held.batch_id !== batchId) throw mismatch("replaces.batch_id is not the hash of its header and enc");
  if (batchId === current) throw mismatch("replaces must not name this batch itself");
  const epoch = objectOf(held.epoch, "replaces.epoch", ["id", "result_signing_key"]);
  return {
    batchId, header, enc, epochId: hexOf(epoch.id, "replaces.epoch.id"),
    resultSigningKey: bytesOf(epoch.result_signing_key, "replaces.epoch.result_signing_key", 32),
    jobFile: textOf(held.job_file, "replaces.job_file"),
  };
}

/** The job file at its place, which with `expected` must still hold that batch. */
export function readJobFile(place: JobPlace, expected: string | null = null): JobFile {
  const { given, file } = place;
  const read = readRegularFile(file, maxJobFile);
  switch (read.kind) {
    case "missing":
      throw missingFile(given);
    case "unfit":
      throw unfitFile(given);
    case "too_large":
      throw new SealedJobFileError("the job file is too large", "job_file_invalid", given);
    case "read":
  }
  // A job that was open already had its file, so for that one an empty file is no job file any more.
  if (read.data.length === 0 && expected === null) throw emptyFile(file, place);
  try {
    const job = decodeJobFile(read.data);
    if (expected !== null && job.batchId !== expected) {
      throw refused(`${path.basename(file)} now holds another batch`, "job_file_changed");
    }
    if (job.body !== null && job.body !== bodyFileName(file)) {
      throw refused("the stored body must have this job file's companion name");
    }
    return job;
  } catch (error) {
    if (error instanceof SealedJobFileError) throw new SealedJobFileError(error.message, error.reason, given);
    throw error;
  }
}
