// A sealed batch from its create to its results: what is sent, what an answer
// means, when a call asks again, and what the job file says after each step.
// batches.ts holds the public surface and sends the requests. This module needs
// Node, and is loaded at the first sealed call.
import { Buffer, isUtf8 } from "node:buffer";
import crypto from "node:crypto";
import fs, { type BigIntStats } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type {
  CalledPath, ExternalResultKey, NoAnswer, OpenedBatch, RawAnswer, SealedBatchResult, SealedBatchState,
  SealedBatchStatus, SealedBatchSummary, SealedCall, SealedRequest,
} from "../batches.js";
import { isRecord } from "./records.js";
import { createFrame, createOwner, itemAAD, maxBody, maxRequests, type Pool } from "./sealed-create.js";
import {
  SealedBatchesNotTakenError, SealedBatchReadError, SealedCreateError, SealedCreateRefusedError,
  SealedCreateUncertainError, SealedFormatError, SealedJobFileError, SealedRequestRejectedError, SealingKeyError,
  type ReplacedBatch,
} from "./sealed-errors.js";
import { decideThen, MAX_ENVELOPE_BYTES, refuse, type CheckedSealingKey, type SealingKeyChecker } from "./sealed-evidence.js";
import {
  checkText, encodeHeader, errorCode, finishedRead, isPoolBatch, MAX_CREATE_REPLY_BYTES, MAX_ENDPOINT_BYTES,
  MAX_MODEL_BYTES, MAX_REFUSAL_ANSWER_BYTES, MAX_REJECTED_ANSWER_BYTES, memberOf, parseSealedCreate, poolAsSent,
  readApiAnswer, returnedAnswer, sha256, SUITE_X25519, summaryFromRead,
} from "./sealed-formats.js";
import { beginX25519 } from "./sealed-hpke.js";
import {
  bodyFileName, emptyFile, errorCode as systemCode, isOneFile, jobFileBytes, NewFile, placeOf, placeOfJob, readJobFile,
  readRegularFile, removeCheckedFile, syncFolder, updateJobFile, wholePath, writeNewJobFile, type JobFile, type JobPlace,
  type Replaces, type ResultKeyRecord,
} from "./sealed-job.js";
import { parseJson } from "./sealed-json.js";
import { checkPublicHalf, openWithExternal, openWithSeed, publicFromSeed, requireSuite, type Open } from "./sealed-recipient.js";
import { verifyBatchObject, verifyCreateReply } from "./sealed-reply.js";
import {
  batchView, checkAnswers, checkSingleAnswer, checkSummary, openAnswer, type BatchView,
} from "./sealed-results.js";
import { productionChecker } from "./sealed-trust.js";
import { sleep } from "./transport.js";

const batchesPath = "/api/beta/batches";
const second = 1000;
const longestPause = 30 * second;
const longestWaitPause = 60 * second;

/** The suites that a create seals to, the first one first. */
const suites = [SUITE_X25519];

// --- what a call gets --------------------------------------------------------------

type Answer = Pick<RawAnswer, "status" | "retryAfter"> & { body: Buffer };
type Reply = Answer | NoAnswer;

/** What a call takes from the machine that it runs on. Tests put others in place. */
export const machine: {
  checker: SealingKeyChecker;
  /** Unix seconds, for the dates of the evidence. */
  clock: () => number;
  /** Milliseconds that setting the time of day does not move, for a call's own time. */
  elapsed: () => number;
  sleep: (ms: number, signal: AbortSignal | null) => Promise<void>;
} = { checker: productionChecker, clock: () => Date.now() / 1000, elapsed: () => performance.now(), sleep };

const answered = (reply: Reply): reply is Answer => "status" in reply;

// The codes that go into an error. What an answer says is signed by nobody, so
// any other code is named only as unknown, and its text is never repeated.
const namedCodes: readonly string[] = [
  "bad_request", "batch_creates_closed", "batch_deleted", "batch_expired", "batch_format_newer", "batch_format_old",
  "batch_id_conflict", "batch_not_finished", "batch_state_invalid", "batch_too_large", "invalid_api_key", "not_found",
  "pool_rule_refused", "pool_unavailable", "result_key_unusable", "sealed_header_required", "sealed_model_unavailable",
  "sealed_pool_unavailable", "sealed_request_invalid", "sealed_request_rejected", "sealing_key_expired",
  "sealing_key_lost", "sealing_key_unavailable", "sealing_key_unknown", "unsupported_endpoint",
];
const unknownCode = "unknown_code";
const namedStatuses: readonly unknown[] = [
  "validating", "in_progress", "finalizing", "completed", "failed", "expired", "cancelling", "cancelled",
];

// The model and the terms of a Pool order, by the name that an answer gives them in
// `error.param`, and what may be there. An answer can also name `pool`, the whole
// block, which has no rule here. No other name goes into an error.
const poolTakes: ReadonlyMap<string, string> = new Map([
  ["model", 'A Pool order takes a grade as its model: "advanced", "professional" or "efficient", with or without '
    + '"trustedrouter/" in front.'],
  ["pool.max_price", 'A Pool order takes as max_price a percentage in quotes from "0.01%" to "10000%", with at most two '
    + 'decimal places ("85%", say).'],
  ["pool.finish_within", "A sealed Pool order takes a finish_within from 60 seconds to three days, as a whole number with "
    + 's, m, h or d ("4h", say), and not "instant".'],
  ["pool.on_deadline", 'A sealed Pool order needs on_deadline: "cancel". Left out, it means "spot", which a sealed order '
    + "cannot have."],
  ["pool.min_privacy", 'A sealed Pool order takes "confidential" as min_privacy, or none.'],
]);

function codeOf({ body }: Answer, limit = MAX_CREATE_REPLY_BYTES): string | null {
  const code = unlessRefused(() => errorCode(readApiAnswer(body, limit, "answer")));
  return code === null || namedCodes.includes(code) ? code : unknownCode;
}

function describe(reply: Reply): string {
  if (!answered(reply)) return `no answer (${reply.failure})`;
  const code = codeOf(reply);
  if (code === unknownCode) return `${reply.status} with a code that this library does not name`;
  return code ? `${reply.status} ${code}` : String(reply.status);
}

/** What `read` gives, or null when what it reads is refused. */
function unlessRefused<T>(read: () => T): T | null {
  try {
    return read();
  } catch (error) {
    if (error instanceof SealedFormatError) return null;
    throw error;
  }
}

// --- the time of a call --------------------------------------------------------------

const retryAfterOf = (reply: Reply): number | null => answered(reply) ? reply.retryAfter : null;
/** The gateway cannot answer now. Another answer to a create may say when to ask again, and it does not count. */
const isBusy = (status: number): boolean => status === 429 || status >= 500;

/** The server's hint is a floor under the client's own pause. It never takes the pause away. */
const pauseFor = (retryAfter: number | null, pause: number): number => Math.max(pause, (retryAfter ?? 0) * second);

/**
 * Pause before another request, and say whether it may still be made. No pause
 * is made that would end after `deadline`, and the clock is looked at again
 * after it, since a pause can end late.
 */
async function pausedWithin({ signal }: SealedCall, deadline: number, ms: number): Promise<boolean> {
  if (machine.elapsed() + ms > deadline) return false;
  await machine.sleep(ms, signal);
  return machine.elapsed() <= deadline;
}

async function ask(call: SealedCall, request: SealedRequest): Promise<Reply> {
  const reply = await call.send(request);
  if (!("status" in reply)) return reply;
  const { status, retryAfter, chunks } = reply;
  return { status, retryAfter, body: Buffer.concat(chunks) };
}

// --- the job as the client holds it ------------------------------------------------------

/** A job file's path as the caller spelled it, and the same path made whole. */
function pathsOf({ file, from }: CalledPath): [given: string, whole: string] {
  const given = file instanceof URL ? fileURLToPath(file) : file;
  if (typeof given !== "string" || !given) throw new TypeError("a job file is named by a path or a file URL");
  return [given, wholePath(given, from)];
}

/**
 * Where a new job goes, and where the one is that it replaces. Both paths are made
 * whole before the first look at a folder. If the new job's folder is not there,
 * that is the file system's own error.
 */
export function newPlaces(called: CalledPath, replaced: CalledPath | null): [JobPlace, JobPlace | null] {
  const [paths, old] = [pathsOf(called), replaced && pathsOf(replaced)];
  return [placeOf(...paths), old && placeOfJob(...old)];
}

/** Where a job is that should be there. */
export const oldPlace = (called: CalledPath): JobPlace => placeOfJob(...pathsOf(called));

const viewOf = ({ header, enc, epoch }: JobFile): BatchView =>
  batchView({ header, enc, epoch: epoch.id, signingPublic: epoch.resultSigningKey });

/** Opens with the job file's seed, or with the caller's key, which is waited for until the call is aborted. */
function openerOf({ resultKey }: JobFile, { resultKey: external, signal }: SealedCall): Open {
  if (resultKey.privateSeed !== null) return openWithSeed(resultKey.suite, resultKey.privateSeed);
  if (external === null) {
    throw new SealedJobFileError(`the job's result key is kept elsewhere (${resultKey.external}); `
      + "pass it as resultKey to open its answers", "result_key_missing");
  }
  return openWithExternal(external, signal);
}

/**
 * The stored body, or null when there is none. For a body that was sealed just
 * now its hash is compared, without a second reading of the whole.
 */
function ownedBody(file: string, job: JobFile, digest: Buffer | null = null): { body: Buffer; info: BigIntStats } | null {
  const read = readRegularFile(file, maxBody);
  if (read.kind === "missing") return null;
  if (read.kind !== "read") throw new SealedJobFileError("the stored body cannot be read", "body_invalid", file);
  if (digest === null) {
    checkStoredBody(read.data, job, file);
  } else if (!sha256(read.data).equals(digest)) {
    throw new SealedJobFileError("the stored body differs from the bytes just sealed", "body_mismatch", file);
  }
  return { body: read.data, info: read.info };
}

/** The stored body is this job's create: the header that it gives with the owner is the job's, and so is its `enc`. */
function checkStoredBody(body: Buffer, job: JobFile, file: string): void {
  let header: Buffer;
  let enc: Buffer;
  try {
    const { endpoint, model, pool, seal } = parseSealedCreate(body);
    const { suite, keyId, count, sealId, resultSuite, resultPublic } = seal;
    const { owner } = viewOf(job).parsed;
    header = encodeHeader({ suite, keyId, endpoint, model, count, owner, sealId, resultSuite, resultPublic, pool });
    ({ enc } = seal);
  } catch (error) {
    if (!(error instanceof SealedFormatError)) throw error;
    throw new SealedJobFileError(`the stored body is not a sealed create (${error.reason}); it is not sent`,
      "body_invalid", file);
  }
  if (!header.equals(job.header) || !enc.equals(job.enc)) {
    throw new SealedJobFileError("the stored body is another batch's create; it is not sent", "body_mismatch", file);
  }
}

/** Remove the stored body while it is still the file that `original` was, and leave anything else alone. */
function removeBody(file: string, job: JobFile, original: BigIntStats): void {
  try {
    const held = ownedBody(file, job);
    if (held && isOneFile(original, held.info)) removeCheckedFile(file, held.info);
  } catch (error) {
    const left = error instanceof SealedJobFileError ? error.reason !== "body_changed" : systemCode(error) === "ENOENT";
    if (!left) throw error;
  }
}

function infoOf(file: string): BigIntStats | null {
  try {
    return fs.lstatSync(file, { bigint: true });
  } catch {
    return null;
  }
}

/**
 * The job is accepted: the job file says so, and the stored body goes. What
 * another program saved meanwhile counts too: a receipt that the file holds
 * already stays.
 */
function accept(place: JobPlace, job: JobFile, receipt: string | null): JobFile {
  const original = infoOf(place.body);
  const { before, after } = updateJobFile(place, job.batchId, (current) =>
    current.state === "accepted" && (receipt === null || current.receipt !== null) ? null
      : { ...current, state: "accepted", body: null, refusal: null, receipt: receipt ?? current.receipt });
  if (before.body !== null && original !== null && readJobFile(place, job.batchId).state === "accepted") {
    removeBody(place.body, job, original);
  }
  return after;
}

// --- the requests, in the form that is sealed --------------------------------------------

/**
 * Each request as the item of an ordinary create, `{"custom_id":..,"body":{..}}`,
 * in compact JSON, and its `custom_id`. What JSON cannot say is refused, and the
 * refusal quotes nothing of the request.
 */
function serializeRequests(requests: Iterable<unknown>): { plaintexts: Buffer[]; customIds: string[] } {
  const invalid = (message: string, index: number | null) => new SealedFormatError("invalid_request", message, index);
  const plaintexts: Buffer[] = [];
  const customIds: string[] = [];
  const strict = (name: string, value: unknown): unknown => {
    if (typeof value === "number" && !Number.isFinite(value)) throw new RangeError("not a JSON number");
    if (/\p{Cs}/u.test(name) || (typeof value === "string" && /\p{Cs}/u.test(value))) throw new RangeError("not Unicode");
    return value;
  };
  for (const request of requests) {
    const index = plaintexts.length;
    if (index >= maxRequests) throw invalid(`more than ${maxRequests} requests`, null);
    if (!isRecord(request)) throw invalid("a request must be an object", index);
    const item = { ...request }; // each member is read once
    if (typeof item.custom_id !== "string" || !isRecord(item.body)) {
      throw invalid("a request needs a string custom_id and a body object", index);
    }
    // JSON.stringify would write what this gives in place of the request.
    if (typeof item.toJSON === "function") throw invalid("a request with a toJSON of its own", index);
    let text: string;
    try {
      text = JSON.stringify(item, strict);
    } catch {
      throw invalid("a request that is not JSON", index);
    }
    plaintexts.push(Buffer.from(text));
    customIds.push(item.custom_id);
  }
  if (plaintexts.length === 0) throw invalid("a batch needs at least one request", null);
  return { plaintexts, customIds };
}

/** The result key that a create seals to: made from a new seed, or the caller's, whose members are read once. */
function resultKeyRecord(external: ExternalResultKey | null): ResultKeyRecord {
  if (external === null) {
    const privateSeed = crypto.randomBytes(32);
    return { suite: SUITE_X25519, publicKey: publicFromSeed(SUITE_X25519, privateSeed), privateSeed, external: null };
  }
  const { suite, publicKey, name } = external;
  requireSuite(suite);
  const copy = Buffer.from(publicKey);
  checkPublicHalf(suite, copy);
  if (typeof name !== "string" || !name) throw new TypeError("resultKey.name must be a non-empty string");
  return { suite, publicKey: copy, privateSeed: null, external: name };
}

function ownerOf({ apiKey }: SealedCall): string {
  if (!apiKey) throw new SealedFormatError("api_key_missing", "a sealed batch needs the API key it belongs to");
  try {
    return createOwner(apiKey);
  } catch {
    throw new SealedFormatError("api_key_invalid", "the API key holds white space or a character a header cannot carry");
  }
}

// --- the sealing key ---------------------------------------------------------------------

/** `GET /sealing-key` and the check of the answer. */
async function checkedKey(call: SealedCall): Promise<CheckedSealingKey> {
  const reply = await ask(call, { method: "GET", path: "/sealing-key", anonymous: true, limit: MAX_ENVELOPE_BYTES });
  if (!answered(reply) && reply.undecoded) throw refuse(1, "invalid_envelope", "the answer does not decode");
  if (!answered(reply) || reply.status !== 200) {
    const got = answered(reply) ? `status ${reply.status}` : `no answer (${reply.failure})`;
    throw new SealingKeyError(`the sealing key could not be fetched: ${got}; nothing was sealed`,
      "sealing_key_unavailable", 1);
  }
  return machine.checker.check(reply.body, Math.floor(machine.clock()), suites, call.signal ?? undefined);
}

type Frame = ReturnType<typeof createFrame>;

/**
 * The key step, then the final decision to seal with its key and the
 * encapsulation to it, in one piece. When the decision fails, because the
 * evidence expired or was superseded since it was checked, the key step runs
 * once more, and only once. Two lists that differ at one time end the call: a
 * new fetch may see only one side of a disagreement that is known.
 */
async function decidedKey(call: SealedCall, frameFor: (key: CheckedSealingKey) => Frame) {
  for (let again = false; ; again = true) {
    const key = await checkedKey(call);
    const frame = frameFor(key);
    const { header } = frame;
    try {
      const sender = decideThen(machine.checker, key, machine.clock, () => beginX25519(key.publicKey, header));
      return { key, frame, header, sender };
    } catch (error) {
      if (again || !(error instanceof SealingKeyError) || error.reason === "custody_list_conflict") throw error;
    }
  }
}

// --- create -------------------------------------------------------------------------------

export interface NewBatch {
  endpoint: string;
  model: string;
  requests: Iterable<unknown>;
  pool: Record<string, unknown> | null;
  keepCustomIds: boolean;
  replaces: JobPlace | null;
}

/**
 * Get and check the sealing key, make the result key, seal, write the body file
 * and the job file, send the create, and settle its outcome.
 *
 * Everything that can wait or fail for other reasons comes first: the files'
 * names, the packages that the check needs, the result key, the requests in
 * their form and their size, and the body's file under a temporary name. From
 * the final decision to the first send nothing waits.
 */
export async function create(call: SealedCall, place: JobPlace, batch: NewBatch): Promise<JobFile> {
  const owner = ownerOf(call);
  const { replaces } = batch;
  const endpoint = checkText(batch.endpoint, "endpoint", MAX_ENDPOINT_BYTES);
  const model = checkText(batch.model, "model", MAX_MODEL_BYTES);
  const pool: Pool | null = batch.pool === null ? null : poolAsSent(batch.pool);
  for (const taken of [place.file, place.body]) {
    if (!fs.existsSync(taken)) continue;
    const info = infoOf(taken);
    if (info?.isFile() && info.size === 0n) throw emptyFile(taken, place);
    throw new SealedJobFileError(`${path.basename(taken)} exists already; a new batch needs new files (to send a `
      + "stored body again, pass the job file alone)", "job_file_exists", taken === place.file ? place.given : taken);
  }
  const replaced = replaces === null ? null : replacesRecord(replaces);
  await machine.checker.ready();
  const resultKey = resultKeyRecord(call.resultKey);
  call.signal?.throwIfAborted(); // the requests may come from something that can be read only once
  const { plaintexts, customIds } = serializeRequests(batch.requests);
  const count = plaintexts.length;
  const sealId = crypto.randomBytes(16);
  const frameFor = ({ suite, keyId }: Pick<CheckedSealingKey, "suite" | "keyId">) => createFrame({
    suite, keyId, endpoint, model, count, owner, sealId, resultSuite: resultKey.suite,
    resultPublic: resultKey.publicKey, ...(pool === null ? {} : { pool }),
  });
  // Every key id has one length, so the size is known before the key is.
  const fitting = frameFor({ suite: SUITE_X25519, keyId: "0".repeat(32) }).fitting(plaintexts.map(({ length }) => length));
  if (fitting < count) {
    throw new SealedFormatError("create_too_large", "the sealed body would exceed the create's 10 MiB; "
      + `the first ${fitting} of the ${count} requests fit`);
  }

  let job: JobFile;
  let encoded: Buffer;
  let body: Buffer;
  let original: BigIntStats;
  const written = new NewFile(place.body);
  try {
    const { key, frame, header, sender } = await decidedKey(call, frameFor);
    const sealed = frame.encode(sender.enc, sealing(sender, plaintexts));
    ({ body } = sealed);
    job = {
      batchId: sealed.batchId, endpoint, model, count, header, enc: sender.enc, resultKey,
      epoch: {
        id: key.epoch.epochId, resultSigningKey: key.epoch.resultSigningKey,
        sealNotAfter: key.epoch.sealNotAfter, openNotAfter: key.epoch.openNotAfter,
      },
      keyEvidence: key.evidence, state: "sealed", body: bodyFileName(place.file), receipt: null, refusal: null,
      replaces: replaced, customIds: batch.keepCustomIds ? customIds : null,
    };
    encoded = jobFileBytes(job);
    original = written.write(body);
    if (replaces !== null && replaced !== null) stillReplaceable(replaces, replaced);
    written.publish();
  } finally {
    written.discard();
  }
  // The body's name is synced before the job file gets its own. When that fails,
  // the job file is written all the same: the two together are a job, and a body
  // alone is of no use.
  const unsynced = syncFolder(place.body);
  try {
    writeNewJobFile(place, encoded);
  } catch (error) {
    // The body goes only when its job file did not get its name. With it the
    // two are a job, which a later create({ jobFile }) sends.
    if (!holds(place.file, encoded)) removeBody(place.body, job, original);
    throw error;
  }
  requireSynced(unsynced ?? syncFolder(place.file), place, "The batch was not sent");
  const stored = ownedBody(place.body, job, sha256(body));
  if (stored === null) throw new SealedJobFileError("the body just sealed is gone", "body_missing", place.body);
  if (!isOneFile(original, stored.info)) {
    throw new SealedJobFileError("the body just sealed was replaced", "body_changed", place.body);
  }
  if (!holds(place.file, encoded)) {
    throw new SealedJobFileError("the job file changed before the first send", "job_file_changed", place.given);
  }
  return send(call, place, job, stored.body, true);
}

/**
 * No batch is sent while a crash could still take the job's files away: the job
 * file alone opens what comes back. `failure` is what syncing their folder gave.
 */
function requireSynced(failure: unknown, { given }: JobPlace, sent: string): void {
  if (failure === null) return;
  const code = systemCode(failure);
  throw new SealedCreateError(`the folder of the job file could not be synced (${typeof code === "string" ? code : "no code"}), `
    + `so its files might not outlast a crash. ${sent}. The job file and the stored body are kept: once the folder can be `
    + "synced, create({ jobFile }) sends the same bytes", "folder_not_synced", "stopped", given);
}

// One sender context for the whole batch: request i is its i-th message.
function* sealing(sender: ReturnType<typeof beginX25519>, plaintexts: Buffer[]): Generator<Buffer> {
  for (const [index, plaintext] of plaintexts.entries()) yield sender.seal(itemAAD(index), plaintext);
}

/** The file holds exactly `data`. */
function holds(file: string, data: Buffer): boolean {
  const read = readRegularFile(file, data.length);
  return read.kind === "read" && read.data.equals(data);
}

/** What a new job keeps of the one that it replaces, whose path it records as the caller spelled it. */
function replacesRecord(place: JobPlace): Replaces {
  const old = readJobFile(place);
  if (old.state === "accepted") {
    throw new SealedJobFileError("the job to replace was accepted already, so that batch exists: `replaces` names only "
      + "a job whose acceptance is not known. To run its requests again all the same, create a new job without "
      + "`replaces` (both batches may then be charged)", "already_accepted", place.given);
  }
  const { batchId, header, enc, epoch } = old;
  return { batchId, header, enc, epochId: epoch.id, resultSigningKey: epoch.resultSigningKey, jobFile: place.given };
}

/**
 * The job that `replaces` names, read once more when everything is prepared and
 * nothing is published or sent: the caller's own code runs while the requests
 * are read, and can have sent that job meanwhile. This makes the window smaller.
 * Another process can still send that job between this reading and the send.
 */
function stillReplaceable(place: JobPlace, before: Replaces): void {
  const now = replacesRecord(place);
  if (now.batchId !== before.batchId || now.epochId !== before.epochId
      || !now.resultSigningKey.equals(before.resultSigningKey)) {
    throw new SealedJobFileError("the job to replace changed while this one was prepared; the new job was never "
      + "published or sent", "job_file_changed", place.given);
  }
}

/**
 * A create whose outcome is not known, sent again from the stored body, byte for
 * byte. Without that body the batch is read by its id instead.
 */
export async function resend(call: SealedCall, place: JobPlace): Promise<JobFile> {
  const job = readJobFile(place);
  if (job.state === "accepted") return job;
  if (ownerOf(call) !== viewOf(job).parsed.owner) {
    throw new SealedCreateError("this job was sealed for another API key; the gateway takes it from that key only",
      "owner_mismatch", "stopped", place.given);
  }
  const stored = job.body === null ? null : ownedBody(place.body, job);
  if (stored !== null) {
    // The create that wrote the files may have ended before it synced their names.
    requireSynced(syncFolder(place.file), place, "This call sent nothing");
    return send(call, place, job, stored.body, false);
  }
  const found = await createEvidence(call, place, viewOf(job), true);
  if (found) return accept(place, job, found.receipt);
  throw new SealedCreateUncertainError("the stored body is gone, so the create cannot be sent again; a read of the "
    + "batch by its id found nothing that the epoch signed. The batch may exist all the same: refresh() the job to see "
    + "what the gateway says of it", "body_missing", place.given);
}

// --- what an answer to a create says ---------------------------------------------------------

type Outcome =
  | { kind: "accepted"; receipt: string }
  | { kind: "refused"; reason: string; refusal: string }
  | { kind: "rejected" | "not_taken" }
  | { kind: "pool_not_taken"; detail: string }
  | { kind: "uncertain"; reason: string; detail: string }
  | No;

/** The gateway said no. `gone` is a 410's. `param` is what the answer names of the create, if it does. */
interface No {
  kind: "stopped" | "gone";
  reason: string;
  detail: string;
  param?: string | null;
}

/** The `error` of an answer, which nothing signs. */
const errorIn = ({ body }: Answer): unknown =>
  memberOf(unlessRefused(() => readApiAnswer(body, MAX_CREATE_REPLY_BYTES, "answer")), "error");

/** An unknown field is answered so, and `seal` is the field that is named. */
function sealIsUnknown(reply: Answer): boolean {
  const error = errorIn(reply);
  return memberOf(error, "param") === "seal" && memberOf(error, "code") === "bad_request";
}

/** What the answer names of the create, when that is the model, the pool or one of its terms. */
function paramOf(reply: Answer): string | null {
  const param = memberOf(errorIn(reply), "param");
  return typeof param === "string" && (param === "pool" || poolTakes.has(param)) ? param : null;
}

/** What the epoch signed in an answer to a create, or the rule by which it does not verify. */
function signedIn({ status, body }: Answer, view: BatchView) {
  try {
    return verifyCreateReply(view, status, body);
  } catch (error) {
    if (!(error instanceof SealedFormatError)) throw error;
    return { kind: "unverified" as const, reason: error.reason };
  }
}

function classify(reply: Reply, view: BatchView): Outcome {
  if (!answered(reply)) return { kind: "uncertain", reason: "no_answer", detail: describe(reply) };
  const { status, body } = reply;
  if (status === 200 || status === 202) {
    const signed = signedIn(reply, view);
    if (signed.kind === "receipt") return { kind: "accepted", receipt: signed.receipt };
    const why = "reason" in signed ? signed.reason : signed.kind;
    return { kind: "uncertain", reason: "receipt_unverified", detail: `a ${status} without a receipt that verifies (${why})` };
  }
  if (status === 409) {
    const code = codeOf(reply, MAX_REFUSAL_ANSWER_BYTES);
    if (code === "sealing_key_expired") {
      const signed = signedIn(reply, view);
      if (signed.kind === "holder-refusal") return { kind: "refused", reason: signed.reason, refusal: signed.refusal };
      const why = "reason" in signed ? signed.reason : signed.kind;
      return {
        kind: "uncertain", reason: "refusal_unverified",
        detail: `409 sealing_key_expired without a refusal that verifies (${why})`,
      };
    }
    const unsettled = code === null || code === "sealing_key_unknown";
    return { kind: unsettled ? "uncertain" : "stopped", reason: code ?? "conflict", detail: describe(reply) };
  }
  if (status === 400) {
    if (body.length > MAX_REJECTED_ANSWER_BYTES) {
      const detail = `400 with an answer over ${MAX_REJECTED_ANSWER_BYTES} bytes`;
      return { kind: "stopped", reason: "too_large", detail };
    }
    const code = codeOf(reply, MAX_REJECTED_ANSWER_BYTES);
    if (code === "sealed_request_rejected") return { kind: "rejected" };
    if (code === "bad_request" && sealIsUnknown(reply)) return { kind: "not_taken" };
    const param = paramOf(reply);
    const detail = describe(reply) + (param === null ? "" : `, param ${param}`);
    if (code === "sealed_pool_unavailable" && param === "pool") return { kind: "pool_not_taken", detail };
    return { kind: "stopped", reason: code ?? "bad_request", detail, param };
  }
  const code = codeOf(reply);
  if (status === 410) return { kind: "gone", reason: code ?? "gone", detail: describe(reply) };
  return { kind: isBusy(status) ? "uncertain" : "stopped", reason: code ?? String(status), detail: describe(reply) };
}

// --- sending the create --------------------------------------------------------------------------

const mayExist = "The batch may exist and may be running. The job file is kept as it is with the stored body: create it "
  + "again from the job file (the same bytes), refresh it, or seal the requests again with `replaces` (then a second "
  + "batch may run and be charged beside the first).";

/**
 * The client's API key is still the one that the call began with, which the
 * batch's owner was hashed from. When it is not, nothing more is sent.
 */
function sameKey({ apiKey, apiKeyNow }: SealedCall, { given: file }: JobPlace, at: "first" | "later" | "body_missing"): void {
  if (apiKeyNow() === apiKey) return;
  const reason = "api_key_changed";
  switch (at) {
    case "first":
      throw new SealedCreateError("the client's API key changed during the create, and the batch was not sent. The "
        + "job file and the stored body are kept: create({ jobFile }) on a client that holds the key they were sealed "
        + "for sends the same bytes", reason, "stopped", file);
    case "body_missing":
      throw new SealedCreateUncertainError("the client's API key changed before the batch could be read. The stored "
        + "body is gone and the batch may exist. Keep the job file and refresh it with the original API key to look for "
        + "signed evidence of acceptance", reason, file);
    case "later":
      throw new SealedCreateUncertainError("the client's API key changed during the create; a create goes only with "
        + `the key that its owner was hashed from, so nothing more is sent. ${mayExist}`, reason, file);
  }
}

/** Send the stored body until its outcome is known or the time is over. The first attempt is always made. */
async function send(call: SealedCall, place: JobPlace, job: JobFile, body: Buffer, isNew: boolean): Promise<JobFile> {
  const { given: file } = place;
  const deadline = machine.elapsed() + call.timeout;
  const view = viewOf(job);
  const request: SealedRequest = {
    method: "POST", path: batchesPath, headers: { "content-type": "application/json" }, body: body.toString("latin1"),
    model: view.parsed.model, ...(call.apiKey === null ? {} : { apiKey: call.apiKey }),
  };
  let pause = second;
  for (let first = isNew; ; first = false) {
    sameKey(call, place, first ? "first" : "later");
    const reply = await ask(call, request);
    const outcome = classify(reply, view);
    const status = answered(reply) ? reply.status : null;
    switch (outcome.kind) {
      case "accepted":
        return accept(place, job, outcome.receipt);
      case "refused": {
        const found = await createEvidence(call, place, view, false);
        if (found) return accept(place, job, found.receipt);
        const { refusal } = outcome;
        const { after } = updateJobFile(place, job.batchId, (current) =>
          current.state === "accepted" ? null : { ...current, state: "refused", refusal, receipt: null });
        if (after.state === "accepted") return after; // another program holds what the epoch signed
        throw new SealedCreateRefusedError("an instance that holds the sealing key refused the batch, under its "
          + `signature (${outcome.reason}), and a read of the batch by its id found nothing that the epoch signed. `
          + "The library stops and does not seal again. The batch may exist all the same if an earlier attempt got "
          + `through. ${mayExist}`, outcome.reason, file, 409);
      }
      case "rejected":
        throw await rejected(call, reply, view, job, file);
      case "not_taken": case "pool_not_taken": {
        const current = readJobFile(place, job.batchId);
        if (current.state === "accepted") return current; // another sending of this body was accepted
        // A refusal in the job file is another call's, which had sent this body before.
        if (outcome.kind === "pool_not_taken") throw poolNotTaken(outcome.detail, file, first && current.state === "sealed");
        throw notTaken(file, first);
      }
      case "stopped": case "gone":
        throw stopped(outcome, status, file, job.batchId);
      case "uncertain": {
        const wait = pauseFor(status !== null && isBusy(status) ? retryAfterOf(reply) : null, pause);
        pause = Math.min(pause * 2, longestPause);
        if (!await pausedWithin(call, deadline, wait)) {
          throw new SealedCreateUncertainError(`the outcome of the create is not known: the last answer was `
            + `${outcome.detail}, and no further attempt fits in the time allowed. ${mayExist}`,
          outcome.reason, file, status);
        }
      }
    }
  }
}

/**
 * An instance answered the `seal` block as an unknown field, so this sending
 * created nothing. This call knows only its own attempts, so it never says that
 * the files can go.
 */
function notTaken(file: string, first: boolean): SealedCreateError {
  const reason = "sealed_batches_not_taken";
  if (first) {
    return new SealedBatchesNotTakenError("the gateway does not take sealed batches from this account: it answered the "
      + "create's seal block as an unknown field. This sending of the body created nothing. If anything else sent the "
      + "same body (another call with this job file, or a fetch of yours that sends a request again), that batch may "
      + "exist, and reading it takes the job file.", reason, file, 400);
  }
  return new SealedCreateUncertainError("an instance of the gateway answered the create's seal block as an unknown "
    + "field: it does not take sealed batches from this account. This body may have been sent before, without an "
    + `answer that settled it, so another instance may have taken it. ${mayExist}`, reason, file, 400);
}

/**
 * An instance takes no sealed Pool orders from this account now. It says so to a
 * repeated create too, also when the batch exists: the gateway can stop taking such
 * creates while it goes on with the orders that it has. So after an earlier sending
 * nothing is settled, and a read may tell more: how the order stands, or that the
 * time for reading it is over. This call knows its own attempts and what the job
 * file records. Another sending of the body is recorded there only once something
 * signed has come back for it.
 */
function poolNotTaken(detail: string, file: string, first: boolean): SealedCreateError {
  const reason = "sealed_pool_unavailable";
  if (first) {
    return new SealedCreateError(`the gateway takes no sealed Pool orders from this account now (${detail}). It did not `
      + "take this sending of the body, and the library does not seal again by itself. If anything else may have sent the "
      + "same body (another call with this job file, or a fetch of yours that sends a request again), an order may exist: "
      + "refresh() the job first, once no other call is working on its job file. The job file and the stored body are "
      + "kept. As long as no acceptance is known, create({ jobFile }) can send the same bytes again once the gateway "
      + "takes sealed Pool orders. The answer is not signed, so it proves nothing about the batch.",
    reason, "stopped", file, 400, "pool");
  }
  return new SealedCreateUncertainError("an instance of the gateway takes no sealed Pool orders from this account now "
    + `(${detail}). This body may have been sent before, and an earlier sending may have been accepted: refresh() the job `
    + `first, once no other call is working on its job file. ${mayExist}`, reason, file, 400, "pool");
}

// Answers after which the same bytes may go through later, once their cause is
// put right: a key, an access, a route, or a size limit on the way.
const sendLater: readonly (number | null)[] = [401, 403, 404, 413];
const keyLost = "The gateway reports that the sealing key was lost before the batch finished. Keep the job file and any "
  + "saved body private. As the owner, contact support with the batch ID to request a refund of all charges for this "
  + "job. If you still need results after confirming the loss, submit a new batch with a new job file. The library will "
  + "not resubmit automatically.";
/** What `410 batch_expired` says of a batch: a Pool order can be read for a shorter time than the others. */
const readWindowClosed = (batchId: string): string => `The ${isPoolBatch(batchId) ? 25 : 28}-day read window from endedAt `
  + "has closed. The gateway no longer serves the results. Keep the job file and any results you saved.";

function stopped({ kind, reason, detail, param = null }: No, status: number | null, file: string,
                 batchId: string): SealedCreateError {
  let hint = "";
  if (status === 410 && reason === "sealing_key_lost") hint = ` ${keyLost}`;
  if (status === 410 && reason === "batch_expired") hint = ` ${readWindowClosed(batchId)}`;
  const rule = param === null ? undefined : poolTakes.get(param);
  if (rule !== undefined && isPoolBatch(batchId)) {
    hint = ` ${rule} The model and the terms are part of what was sealed: to change one, create a new batch with a new job `
      + "file.";
  }
  const lost = ["batch_deleted", "batch_expired", "sealing_key_lost"].includes(reason);
  const again = sendLater.includes(status) && !lost
    ? "sending the same body again now would not help, and the library does not seal again by itself. The job file and "
      + "the stored body are kept: once that is put right, create({ jobFile }) sends the same bytes again."
    : "sending the same body again would not help, and the library does not seal again by itself.";
  return new SealedCreateError(`the gateway said no (${detail}); ${again}${hint} The answer is not signed, so it proves `
    + "nothing about the batch.", reason, kind, file, status, param);
}

async function rejected(call: SealedCall, reply: Reply, view: BatchView, job: JobFile, file: string): Promise<SealedCreateError> {
  try {
    const signed = verifyCreateReply(view, 400, answered(reply) ? reply.body : Buffer.alloc(0));
    if (signed.kind !== "signed-detail") throw new SealedFormatError("rejected_answer");
    const detail = await signed.open(openerOf(job, call));
    return new SealedRequestRejectedError(`request ${detail.index} is not valid (${detail.rule}): ${detail.message}`,
      detail, file);
  } catch (error) {
    call.signal?.throwIfAborted(); // the caller's reason can be an error of this kind too
    if (!(error instanceof SealedFormatError || error instanceof SealedJobFileError)) throw error;
    return new SealedCreateError("the gateway said a request was not valid, and its answer could not be checked "
      + `(${error.reason}). The library stops and does not seal again.`, "detail_unverified", "unchecked", file, 400);
  }
}

// --- reading ---------------------------------------------------------------------------------------

/** Something that the epoch signed for a batch, verified. */
interface Evidence {
  kind: "receipt" | "summary" | "answer";
  receipt: string | null;
}

function read(call: SealedCall, view: BatchView, apiKey: string | null = null): Promise<Reply> {
  return ask(call, {
    method: "GET", path: `${batchesPath}/${view.batchId}`,
    headers: { "TR-Sealed-Header": view.header.toString("base64"), "TR-Sealed-Enc": view.enc.toString("base64") },
    ...(apiKey === null ? {} : { apiKey }),
  });
}

/**
 * A receipt, a final summary or one answer in a read, each checked on its own
 * with the key that the client holds. No key and no statement is taken from the
 * answer.
 */
function signedEvidence(document: unknown, view: BatchView): Evidence | null {
  if (memberOf(document, "sealed") !== true) return null;
  const receipt = unlessRefused(() => verifyBatchObject(view, document));
  if (receipt !== null) return { kind: "receipt", receipt };
  if (unlessRefused(() => checkSummary(summaryFromRead(document), view))) return { kind: "summary", receipt: null };
  const results = memberOf(document, "results");
  const verifies = (answer: unknown) => unlessRefused(() => {
    checkSingleAnswer(returnedAnswer(answer), view);
    return true;
  }) === true;
  return Array.isArray(results) && results.some(verifies) ? { kind: "answer", receipt: null } : null;
}

function evidenceIn(reply: Reply, view: BatchView): Evidence | null {
  if (!answered(reply) || reply.status !== 200) return null;
  return signedEvidence(unlessRefused(() => readApiAnswer(reply.body, null, "read answer")), view);
}

/** A read inside a create goes with the key that the create began with. */
async function createEvidence(call: SealedCall, place: JobPlace, view: BatchView, bodyMissing: boolean): Promise<Evidence | null> {
  sameKey(call, place, bodyMissing ? "body_missing" : "later");
  return evidenceIn(await read(call, view, call.apiKey), view);
}

function gone(reply: Answer, { batchId, state, receipt }: JobFile): SealedBatchReadError {
  const code = codeOf(reply);
  const { status } = reply;
  if (status === 410 && code === "batch_deleted") {
    return new SealedBatchReadError("the batch was deleted; its answers are gone", code, "deleted", status);
  }
  if (status === 410 && code === "batch_expired") {
    return new SealedBatchReadError(readWindowClosed(batchId), code, "expired", status);
  }
  if (status === 410 && code === "sealing_key_lost") return new SealedBatchReadError(keyLost, code, "key_lost", status);
  if (status === 404) {
    const proven = state === "accepted" && receipt !== null;
    let known = "A 404 is not signed and proves nothing: whether the batch exists is still not known";
    if (proven) {
      known = "The job file holds proof, signed by the epoch, that the batch was accepted: storage may have removed it since";
    } else if (state === "accepted") {
      known = "The file records an accepted batch without a saved receipt";
    }
    return new SealedBatchReadError(`the gateway says it has no such batch. ${known}`, "not_found", "not_found", status, proven);
  }
  return new SealedBatchReadError(`the read was answered ${describe(reply)}`, code ?? String(status), "stopped", status);
}

/**
 * One read of the batch, made again while its answer says that another instance
 * or a later moment answers better, and while the next read would start in time.
 * Anything but a 200 ends it with an error.
 */
async function readAnswering(call: SealedCall, view: BatchView, job: JobFile, deadline: number) {
  let pause = second;
  for (;;) {
    const reply = await read(call, view);
    if (answered(reply)) {
      if (reply.status === 200) return { reply, document: readApiAnswer(reply.body, null, "read answer") };
      if (![429, 502, 503, 504].includes(reply.status)) throw gone(reply, job);
    }
    const wait = pauseFor(retryAfterOf(reply), pause);
    pause = Math.min(pause * 2, longestPause);
    if (!await pausedWithin(call, deadline, wait)) {
      throw new SealedBatchReadError("the read gave no usable answer, and no further one fits in the time allowed: "
        + describe(reply), "unavailable", "unavailable", answered(reply) ? reply.status : null);
    }
  }
}

// --- the state of a job ------------------------------------------------------------------------------

/** Keeps the batch that a job replaces, and the first report that it was accepted, for the life of a job object. */
interface History {
  original: Replaces | null;
  verified: ReplacedBatch | null;
}

/** Open a job file. With `expected` it must still hold that batch. No network. */
export function openJob(place: JobPlace, expected: string | null = null): OpenedBatch {
  const job = readJobFile(place, expected);
  const id = job.batchId;
  const { suite, resultSuite } = viewOf(job).parsed;
  const history: History = { original: job.replaces, verified: null };
  return {
    id, suite, resultSuite,
    state: () => readJobFile(place, id).state,
    refresh: async (call) => {
      const deadline = machine.elapsed() + call.timeout;
      return refreshed(call, place, readJobFile(place, id), deadline, history);
    },
    wait: (call) => wait(call, place, id, history),
    results: (call) => results(call, place, id),
    verify: (saved) => verifySaved(place, id, saved),
  };
}

async function refreshed(call: SealedCall, place: JobPlace, held: JobFile, deadline: number, history: History): Promise<SealedBatchStatus> {
  let job = held;
  const view = viewOf(job);
  const replaces = history.original;
  try {
    const { reply, document } = await readAnswering(call, view, job, deadline);
    let summary: SealedBatchSummary | null = null;
    let receiptVerified = false;
    if (isRecord(document) && Object.hasOwn(document, "final")) {
      try {
        ({ summary } = checkSummary(summaryFromRead(document), view));
      } catch (error) {
        job = acceptEvidence(place, job, document, view);
        throw error;
      }
      job = accept(place, job, null);
    } else {
      const receipt = unlessRefused(() => verifyBatchObject(view, document));
      receiptVerified = receipt !== null;
      if (receipt !== null) job = accept(place, job, receipt);
      else job = acceptEvidence(place, job, document, view);
    }
    const replaced = replaces === null ? null : await replacedReport(call, place, replaces, history);
    const status = summary?.status ?? memberOf(document, "status");
    return {
      id: job.batchId, state: job.state, status: typeof status === "string" ? status : null, ended: summary !== null,
      requestCounts: memberOf(document, "request_counts") ?? null, summary, receiptVerified, replaced,
      retryAfter: reply.retryAfter,
    };
  } catch (error) {
    if (replaces === null || !(error instanceof SealedBatchReadError || error instanceof SealedFormatError)) throw error;
    // The job has no usable answer of its own. What is known of the batch that
    // it replaces is reported all the same.
    throw withReplaced(error, await replacedReport(call, place, replaces, history), job.state);
  }
}

/** The job is accepted when anything in the read is signed for it. */
function acceptEvidence(place: JobPlace, job: JobFile, document: unknown, view: BatchView): JobFile {
  const found = signedEvidence(document, view);
  return found ? accept(place, job, found.receipt) : job;
}

function withReplaced<E extends SealedBatchReadError | SealedFormatError>(error: E, report: ReplacedBatch, state: SealedBatchState): E {
  const { accepted, batchId, jobFile, jobFileFound } = report;
  const where = jobFileFound ? `its job file is ${jobFile}`
    : `its job file (${jobFile}) cannot be found; it alone opens that batch's answers`;
  error.message += accepted
    ? ` The batch this job replaces (${batchId}) was accepted after all, by something its epoch signed; ${where}. This `
      + `job's own state is still ${state}.`
    : ` Nothing that its epoch signed was found for the batch this job replaces (${batchId}).`;
  error.replaced = report;
  return error;
}

/**
 * The batch that this job replaces, read by its id with its own header and `enc`
 * and checked with its own epoch's key. Its files stay as they are.
 */
async function replacedReport(call: SealedCall, place: JobPlace, replaces: Replaces, history: History): Promise<ReplacedBatch> {
  const { batchId, header, enc, epochId, resultSigningKey, jobFile } = replaces;
  const view = batchView({ header, enc, epoch: epochId, signingPublic: resultSigningKey });
  const found = evidenceIn(await read(call, view), view);
  // Beside this job, or from the process's own folder. The system resolves both.
  const spelled = path.isAbsolute(jobFile) ? [jobFile] : [path.dirname(place.file) + path.sep + jobFile, jobFile];
  const jobFileFound = spelled.some((file) => {
    try {
      const old = readJobFile(placeOf(file), batchId);
      return old.epoch.id === epochId && old.epoch.resultSigningKey.equals(resultSigningKey);
    } catch {
      return false;
    }
  });
  const report = history.verified ?? {
    batchId, jobFile, accepted: found !== null, jobFileFound, evidence: found?.kind ?? null,
  };
  if (found) history.verified = report;
  // The caller gets a copy, since the first report that says "accepted" is kept.
  return { ...report, jobFileFound };
}

/** `refresh` until the job has ended, by one deadline for the whole call. The first read is always made. */
async function wait(call: SealedCall, place: JobPlace, id: string, history: History): Promise<SealedBatchStatus> {
  const deadline = machine.elapsed() + call.timeout;
  let pause = 2 * second;
  let job = readJobFile(place, id);
  for (;;) {
    const status = await refreshed(call, place, job, deadline, history);
    if (status.ended) return status;
    const delay = pauseFor(status.retryAfter, pause);
    pause = Math.min(pause * 1.5, longestWaitPause);
    let inTime = await pausedWithin(call, deadline, delay);
    if (inTime) {
      // The file is read again for each read, and that takes time too.
      job = readJobFile(place, id);
      inTime = machine.elapsed() <= deadline;
    }
    if (!inTime) {
      const named = namedStatuses.includes(status.status) ? status.status : "unknown";
      const error = new SealedBatchReadError("the job had not ended, and no further read fits in the time allowed (its "
        + `status was ${named}, as the gateway said it; not signed)`, "timeout", "timeout");
      throw status.replaced === null ? error : withReplaced(error, status.replaced, status.state);
    }
  }
}

// --- the results ---------------------------------------------------------------------------------------

/**
 * Every answer in request order, each verified and opened. Nothing is given
 * before the summary and the whole set of answers have passed checks 1 to 3.
 */
async function* results(call: SealedCall, place: JobPlace, id: string): AsyncGenerator<SealedBatchResult, void, undefined> {
  const deadline = machine.elapsed() + call.timeout;
  const job = readJobFile(place, id);
  const view = viewOf(job);
  const { document } = await readAnswering(call, view, job, deadline);
  if (!isRecord(document) || !Object.hasOwn(document, "final")) {
    const status = memberOf(document, "status");
    throw new SealedBatchReadError(`the job has not ended (its status is ${namedStatuses.includes(status) ? String(status)
      : "unknown"}, as the gateway says it; not signed); its answers are served once it has`, "not_finished", "not_finished");
  }
  let answers;
  try {
    const parts = finishedRead(document);
    ({ answers } = checkAnswers(parts.summary, parts.answers, view));
  } catch (error) {
    if (error instanceof SealedFormatError) acceptEvidence(place, job, document, view);
    throw error;
  }
  accept(place, job, null);
  const open = openerOf(readJobFile(place, id), call);
  for (const answer of answers) {
    call.signal?.throwIfAborted(); // since the answer before was given
    let plaintext: Buffer;
    try {
      plaintext = await openAnswer(answer, view, open);
    } finally {
      call.signal?.throwIfAborted(); // while this one was opened, whatever came of it
    }
    const item = isUtf8(plaintext) ? parseJson(plaintext.toString("utf8")) : null;
    const customId = memberOf(item, "custom_id");
    yield {
      index: answer.index, customId: typeof customId === "string" ? customId : null,
      response: memberOf(item, "response") ?? null, error: memberOf(item, "error") ?? null, run: answer.run, plaintext,
    };
  }
}

/**
 * Checks 1 to 3 on the saved answer to a read of a finished job, without the
 * network. Nothing is opened, so a job whose result key is elsewhere verifies too.
 */
function verifySaved(place: JobPlace, id: string, saved: Uint8Array): SealedBatchSummary {
  const { summary, answers } = finishedRead(readApiAnswer(saved, null, "saved answer"));
  return checkAnswers(summary, answers, viewOf(readJobFile(place, id))).summary;
}
