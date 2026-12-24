// Byte formats of sealed batches as a client reads them back. sealed-create.ts
// writes the header and the create; this module reads both again, and holds the
// JSON objects that are signed or stored. No key is used here.
//
// JSON is read in two ways, and they differ on purpose:
//
//   One spelling        The stored bytes of an object, read strictly: fields in
//                       their order and no others, no white space, no escape,
//                       integers in decimal, hex in lower case, base64 with its
//                       padding. A member given twice is refused.
//   An API answer       Ordinary JSON as stock parsers read it. The bytes must
//                       be valid UTF-8 without a byte order mark. Members come
//                       in any order, and of a member given twice the last
//                       counts. Only an object that the client hashes or
//                       verifies is written again, in its one spelling, and
//                       those are the bytes it checks.
import { Buffer, constants, isAscii, isUtf8 } from "node:buffer";
import { createHash } from "node:crypto";
import {
  batchIdOf, canonical, createFrame, labelled, maxBody, maxRequests, suiteSizes, u64, type Pool,
} from "./sealed-create.js";
import { SealedFormatError } from "./sealed-errors.js";
import { parseJson, scanJson } from "./sealed-json.js";
import { isRecord, ownProperty, setOwn } from "./records.js";

export const SUITE_X25519 = "x25519-hkdf-sha256-aes-256-gcm";
export const SUITE_XWING = "xwing-hkdf-sha256-aes-256-gcm";
const suites = [SUITE_X25519, SUITE_XWING];

export const MAX_HEADER_BYTES = 4096;
export const MAX_ENDPOINT_BYTES = 256;
export const MAX_MODEL_BYTES = 1024;
export const MAX_POOL_TEXT_BYTES = 128;
export const MAX_CREATE_REPLY_BYTES = 64 * 1024;
export const MAX_HANDED_ON_BYTES = 4096;
export const MAX_REFUSAL_ANSWER_BYTES = 4096;
const maxDetail = 16 * 1024;
const maxDetailPlaintext = 8 * 1024;
const maxDetailMessage = 4096;
// The body of 400 sealed_request_rejected: the detail and what the gateway writes around it.
export const MAX_REJECTED_ANSWER_BYTES =
  maxDetail + '{"error":{"code":"sealed_request_rejected","detail":}}'.length;
const minCiphertext = 17;
const maxJsonInteger = 2 ** 53;
const maxInt64 = (1n << 63n) - 1n;

export const POOL_FIELDS = ["max_price", "finish_within", "on_deadline", "min_privacy"] as const;
export const REFUSAL_REASONS = ["seal_window_closed", "hard_end_beyond_epoch"];
export const SUMMARY_STATUSES = ["completed", "expired", "cancelled", "failed"];

export type Json = Record<string, unknown>;

export function invalidValue(detail: string): SealedFormatError {
  return new SealedFormatError("invalid_value", detail);
}

export function sha256(data: Uint8Array | string): Buffer {
  return createHash("sha256").update(data).digest();
}

export function suiteInfo(name: unknown): { enc: number; public: number } {
  if (typeof name !== "string" || !suites.includes(name)) {
    throw new SealedFormatError("unknown_suite", "not a suite of sealed batches");
  }
  return suiteSizes(name);
}

/** Standard base64 with padding, in the one spelling of its bytes. */
export function decodeBase64(value: unknown, what: string): Buffer {
  if (typeof value !== "string" || !value) throw invalidValue(`${what} must be non-empty base64`);
  // Buffer skips what is not base64, so the bytes are written again to compare.
  const decoded = Buffer.from(value, "base64");
  if (decoded.toString("base64") !== value) throw invalidValue(`${what} is not canonical base64`);
  return decoded;
}

/** A text: printable ASCII other than the quotation mark and the backslash. */
export function checkText(value: unknown, what: string, limit: number): string {
  if (typeof value !== "string") throw invalidValue(`${what} must be a string`);
  if (!value) throw invalidValue(`${what} must not be empty`);
  if (/[^ -~]|["\\]/.test(value)) throw invalidValue(`${what} holds a character a text may not hold`);
  if (value.length > limit) throw invalidValue(`${what} is longer than ${limit} bytes`);
  return value;
}

export function checkHex(value: unknown, what: string, digits: 32 | 64): string {
  if (typeof value !== "string" || value.length !== digits || /[^0-9a-f]/.test(value)) {
    throw invalidValue(`${what} must be ${digits} lowercase hex digits`);
  }
  return value;
}

export function checkBatchId(value: unknown, what = "batch_id"): string {
  if (typeof value !== "string" || !/^batch_(?:pool_)?[0-9a-f]{32}$/.test(value)) {
    throw invalidValue(`${what} is not a well-formed batch id`);
  }
  return value;
}

export function isPoolBatch(batchId: string): boolean {
  return checkBatchId(batchId).startsWith("batch_pool_");
}

/** A Pool run's name, `<generation>-<n>`. A managed job's answers have the empty one. */
export function checkRun(value: unknown, what: string, allowEmpty: boolean): string {
  if (value === "" && allowEmpty) return "";
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]{0,18})-[1-9][0-9]{0,18}$/.test(value)
      || value.split("-").some((part) => BigInt(part) > maxInt64)) {
    throw invalidValue(`${what} is not a well-formed run name`);
  }
  return value;
}

/** `items` of a kept entry: ascending `a` or `a-b`, neither overlapping nor adjacent. */
export function parseKeptItems(items: unknown): [bigint, bigint][] {
  if (typeof items !== "string") throw invalidValue("kept items");
  let previous = -2n;
  return items.split(",").map((part) => {
    const match = /^(0|[1-9][0-9]{0,15})(?:-(0|[1-9][0-9]{0,15}))?$/.exec(part);
    if (match?.[1] === undefined) throw invalidValue("kept items");
    const first = BigInt(match[1]);
    const last = match[2] === undefined ? first : BigInt(match[2]);
    if (match[2] !== undefined && first >= last) throw invalidValue("kept items range");
    if (first <= previous + 1n) throw invalidValue("kept items order");
    previous = last;
    return [first, last];
  });
}

/** The run that `kept` names for each index, each exactly once. */
export function keptRuns(kept: unknown, count: number): string[] {
  const runs = new Map<number, string>();
  if (!Array.isArray(kept)) throw invalidValue("kept must be a list");
  const entries: unknown[] = kept;
  for (const entry of entries) {
    if (!isRecord(entry)) throw invalidValue("kept entry");
    const run = checkRun(ownProperty(entry, "run"), "kept run", false);
    for (const [first, last] of parseKeptItems(ownProperty(entry, "items"))) {
      if (last >= BigInt(count)) throw invalidValue("kept names an index beyond count");
      for (let index = Number(first); index <= Number(last); index++) {
        if (runs.has(index)) throw invalidValue("kept names an index twice");
        runs.set(index, run);
      }
    }
  }
  if (runs.size !== count) throw invalidValue("kept does not name every index");
  return Array.from({ length: count }, (_, index) => runs.get(index) ?? "");
}

// --- the header and the ids ---------------------------------------------------

export interface PoolTerms {
  max_price: string;
  finish_within: string;
  on_deadline: string;
  min_privacy: string;
}

/** The header of a sealed batch, which is the `info` of the create's HPKE context. */
export interface Header {
  suite: string;
  keyId: string;
  endpoint: string;
  model: string;
  count: number;
  owner: string;
  sealId: Buffer;
  resultSuite: string;
  resultPublic: Buffer;
  pool: PoolTerms | null;
}

const headerError = (detail: string) => new SealedFormatError("invalid_header", detail);

function splitCanonical(raw: Buffer, label: string, count: number): Buffer[] {
  const prefix = canonical(label);
  if (!raw.subarray(0, prefix.length).equals(prefix)) throw headerError("label");
  const fields: Buffer[] = [];
  let at = prefix.length;
  for (let i = 0; i < count; i++) {
    if (at + 4 > raw.length) throw headerError("truncated length");
    const end = at + 4 + raw.readUInt32BE(at);
    if (end > raw.length) throw headerError("truncated field");
    fields.push(raw.subarray(at + 4, end));
    at = end;
  }
  if (at !== raw.length) throw headerError("trailing bytes");
  return fields;
}

/** The header's canonical bytes back to its fields. Any other bytes are refused. */
export function parseHeader(raw: Buffer): Header {
  if (raw.length > MAX_HEADER_BYTES) throw new SealedFormatError("header_too_large");
  const fields = splitCanonical(raw, "header", 11);
  const field = (index: number): Buffer => fields[index] ?? Buffer.alloc(0);
  const ascii = (value: Buffer): string => {
    if (!isAscii(value)) throw headerError("a text is not ASCII");
    return value.toString("latin1");
  };
  const integer = (value: Buffer): number => {
    if (value.length !== 8) throw headerError("an integer must be 8 bytes");
    return Number(value.readBigUInt64BE());
  };
  let pool: PoolTerms | null = null;
  if (field(10).length > 0) {
    const [price = "", finish = "", deadline = "", privacy = ""] =
      splitCanonical(field(10), "header-pool", 4).map(ascii);
    pool = { max_price: price, finish_within: finish, on_deadline: deadline, min_privacy: privacy };
  }
  if (integer(field(0)) !== 1) throw headerError("v");
  const header: Header = {
    suite: ascii(field(1)), keyId: ascii(field(2)), endpoint: ascii(field(3)), model: ascii(field(4)),
    count: integer(field(5)), owner: ascii(field(6)), sealId: Buffer.from(field(7)),
    resultSuite: ascii(field(8)), resultPublic: Buffer.from(field(9)), pool,
  };
  // The writer checks every field, and it gives one header for them.
  let written: Buffer;
  try {
    written = encodeHeader(header);
  } catch {
    throw headerError("a field breaks its rule");
  }
  if (!written.equals(raw)) throw headerError("not the canonical bytes");
  return header;
}

export function encodeHeader({ pool, ...fields }: Header): Buffer {
  return createFrame(pool === null ? fields : { ...fields, pool }).header;
}

export function computeBatchId(header: Buffer, enc: Buffer): string {
  const parsed = parseHeader(header);
  if (enc.length !== suiteInfo(parsed.suite).enc) {
    throw invalidValue("enc does not have its suite's length");
  }
  return batchIdOf(header, enc, parsed.pool !== null);
}

/** The id of a sealing key: the first 16 bytes of the hash of its suite and public half. */
export function keyId(suite: string, publicKey: Buffer): string {
  suiteInfo(suite);
  return sha256(labelled("key-id", suite, publicKey)).toString("hex").slice(0, 32);
}

// --- the messages that are signed or used as HPKE info -------------------------

function hash32(headerHash: string): Buffer {
  return Buffer.from(checkHex(headerHash, "header hash", 64), "hex");
}

export function receiptMessage(batchId: string, headerHash: string): Buffer {
  return canonical("receipt", checkBatchId(batchId), hash32(headerHash));
}

export function refusalMessage(batchId: string, headerHash: string, reason: string): Buffer {
  if (!REFUSAL_REASONS.includes(reason)) throw invalidValue("refusal reason");
  return canonical("refusal", checkBatchId(batchId), hash32(headerHash), reason);
}

export function createErrorInfo(batchId: string, headerHash: string): Buffer {
  return canonical("create-error", checkBatchId(batchId), hash32(headerHash));
}

export function createErrorMessage(batchId: string, headerHash: string, enc: Buffer, ciphertext: Buffer): Buffer {
  return canonical("create-error-sig", checkBatchId(batchId), hash32(headerHash), sha256(enc), sha256(ciphertext));
}

export interface AnswerPlace {
  batchId: string;
  headerHash: string;
  index: number;
  count: number;
  run: string;
}

export function answerInfo({ batchId, headerHash, index, count, run }: AnswerPlace): Buffer {
  return canonical("answer", checkBatchId(batchId), hash32(headerHash), u64(index), u64(count), run);
}

export function answerMessage(place: AnswerPlace, enc: Buffer, ciphertext: Buffer): Buffer {
  const { batchId, headerHash, index, count, run } = place;
  return canonical("answer-sig", checkBatchId(batchId), hash32(headerHash), u64(index), u64(count), run,
    sha256(enc), sha256(ciphertext));
}

/** The signature of a summary covers its stored bytes without the `sig` member. */
export function summaryMessage(batchId: string, summary: Buffer): Buffer {
  const member = ',"sig":';
  const at = summary.indexOf(member);
  if (at < 0 || summary.indexOf(member, at + 1) >= 0) throw invalidValue("the summary's sig field");
  return canonical("final", checkBatchId(batchId), sha256(Buffer.concat([summary.subarray(0, at), Buffer.from("}")])));
}

// --- objects in one spelling ----------------------------------------------------

type Check = (value: unknown, what: string) => unknown;

interface Field {
  name: string;
  check: Check;
  optional?: boolean;
  /** For an object, or a list of objects: the order of its members. */
  members?: readonly Field[];
}

export interface Schema {
  what: string;
  limit: number;
  fields: readonly Field[];
  /** The rules between the fields. */
  rules?: (value: Json) => void;
}

function hasExactly(value: Json, names: readonly string[]): boolean {
  const given = Object.keys(value);
  return given.length === names.length && names.every((name, index) => given[index] === name);
}

function checkObject(value: unknown, fields: readonly Field[], what: string): Json {
  if (!isRecord(value)) throw invalidValue(`${what} must be an object`);
  const present = fields.filter(({ name, optional }) => !optional || Object.hasOwn(value, name));
  if (!hasExactly(value, present.map(({ name }) => name))) {
    throw new SealedFormatError("invalid_fields", `${what} does not have exactly its fields in order`);
  }
  return Object.fromEntries(present.map(({ name, check }) => [name, check(value[name], `${what}.${name}`)]));
}

const uint = (minimum = 0): Check => (value, what) => {
  if (typeof value !== "number" || !Number.isInteger(value) || value < minimum || value > maxJsonInteger) {
    throw invalidValue(`${what} must be an integer from ${minimum} to 2^53`);
  }
  return value === 0 ? 0 : value; // -0 is read as 0
};
const version: Check = (value, what) => {
  if (value !== 1) throw invalidValue(`${what} must be 1`);
  return value;
};
const hex = (digits: 32 | 64): Check => (value, what) => checkHex(value, what, digits);
const base64 = (fits: (length: number) => boolean): Check => (value, what) => {
  if (!fits(decodeBase64(value, what).length)) throw invalidValue(`${what} has the wrong length`);
  return value;
};
const oneOf = (values: readonly string[]): Check => (value, what) => {
  if (typeof value !== "string" || !values.includes(value)) throw invalidValue(`${what} is not one of its values`);
  return value;
};
const trueOrFalse: Check = (value, what) => {
  if (typeof value !== "boolean") throw invalidValue(`${what} must be true or false`);
  return value;
};
const batchIdField: Check = (value, what) => checkBatchId(value, what);
const runField = (allowEmpty: boolean): Check => (value, what) => checkRun(value, what, allowEmpty);
const itemsField: Check = (value) => {
  parseKeptItems(value);
  return value;
};
const object = (name: string, members: readonly Field[]): Field =>
  ({ name, members, check: (value, what) => checkObject(value, members, what) });
const list = (name: string, members: readonly Field[]): Field => ({
  name, members, optional: true,
  check(value, what) {
    if (!Array.isArray(value) || value.length === 0) throw invalidValue(`${what} must be a list`);
    const entries: unknown[] = value;
    return entries.map((entry, index) => checkObject(entry, members, `${what}[${index}]`));
  },
});

const suiteField: Check = oneOf(suites);
const signature = base64((length) => length === 64);
const encapsulation = base64((length) => suites.some((name) => suiteSizes(name).enc === length));
const ciphertextField = base64((length) => length >= minCiphertext);

export const SEAL_BLOCK: Schema = {
  what: "seal", limit: 4096,
  fields: [
    { name: "v", check: version },
    { name: "suite", check: suiteField },
    { name: "key_id", check: hex(32) },
    { name: "enc", check: encapsulation },
    { name: "seal_id", check: hex(32) },
    object("result_key", [
      { name: "suite", check: suiteField },
      { name: "public_key", check: base64((length) => suites.some((name) => suiteSizes(name).public === length)) },
    ]),
    { name: "count", check: uint(1) },
  ],
  rules({ suite, enc, result_key: result }) {
    if (decodeBase64(enc, "seal.enc").length !== suiteInfo(suite).enc) {
      throw invalidValue("seal.enc does not have its suite's length");
    }
    if (!isRecord(result) || decodeBase64(result.public_key, "seal.result_key.public_key").length
        !== suiteInfo(result.suite).public) {
      throw invalidValue("seal.result_key.public_key does not have its suite's length");
    }
  },
};

export const API_SEAL: Schema = {
  what: "seal", limit: 4096,
  fields: [
    { name: "epoch", check: hex(32) },
    { name: "header_hash", check: hex(64) },
    { name: "receipt", check: signature },
  ],
};

export const SIGNED_REFUSAL: Schema = {
  what: "signed refusal", limit: 4096,
  fields: [
    { name: "batch_id", check: batchIdField },
    { name: "epoch", check: hex(32) },
    { name: "reason", check: oneOf(REFUSAL_REASONS) },
    { name: "sig", check: signature },
  ],
};

export const SEALED_DETAIL: Schema = {
  what: "detail", limit: maxDetail,
  fields: [
    { name: "enc", check: encapsulation },
    { name: "ciphertext", check: ciphertextField },
    { name: "sig", check: signature },
  ],
};

export const RETURNED_ANSWER: Schema = {
  what: "answer", limit: 256 * 1024 * 1024,
  fields: [
    { name: "index", check: uint() },
    { name: "run", check: runField(true) },
    { name: "enc", check: encapsulation },
    { name: "ciphertext", check: ciphertextField },
    { name: "sig", check: signature },
  ],
};

export const FINAL_SUMMARY: Schema = {
  what: "summary", limit: 4 * 1024 * 1024,
  fields: [
    { name: "v", check: version },
    { name: "batch_id", check: batchIdField },
    { name: "header_hash", check: hex(64) },
    { name: "epoch", check: hex(32) },
    { name: "status", check: oneOf(SUMMARY_STATUSES) },
    { name: "count", check: uint() },
    { name: "completed", check: uint() },
    { name: "failed", check: uint() },
    { name: "created_at", check: uint() },
    { name: "finalized_at", check: uint() },
    { name: "ended_at", check: uint() },
    object("usage", [
      { name: "prompt_tokens", check: uint() },
      { name: "completion_tokens", check: uint() },
      { name: "cost_microdollars", check: uint() },
      { name: "is_byok", check: trueOrFalse },
    ]),
    list("kept", [{ name: "run", check: runField(false) }, { name: "items", check: itemsField }]),
    { name: "sig", check: signature },
  ],
  rules(value) {
    const { batch_id: batchId, ended_at: ended, finalized_at: finalized } = value;
    if (typeof ended !== "number" || typeof finalized !== "number" || ended > finalized) {
      throw invalidValue("ended_at is later than finalized_at");
    }
    if (isPoolBatch(checkBatchId(batchId)) !== Object.hasOwn(value, "kept")) {
      throw invalidValue("kept is present exactly for a Pool job");
    }
    if (!Array.isArray(value.kept)) return;
    const entries = value.kept.filter(isRecord);
    if (new Set(entries.map(({ run }) => run)).size !== entries.length) {
      throw invalidValue("kept names a run twice");
    }
    // The record's order: by the first index that each entry names.
    let previous = -1n;
    for (const { items } of entries) {
      const first = parseKeptItems(items)[0]?.[0] ?? -1n;
      if (first <= previous) throw invalidValue("kept is not in the order of each first index");
      previous = first;
    }
  },
};

function checked(value: unknown, schema: Schema): Json {
  const result = checkObject(value, schema.fields, schema.what);
  schema.rules?.(result);
  return result;
}

/** Stored bytes in their one spelling: the size first, then the spelling and the values. */
export function readOneSpelling(raw: Buffer, schema: Schema): Json {
  if (raw.length > schema.limit) {
    throw new SealedFormatError("too_large", `${schema.what} exceeds ${schema.limit} bytes`);
  }
  if (!isAscii(raw)) throw new SealedFormatError("not_one_spelling", `${schema.what} holds a byte that is not ASCII`);
  const text = raw.toString("latin1");
  const value = parseJson(text);
  if (value === undefined) throw new SealedFormatError("not_json", schema.what);
  const { duplicate, fraction } = scanJson(text);
  if (duplicate) throw new SealedFormatError("duplicate_field", "a member's name appears twice");
  if (fraction) throw new SealedFormatError("not_one_spelling", "a number with a fraction or an exponent");
  const result = checked(value, schema);
  // Values that passed their checks never need an escape, so this is the one spelling.
  if (JSON.stringify(result) !== text) throw new SealedFormatError("not_one_spelling", schema.what);
  return result;
}

export function writeOneSpelling(value: unknown, schema: Schema): Buffer {
  const raw = Buffer.from(JSON.stringify(checked(value, schema)));
  if (raw.length > schema.limit) {
    throw new SealedFormatError("too_large", `${schema.what} exceeds ${schema.limit} bytes`);
  }
  return raw;
}

// Members in the order of the one spelling. Members it does not know come last,
// where the check of the fields refuses them.
function inOrder(value: unknown, fields: readonly Field[]): unknown {
  if (!isRecord(value)) return value;
  const ordered: Json = {};
  for (const { name, members } of fields) {
    if (!Object.hasOwn(value, name)) continue;
    const member = value[name];
    if (members === undefined) ordered[name] = member;
    else if (Array.isArray(member)) ordered[name] = member.map((entry: unknown) => inOrder(entry, members));
    else ordered[name] = inOrder(member, members);
  }
  for (const name of Object.keys(value)) {
    if (!Object.hasOwn(ordered, name)) setOwn(ordered, name, value[name]);
  }
  return ordered;
}

/**
 * An object taken from an API answer, checked and written again in its one
 * spelling. Without `rules` only the fields are checked: the rules between them,
 * and the size, are left to the check that reads the bytes.
 */
export function rebuild(value: unknown, schema: Schema, rules = true): Buffer {
  const ordered = inOrder(value, schema.fields);
  if (rules) return writeOneSpelling(ordered, schema);
  return Buffer.from(JSON.stringify(checkObject(ordered, schema.fields, schema.what)));
}

export interface SealBlock {
  suite: string;
  keyId: string;
  enc: Buffer;
  sealId: Buffer;
  resultSuite: string;
  resultPublic: Buffer;
  count: number;
}

export function parseSealBlock(raw: Buffer): SealBlock {
  const { suite, key_id: key, enc, seal_id: sealId, result_key: result, count } = readOneSpelling(raw, SEAL_BLOCK);
  if (!isRecord(result)) throw invalidValue("seal.result_key");
  return {
    suite: String(suite), keyId: String(key), enc: decodeBase64(enc, "seal.enc"),
    sealId: Buffer.from(String(sealId), "hex"), resultSuite: String(result.suite),
    resultPublic: decodeBase64(result.public_key, "seal.result_key.public_key"), count: Number(count),
  };
}

// --- answers of the API -----------------------------------------------------------

/** The bytes of an API answer as text: valid UTF-8 with no byte order mark. */
export function answerText(raw: Uint8Array, what: string): string {
  if (!isUtf8(raw)) throw new SealedFormatError("not_utf8", what);
  if (raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) throw new SealedFormatError("byte_order_mark", what);
  if (raw.length > constants.MAX_STRING_LENGTH) {
    throw new SealedFormatError("too_large", `${what} is larger than this runtime can read as text`);
  }
  return Buffer.from(raw.buffer, raw.byteOffset, raw.length).toString("utf8");
}

/** An API answer: its size first when it has a limit, then its bytes, then ordinary JSON. */
export function readApiAnswer(raw: Uint8Array, limit: number | null, what: string): unknown {
  if (limit !== null && raw.length > limit) {
    throw new SealedFormatError("too_large", `${what} exceeds ${limit} bytes`);
  }
  const value = parseJson(answerText(raw, what));
  if (value === undefined) throw new SealedFormatError("not_json", what);
  return value;
}

/** A member of an object, or undefined when there is no such object or member. */
export function memberOf(document: unknown, name: string): unknown {
  return isRecord(document) ? ownProperty(document, name) : undefined;
}

/** `error.code` of an error answer, when it is a string. */
export function errorCode(document: unknown): string | null {
  const code = memberOf(memberOf(document, "error"), "code");
  return typeof code === "string" ? code : null;
}

function errorMember(raw: Uint8Array, limit: number, code: string, name: string, schema: Schema, reason: string) {
  const document = readApiAnswer(raw, limit, reason.replace("_", " "));
  const error = memberOf(document, "error");
  if (errorCode(document) !== code || !isRecord(error) || !Object.hasOwn(error, name)) {
    throw new SealedFormatError(reason, `not the body of ${code}`);
  }
  return rebuild(error[name], schema);
}

/** The signed refusal of a `409 sealing_key_expired` body, in its one spelling. */
export function refusalFromAnswer(raw: Uint8Array): Buffer {
  return errorMember(raw, MAX_REFUSAL_ANSWER_BYTES, "sealing_key_expired", "refusal", SIGNED_REFUSAL, "refusal_answer");
}

/** The sealed detail of a `400 sealed_request_rejected` body, in its one spelling. */
export function detailFromAnswer(raw: Uint8Array): Buffer {
  return errorMember(raw, MAX_REJECTED_ANSWER_BYTES, "sealed_request_rejected", "detail", SEALED_DETAIL, "rejected_answer");
}

/**
 * The `seal` object of a batch object of this id (the reply to a create, a read
 * of a running job, a stored receipt handed on), in its one spelling.
 */
export function sealFromBatchObject(document: unknown, batchId: string): Buffer {
  if (memberOf(document, "id") !== batchId) {
    throw new SealedFormatError("receipt_batch_id", "not an answer about this batch");
  }
  requireSealed(document);
  return rebuild(memberOf(document, "seal"), API_SEAL);
}

function requireSealed(document: unknown): void {
  if (memberOf(document, "sealed") !== true) {
    throw new SealedFormatError("not_sealed", "the answer does not say that the batch is sealed");
  }
}

/** The `final` summary of a read, in its one spelling. Its rules and size are left to check 1. */
export function summaryFromRead(document: unknown): Buffer {
  if (!isRecord(document)) throw new SealedFormatError("read_answer", "not a read of a batch");
  requireSealed(document);
  const final = ownProperty(document, "final");
  if (!isRecord(final)) throw new SealedFormatError("read_answer", "final");
  return rebuild(final, FINAL_SUMMARY, false);
}

/** An answer as a read returns it, its members checked for their form. */
export interface ReturnedAnswer {
  index: number;
  run: string;
  enc: Buffer;
  ciphertext: Buffer;
  sig: Buffer;
}

// The signature covers the hashes of the decoded members, so an answer, which
// can be large, is not written again here.
export function returnedAnswer(value: unknown): ReturnedAnswer {
  const { fields, what, limit } = RETURNED_ANSWER;
  const { index, run, enc, ciphertext, sig } = checkObject(inOrder(value, fields), fields, what);
  const spelled = JSON.stringify({ index, run, enc, ciphertext: "", sig }).length + String(ciphertext).length;
  if (spelled > limit) throw new SealedFormatError("too_large", `${what} exceeds ${limit} bytes`);
  return {
    index: Number(index), run: String(run), enc: decodeBase64(enc, "enc"),
    ciphertext: decodeBase64(ciphertext, "ciphertext"), sig: decodeBase64(sig, "sig"),
  };
}

/** The summary, in its one spelling, and the answers of a read of a finished job. */
export function finishedRead(document: unknown): { summary: Buffer; answers: ReturnedAnswer[] } {
  const results = memberOf(document, "results");
  const summary = summaryFromRead(document);
  if (!Array.isArray(results)) throw new SealedFormatError("read_answer", "final and results");
  return { summary, answers: results.map(returnedAnswer) };
}

// --- the plaintext of a validation error's detail ------------------------------------

export interface DetailPlaintext {
  index: number;
  rule: string;
  message: string;
}

/** Ordinary JSON, not in one spelling. Members that it does not know are ignored. */
export function parseDetailPlaintext(raw: Uint8Array, count: number): DetailPlaintext {
  const value = readApiAnswer(raw, maxDetailPlaintext, "detail plaintext");
  if (!isRecord(value)) throw invalidValue("detail plaintext must be an object");
  for (const name of ["index", "rule", "message"]) {
    if (!Object.hasOwn(value, name)) throw new SealedFormatError("invalid_fields", `detail plaintext lacks ${name}`);
  }
  const { index, rule, message } = value;
  if (typeof index !== "number" || !Number.isInteger(index) || index < 0 || index >= count) {
    throw invalidValue("detail index");
  }
  if (typeof rule !== "string" || !/^[a-z0-9_]{1,64}$/.test(rule)) throw invalidValue("detail rule");
  if (typeof message !== "string") throw invalidValue("detail message");
  // Writing the string as UTF-8 reads each lone surrogate as U+FFFD.
  const bytes = Buffer.from(message);
  if (bytes.length > maxDetailMessage) throw invalidValue("detail message is longer than 4096 bytes");
  return { index: index === 0 ? 0 : index, rule, message: bytes.toString("utf8") };
}

// --- the create body ------------------------------------------------------------------

export interface SealedCreateBody {
  endpoint: string;
  model: string;
  seal: SealBlock;
  pool: PoolTerms | null;
  requests: Buffer[];
}

function poolTerms(value: unknown): PoolTerms {
  if (!isRecord(value)) throw invalidValue("pool must be an object");
  const terms = poolAsSent(value);
  return { on_deadline: "spot", min_privacy: "confidential", ...terms };
}

/** The create's `pool`, checked, its fields in their order and as given. */
export function poolAsSent(pool: Json): Pool {
  const names: readonly string[] = POOL_FIELDS;
  if (Object.keys(pool).some((name) => !names.includes(name))) {
    throw new SealedFormatError("invalid_fields", "pool has an unknown field");
  }
  const read = (name: typeof POOL_FIELDS[number]) => checkText(pool[name], `pool.${name}`, MAX_POOL_TEXT_BYTES);
  for (const name of ["max_price", "finish_within"]) {
    if (!Object.hasOwn(pool, name)) throw new SealedFormatError("invalid_fields", `pool.${name} is required`);
  }
  return {
    max_price: read("max_price"), finish_within: read("finish_within"),
    ...(Object.hasOwn(pool, "on_deadline") ? { on_deadline: read("on_deadline") } : {}),
    ...(Object.hasOwn(pool, "min_privacy") ? { min_privacy: read("min_privacy") } : {}),
  };
}

/** The bytes one request takes in the body: its base64 string, tag included. */
export function sealedRequestSize(plaintextBytes: number): number {
  return 2 + 4 * Math.ceil((plaintextBytes + 16) / 3);
}

/**
 * A create with a `seal` block, read as the gateway reads it: the fields in
 * their fixed order, the `seal` block in its one spelling, every request a
 * string without escapes. White space between the other tokens is allowed.
 */
export function parseSealedCreate(raw: Uint8Array): SealedCreateBody {
  if (raw.length > maxBody) throw new SealedFormatError("create_too_large");
  const text = isUtf8(raw) ? Buffer.from(raw).toString("utf8") : "";
  const document = parseJson(text);
  if (document === undefined) throw new SealedFormatError("create_not_json");
  const { duplicate, members } = scanJson(text);
  if (duplicate) throw new SealedFormatError("duplicate_field", "a member's name appears twice");
  if (!isRecord(document)) throw new SealedFormatError("create_fields");
  const names = ["endpoint", "model", "seal", ...(Object.hasOwn(document, "pool") ? ["pool"] : []), "requests"];
  if (!hasExactly(document, names)) {
    throw new SealedFormatError("create_fields", "endpoint, model, seal, pool if any, requests");
  }
  const endpoint = checkText(document.endpoint, "endpoint", MAX_ENDPOINT_BYTES);
  const model = checkText(document.model, "model", MAX_MODEL_BYTES);
  const seal = parseSealBlock(Buffer.from(members.get("seal") ?? ""));
  const pool = Object.hasOwn(document, "pool") ? poolTerms(document.pool) : null;
  if (!Array.isArray(document.requests)) throw new SealedFormatError("create_fields", "requests");
  const requests: unknown[] = document.requests;
  if (members.get("requests")?.includes("\\")) {
    throw new SealedFormatError("invalid_request", "a sealed request has no escapes");
  }
  const ciphertexts = requests.map((request) => {
    if (typeof request !== "string") {
      throw new SealedFormatError("invalid_request", "with a seal block every request is a string");
    }
    const decoded = Buffer.from(request, "base64");
    if (decoded.toString("base64") !== request || decoded.length < minCiphertext) {
      throw new SealedFormatError("invalid_request", "a sealed request is base64 of at least 17 bytes");
    }
    return decoded;
  });
  if (ciphertexts.length < 1 || ciphertexts.length > maxRequests) {
    throw new SealedFormatError("invalid_request", "the number of requests");
  }
  if (seal.count !== ciphertexts.length) throw new SealedFormatError("count_mismatch");
  return { endpoint, model, seal, pool, requests: ciphertexts };
}
