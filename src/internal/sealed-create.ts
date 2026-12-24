// Appendix C encoding only. The caller chooses a supported suite, checks the
// recipient, generates the result pair and supplies one sender's ciphertexts.
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { types } from "node:util";
import { isRecord, ownProperty } from "./records.js";

export const maxRequests = 50_000;
export const maxBody = 10 * 1024 * 1024;
const invalid = "Invalid sealed create";

export type Pool = {
  max_price: string;
  finish_within: string;
  on_deadline?: string;
  min_privacy?: string;
};

type Fields = {
  suite: string;
  keyId: string;
  endpoint: string;
  model: string;
  count: number;
  owner: string;
  sealId: Uint8Array;
  resultSuite: string;
  resultPublic: Uint8Array;
  pool?: Pool;
};

// The wire sizes are independent of which primitives this runtime supports.
export function suiteSizes(suite: string) {
  switch (suite) {
    case "x25519-hkdf-sha256-aes-256-gcm": return { enc: 32, public: 32 };
    case "xwing-hkdf-sha256-aes-256-gcm": return { enc: 1120, public: 1216 };
    default: throw new TypeError(invalid);
  }
}

function digest(value: string | Uint8Array): string {
  return createHash("sha256").update(value).digest("hex");
}

export function createOwner(bearer: string): string {
  if (typeof bearer !== "string" || !bearer || /[^!-~]/.test(bearer)) throw new TypeError(invalid);
  return digest(bearer);
}

function bytes(value: Uint8Array, length: number): Buffer {
  if (!types.isUint8Array(value) || value.length !== length) throw new TypeError(invalid);
  const copy = Buffer.copyBytesFrom(value);
  if (copy.length !== length) throw new TypeError(invalid);
  return copy;
}

function checkHex(value: string, length: number): void {
  if (typeof value !== "string" || value.length !== length || /[^a-f0-9]/.test(value)) {
    throw new TypeError(invalid);
  }
}

// Take decoded strings only. Each permitted character is one byte in UTF-8
// and has a literal spelling in JSON, including <, >, & and /.
export function text(value: unknown, limit: number): string {
  if (typeof value !== "string" || !value || value.length > limit || /[^ -~]|["\\]/.test(value)) {
    throw new TypeError(invalid);
  }
  return value;
}

export function u64(value: number): Buffer {
  const raw = Buffer.alloc(8);
  raw.writeBigUInt64BE(BigInt(value));
  return raw;
}

// ASCII(label) || 0x00, then each field as its length in 32 bits and its bytes.
export function labelled(label: string, ...fields: (string | Buffer)[]): Buffer {
  const pieces: Buffer[] = [Buffer.from("trustedrouter-sealed-v1/" + label + "\0")];
  for (const value of fields) {
    const field = typeof value === "string" ? Buffer.from(value) : value;
    const size = Buffer.alloc(4);
    size.writeUInt32BE(field.length);
    pieces.push(size, field);
  }
  return Buffer.concat(pieces);
}

export function canonical(label: string, ...fields: (string | Buffer)[]): Buffer {
  return labelled("batch-" + label, ...fields);
}

// The id of a managed or Pool batch, from its header and encapsulation.
export function batchIdOf(header: Buffer, enc: Buffer, pool: boolean): string {
  return (pool ? "batch_pool_" : "batch_") + digest(canonical("id", header, enc)).slice(0, 32);
}

export function itemAAD(index: number): Buffer {
  if (!Number.isInteger(index) || index < 0 || index >= maxRequests) throw new RangeError(invalid);
  return canonical("item", u64(index));
}

function poolFields(pool: Pool | undefined) {
  const names = ["max_price", "finish_within", "on_deadline", "min_privacy"];
  if (!isRecord(pool) || Object.keys(pool).some((name) => !names.includes(name))) {
    throw new TypeError(invalid);
  }
  const price = text(ownProperty(pool, "max_price"), 128);
  const finish = text(ownProperty(pool, "finish_within"), 128);
  const deadline = Object.hasOwn(pool, "on_deadline") ? text(pool.on_deadline, 128) : undefined;
  const privacy = Object.hasOwn(pool, "min_privacy") ? text(pool.min_privacy, 128) : undefined;
  return {
    block: canonical("header-pool", price, finish, deadline ?? "spot", privacy ?? "confidential"),
    // Keep omitted terms absent from the body. Only the header expands defaults.
    json: JSON.stringify({ max_price: price, finish_within: finish, on_deadline: deadline, min_privacy: privacy }),
  };
}

// A request's base64 text, its quotes, and the comma before all but the first.
const requestSize = (ciphertext: number, index: number) => (index === 0 ? 2 : 3) + 4 * Math.ceil(ciphertext / 3);

function body(prefix: string, count: number, ciphertexts: Iterable<Uint8Array>): Buffer {
  const pieces = [prefix];
  let used = prefix.length + 2; // include ]}
  let index = 0;
  for (const value of ciphertexts) {
    if (index >= count) throw new RangeError("Wrong sealed request count");
    if (!types.isUint8Array(value)) throw new TypeError(invalid);
    const size = value.length;
    if (size < 17) throw new TypeError(invalid);
    // Count the comma, quotes and padding before allocating the base64 text.
    used += requestSize(size, index);
    if (used > maxBody) {
      throw new RangeError("Create exceeds 10 MiB after " + index + (index === 1 ? " request" : " requests"));
    }
    const encoded = bytes(value, size).toString("base64");
    pieces.push(index === 0 ? '"' : ',"', encoded, '"');
    index++;
  }
  if (index !== count) throw new RangeError("Wrong sealed request count");
  pieces.push("]}");
  return Buffer.from(pieces.join(""));
}

// Snapshot once so that the HPKE info, batch id and body always describe the
// same create, even when the caller reuses buffers while sealing the items.
export function createFrame(fields: Fields) {
  const required = ["suite", "keyId", "endpoint", "model", "count", "owner", "sealId", "resultSuite", "resultPublic"];
  if (!isRecord(fields) || required.some((name) => !Object.hasOwn(fields, name))
      || Object.keys(fields).some((name) => name !== "pool" && !required.includes(name))) {
    throw new TypeError(invalid);
  }
  const { suite, keyId, endpoint, model, count, owner, resultSuite } = fields;
  const encSize = suiteSizes(suite).enc;
  checkHex(keyId, 32);
  checkHex(owner, 64);
  text(endpoint, 256);
  text(model, 1024);
  if (!Number.isInteger(count) || count < 1 || count > maxRequests) throw new RangeError(invalid);
  const sealId = bytes(fields.sealId, 16);
  const result = bytes(fields.resultPublic, suiteSizes(resultSuite).public);
  const pool = Object.hasOwn(fields, "pool") ? poolFields(fields.pool) : undefined;
  const header = canonical("header", u64(1), suite, keyId, endpoint, model, u64(count),
    owner, sealId, resultSuite, result, pool?.block ?? Buffer.alloc(0));
  if (header.length > 4096) throw new RangeError(invalid);

  const prefix = (enc: Buffer): string => {
    const seal = JSON.stringify({
      v: 1, suite, key_id: keyId, enc: enc.toString("base64"), seal_id: sealId.toString("hex"),
      result_key: { suite: resultSuite, public_key: result.toString("base64") }, count,
    });
    if (seal.length > 4096) throw new RangeError(invalid);
    return '{"endpoint":"' + endpoint + '","model":"' + model + '","seal":' + seal
      + (pool ? ',"pool":' + pool.json : "") + ',"requests":[';
  };

  return {
    get header(): Buffer { return Buffer.from(header); },
    headerHash: digest(header),
    /** Of requests of these sizes before they are sealed, how many fit in the body, from the first. */
    fitting(sizes: readonly number[]): number {
      let used = prefix(Buffer.alloc(encSize)).length + 2;
      const over = sizes.findIndex((size, index) => (used += requestSize(size + 16, index)) > maxBody);
      return over < 0 ? sizes.length : over;
    },
    encode(enc: Uint8Array, ciphertexts: Iterable<Uint8Array>) {
      const raw = bytes(enc, encSize);
      return {
        batchId: batchIdOf(header, raw, pool !== undefined),
        body: body(prefix(raw), count, ciphertexts),
      };
    },
  };
}
