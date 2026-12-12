// Evidence from an API reply, never a retry, job state or permission to seal again.
// The caller supplies local fields from the checked header, id and epoch document.
import { Buffer } from "node:buffer";
import { createHash, createPublicKey, verify } from "node:crypto";
import { types } from "node:util";
import { isRecord, ownProperty, requireRecord } from "./records.js";
import { canonical } from "./sealed-create.js";
import { openX25519 } from "./sealed-hpke.js";

type Binding = {
  batchId: string;
  headerHash: string;
  epoch: string;
  signingPublic: Uint8Array;
};

type Create = Binding & {
  count: number;
  resultSuite: string;
};

const small = 4096;
const invalid = "Invalid sealed reply";
const malformed = "Invalid signed object";
const badDetail = "Invalid validation detail";
const x25519 = "x25519-hkdf-sha256-aes-256-gcm";

function check(ok: unknown, message = invalid): asserts ok {
  if (!ok) throw new Error(message);
}

function fixedBytes(raw: Uint8Array, length: number): Buffer {
  check(types.isUint8Array(raw) && raw.length === length);
  const copy = Buffer.copyBytesFrom(raw);
  check(copy.length === length);
  return copy;
}

// A 200 can be either a 64 KiB batch or a 4 KiB forwarded receipt.
// For larger bodies, look only for a top-level status name before parsing.
// Skip quoted text and nested containers in one pass. JSON.parse remains
// responsible for syntax and member values, including repeated members.
function hasStatusName(text: string): boolean {
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "{" || ch === "[") depth++;
    if (ch === "}" || ch === "]") depth--;
    if (ch !== '"') continue;
    const start = ++i;
    while (i < text.length && text[i] !== '"') {
      if (text[i] === "\\") i++;
      i++;
    }
    if (depth !== 1 || i - start > 36) continue;
    const name = text.slice(start, i).replace(/\\u00([0-9a-fA-F]{2})/g,
      (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
    if (name !== "status") continue;
    let next = i + 1;
    while (next < text.length && /[ \t\n\r]/.test(text.charAt(next))) next++;
    if (text[next] === ":") return true;
  }
  return false;
}

function decode(data: Uint8Array, limit: number, conditional = false): Record<string, unknown> {
  check(types.isUint8Array(data) && data.length <= limit);
  const bytes = fixedBytes(data, data.length);
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    check(text.charCodeAt(0) !== 0xfeff);
    const large = conditional && bytes.length > small;
    if (large) check(hasStatusName(text));
    const body = requireRecord(JSON.parse(text));
    if (large) check(Object.hasOwn(body, "status"));
    return body;
  } catch {
    // A syntax error can contain part of the plaintext.
    throw new Error(invalid);
  }
}

function fields(value: unknown, names: string[], max: number) {
  check(isRecord(value) && Object.keys(value).length === names.length
    && names.every((name) => typeof ownProperty(value, name) === "string"), malformed);
  check(Buffer.byteLength(JSON.stringify(value)) <= max, malformed);
  return value;
}

function binary(value: unknown, size?: number) {
  check(typeof value === "string" && (size === undefined || value.length === 4 * Math.ceil(size / 3)), malformed);
  const bytes = Buffer.from(value, "base64");
  check(bytes.toString("base64") === value && (size === undefined || bytes.length === size), malformed);
  return bytes;
}

function binding(expected: Binding) {
  const { batchId, headerHash, epoch, signingPublic } = expected;
  check(typeof batchId === "string" && /^batch_(?:pool_)?[0-9a-f]{32}$/.test(batchId));
  check(typeof headerHash === "string" && /^[0-9a-f]{64}$/.test(headerHash));
  check(typeof epoch === "string" && /^[0-9a-f]{32}$/.test(epoch));
  const x = fixedBytes(signingPublic, 32).toString("base64url");
  const publicPart = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" });
  const hash = Buffer.from(headerHash, "hex");
  function signature(label: string, encoded: unknown, ...extra: (string | Buffer)[]) {
    const input = canonical(label, batchId, hash, ...extra);
    const raw = binary(encoded, 64);
    check(verify(null, input, publicPart, raw), "Invalid epoch signature");
    return raw.toString("base64");
  }
  return { batchId, epoch, headerHash, hash, signature };
}

type Bound = ReturnType<typeof binding>;

// Standalone job-file fields use their exact stored spelling.
export function verifyStoredReceipt(expected: Binding, receipt: string) {
  return binding(expected).signature("receipt", receipt);
}

function refusal(bound: Bound, value: unknown) {
  const { batch_id, epoch, reason, sig } = fields(value, ["batch_id", "epoch", "reason", "sig"], small);
  check(batch_id === bound.batchId && epoch === bound.epoch);
  check(reason === "seal_window_closed" || reason === "hard_end_beyond_epoch");
  bound.signature("refusal", sig, reason);
  const bytes = Buffer.from(JSON.stringify({ batch_id, epoch, reason, sig }));
  return { kind: "holder-refusal" as const, reason, refusal: bytes.toString("base64") };
}

export function verifyStoredRefusal(expected: Binding, encoded: string) {
  check(typeof encoded === "string" && encoded.length <= 4 * Math.ceil(small / 3));
  const result = refusal(binding(expected), decode(binary(encoded), small));
  check(result.refusal === encoded);
  return result;
}

// Call only after authenticated decryption. Keep the JSON parser's binary64
// value and last member. Re-encoding replaces lone surrogates with U+FFFD.
export function validationPlaintext(data: Uint8Array, count: number) {
  check(Number.isInteger(count) && count >= 1 && count <= 50_000, badDetail);
  const json = decode(data, 8192);
  const index = ownProperty(json, "index");
  const rule = ownProperty(json, "rule");
  const message = ownProperty(json, "message");
  check(typeof index === "number" && Number.isInteger(index) && index >= 0 && index < count, badDetail);
  check(typeof rule === "string" && /^[a-z0-9_]{1,64}$/.test(rule), badDetail);
  check(typeof message === "string" && Buffer.byteLength(message) <= 4096, badDetail);
  return { index: index === 0 ? 0 : index, rule, message: Buffer.from(message).toString("utf8") };
}

function sha(bytes: Buffer) {
  return createHash("sha256").update(bytes).digest();
}

function signedDetail(bound: Bound, value: unknown, suite: string, count: number) {
  const detail = fields(value, ["enc", "ciphertext", "sig"], 16 * 1024);
  check(suite === x25519 || suite === "xwing-hkdf-sha256-aes-256-gcm");
  const enc = binary(detail.enc, suite === x25519 ? 32 : 1120);
  const ciphertext = binary(detail.ciphertext);
  check(ciphertext.length >= 17, malformed);
  bound.signature("create-error-sig", detail.sig, sha(enc), sha(ciphertext));
  const info = canonical("create-error", bound.batchId, bound.hash);
  return {
    kind: "signed-detail" as const,
    // The caller derives the raw X25519 recipient from its saved seed.
    open(recipient: Uint8Array) {
      check(suite === x25519, "Unsupported result suite");
      let plaintext: Buffer;
      try {
        plaintext = openX25519(fixedBytes(recipient, 32), enc, info, Buffer.alloc(0), ciphertext);
      } catch {
        throw new Error(badDetail);
      }
      return validationPlaintext(plaintext, count);
    },
  };
}

export function verifyCreateReply(expected: Create, status: number, data: Uint8Array) {
  check(status === 200 || status === 202 || status === 409 || status === 400);
  const limit = status === 409 ? small : status === 400 ? 16_438 : 65_536;
  const body = decode(data, limit, status === 200);
  const bound = binding(expected);
  if (status === 200 || status === 202) {
    check(ownProperty(body, "id") === bound.batchId && ownProperty(body, "sealed") === true);
    const seal = fields(ownProperty(body, "seal"), ["epoch", "header_hash", "receipt"], small);
    check(seal.epoch === bound.epoch && seal.header_hash === bound.headerHash);
    return { kind: "receipt" as const, receipt: bound.signature("receipt", seal.receipt) };
  }
  const error = ownProperty(body, "error");
  check(isRecord(error));
  const code = ownProperty(error, "code");
  if (status === 409) {
    check(code === "sealing_key_expired");
    return refusal(bound, ownProperty(error, "refusal"));
  }
  check(typeof code === "string" && code.length > 0);
  if (code !== "sealed_request_rejected") return { kind: "unsigned" as const, code };
  return signedDetail(bound, ownProperty(error, "detail"), expected.resultSuite, expected.count);
}
