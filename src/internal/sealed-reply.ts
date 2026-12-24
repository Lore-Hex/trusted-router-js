// Evidence from an API reply, never a retry, job state or permission to seal again.
// The caller supplies local fields from the checked header, id and epoch document.
// No key and no statement is ever taken from what is being checked.
import { Buffer } from "node:buffer";
import { createPublicKey, verify, type KeyObject } from "node:crypto";
import { types } from "node:util";
import { isRecord } from "./records.js";
import { SealedFormatError } from "./sealed-errors.js";
import {
  API_SEAL, answerText, checkHex, checkBatchId, createErrorInfo, createErrorMessage, decodeBase64,
  detailFromAnswer, errorCode, invalidValue, MAX_CREATE_REPLY_BYTES, MAX_HANDED_ON_BYTES,
  MAX_REJECTED_ANSWER_BYTES, parseDetailPlaintext, readApiAnswer, readOneSpelling, receiptMessage,
  refusalFromAnswer, refusalMessage, SEALED_DETAIL, sealFromBatchObject, SIGNED_REFUSAL, suiteInfo,
  type DetailPlaintext,
} from "./sealed-formats.js";
import type { Open } from "./sealed-recipient.js";

export type Binding = {
  batchId: string;
  headerHash: string;
  epoch: string;
  signingPublic: Uint8Array;
};

type Create = Binding & {
  count: number;
  resultSuite: string;
};

/** The epoch's Ed25519 key, from its raw 32 bytes. */
export function signingKey(raw: Uint8Array): KeyObject {
  if (!types.isUint8Array(raw) || raw.length !== 32) throw invalidValue("the result-signing key is 32 bytes");
  const x = Buffer.copyBytesFrom(raw).toString("base64url");
  return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" });
}

/** Whether the epoch signed `message`. */
export function epochSigned(expected: Binding, message: Buffer, signature: Buffer): boolean {
  return verify(null, message, signingKey(expected.signingPublic), signature);
}

function checkBinding({ batchId, headerHash, epoch }: Binding): void {
  checkBatchId(batchId);
  checkHex(headerHash, "header hash", 64);
  checkHex(epoch, "epoch", 32);
}

/** The epoch's receipt over the batch id and the header hash, in base64 as the job file holds it. */
export function verifyStoredReceipt(expected: Binding, receipt: string): string {
  checkBinding(expected);
  const signature = decodeBase64(receipt, "receipt");
  if (!epochSigned(expected, receiptMessage(expected.batchId, expected.headerHash), signature)) {
    throw new SealedFormatError("receipt_signature", "the receipt does not verify");
  }
  return receipt;
}

/** The receipt in a batch object: a create's reply, a read of a running job, a receipt handed on. */
export function verifyBatchObject(expected: Binding, document: unknown): string {
  const seal = readOneSpelling(sealFromBatchObject(document, expected.batchId), API_SEAL);
  if (seal.header_hash !== expected.headerHash) {
    throw new SealedFormatError("receipt_header_hash", "the seal object names another header");
  }
  if (seal.epoch !== expected.epoch) {
    throw new SealedFormatError("receipt_epoch", "the seal object names another epoch");
  }
  return verifyStoredReceipt(expected, String(seal.receipt));
}

/**
 * A signed refusal in its one spelling. It reports what one holder of the
 * epoch did, and says nothing about whether the batch exists.
 */
function refusal(expected: Binding, raw: Buffer) {
  checkBinding(expected);
  const value = readOneSpelling(raw, SIGNED_REFUSAL);
  if (value.batch_id !== expected.batchId) {
    throw new SealedFormatError("refusal_batch_id", "the refusal names another batch");
  }
  if (value.epoch !== expected.epoch) {
    throw new SealedFormatError("refusal_epoch", "the refusal names another epoch");
  }
  const reason = String(value.reason);
  const message = refusalMessage(expected.batchId, expected.headerHash, reason);
  if (!epochSigned(expected, message, decodeBase64(value.sig, "sig"))) {
    throw new SealedFormatError("refusal_signature", "the refusal does not verify");
  }
  return { kind: "holder-refusal" as const, reason, refusal: raw.toString("base64") };
}

export function verifyStoredRefusal(expected: Binding, encoded: string) {
  return refusal(expected, decodeBase64(encoded, "refusal"));
}

/**
 * A validation error's detail in its one spelling. Its signature is checked
 * here. It is shown only when it opens under the result key as well.
 */
export function verifyDetail(expected: Create, raw: Buffer) {
  checkBinding(expected);
  const value = readOneSpelling(raw, SEALED_DETAIL);
  const enc = decodeBase64(value.enc, "enc");
  const ciphertext = decodeBase64(value.ciphertext, "ciphertext");
  if (enc.length !== suiteInfo(expected.resultSuite).enc) {
    throw new SealedFormatError("detail_enc_length", "the detail's enc is not the result suite's");
  }
  const { batchId, headerHash, count } = expected;
  if (!epochSigned(expected, createErrorMessage(batchId, headerHash, enc, ciphertext), decodeBase64(value.sig, "sig"))) {
    throw new SealedFormatError("detail_signature", "the detail does not verify");
  }
  const info = createErrorInfo(batchId, headerHash);
  return {
    kind: "signed-detail" as const,
    async open(open: Open): Promise<DetailPlaintext> {
      let plaintext: Buffer;
      try {
        plaintext = await open(enc, info, ciphertext);
      } catch (error) {
        if (!(error instanceof SealedFormatError)) throw error;
        throw new SealedFormatError("detail_open", "the detail does not open");
      }
      try {
        return parseDetailPlaintext(plaintext, count);
      } catch (error) {
        throw new SealedFormatError("detail_plaintext", error instanceof SealedFormatError ? error.reason : "");
      }
    },
  };
}

// A reply to a create can be a 64 KiB batch object or a 4 KiB forwarded receipt.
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

function createReply(data: Uint8Array): unknown {
  const what = "create reply";
  const forwarded = () => new SealedFormatError("too_large", "a handed-on answer exceeds 4096 bytes");
  const large = data.length > MAX_HANDED_ON_BYTES;
  if (large && data.length <= MAX_CREATE_REPLY_BYTES && !hasStatusName(answerText(data, what))) throw forwarded();
  const body = readApiAnswer(data, MAX_CREATE_REPLY_BYTES, what);
  if (large && isRecord(body) && !Object.hasOwn(body, "status")) throw forwarded();
  return body;
}

export function verifyCreateReply(expected: Create, status: number, data: Uint8Array) {
  if (!types.isUint8Array(data)) throw new TypeError("a reply is bytes");
  if (status === 200 || status === 202) {
    return { kind: "receipt" as const, receipt: verifyBatchObject(expected, createReply(data)) };
  }
  if (status === 409) return refusal(expected, refusalFromAnswer(data));
  if (status !== 400) throw new SealedFormatError("invalid_value", "not a reply that carries evidence");
  const code = errorCode(readApiAnswer(data, MAX_REJECTED_ANSWER_BYTES, "answer"));
  if (!code) throw new SealedFormatError("invalid_value", "an error without a code");
  if (code !== "sealed_request_rejected") return { kind: "unsigned" as const, code };
  return verifyDetail(expected, detailFromAnswer(data));
}
