// Result keys: the public half that a create names in its header, and the
// private half that opens what comes back. The private half is made from the
// job file's seed, or stays with a key of the caller's that is kept elsewhere.
import { Buffer } from "node:buffer";
import { types } from "node:util";
import { SealedCryptoUnavailableError, SealedFormatError } from "./sealed-errors.js";
import { suiteInfo, SUITE_X25519 } from "./sealed-formats.js";
import { checkX25519Public, openShared, openX25519, x25519FromSeed, x25519Public } from "./sealed-hpke.js";

/**
 * A result key whose private half is kept elsewhere, in a hardware key store
 * say: its suite, its public half, the name that the job file keeps for it,
 * and the KEM's shared secret for an encapsulation.
 */
export interface ExternalResultKey {
  readonly suite: string;
  readonly publicKey: Uint8Array;
  readonly name: string;
  decapsulate(enc: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** Opens one single-shot message with empty additional data. */
export type Open = (enc: Buffer, info: Buffer, ciphertext: Buffer) => Promise<Buffer>;

/** Refuse, by name, a suite that this library cannot use. */
export function requireSuite(suite: unknown): void {
  suiteInfo(suite);
  if (suite !== SUITE_X25519) {
    throw new SealedCryptoUnavailableError(
      "the X-Wing suite needs ML-KEM-768, which this version of the library does not carry; "
      + "the X25519 suite works here, and the Python and Go clients open an X-Wing job",
      "xwing_unavailable");
  }
}

/** Refuse a public half that the suite cannot seal to, such as a point of small order. */
export function checkPublicHalf(suite: string, publicKey: Uint8Array): void {
  requireSuite(suite);
  try {
    checkX25519Public(publicKey);
  } catch {
    throw new SealedFormatError("public_key_unusable", "the suite cannot seal to this public key");
  }
}

export function publicFromSeed(suite: string, seed: Buffer): Buffer {
  requireSuite(suite);
  return x25519Public(x25519FromSeed(seed));
}

const unopened = () => new SealedFormatError("hpke_open");

export function openWithSeed(suite: string, seed: Buffer): Open {
  requireSuite(suite);
  const raw = x25519FromSeed(seed);
  return (enc, info, ciphertext) => {
    try {
      return Promise.resolve(openX25519(raw, enc, info, Buffer.alloc(0), ciphertext));
    } catch {
      return Promise.reject(unopened());
    }
  };
}

/** What the caller's key throws is the caller's own error, and goes on as it is. */
export function openWithExternal(external: ExternalResultKey): Open {
  requireSuite(external.suite);
  return async (enc, info, ciphertext) => {
    const shared: unknown = await external.decapsulate(Buffer.from(enc));
    if (!types.isUint8Array(shared) || shared.length !== 32) {
      throw new TypeError("decapsulate must return the KEM's shared secret, 32 bytes");
    }
    try {
      return openShared(shared, info, Buffer.alloc(0), ciphertext);
    } catch {
      throw unopened();
    }
  };
}
