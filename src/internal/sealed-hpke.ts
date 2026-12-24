// RFC 9180 base mode for the X25519 suite in sealed batches.
// Keep this Node module outside the package's public entry points.
import crypto from "node:crypto";
import { Buffer } from "node:buffer";

const empty = Buffer.alloc(0);
const version = Buffer.from("HPKE-v1");
const kem = Buffer.from("KEM\x00\x20");
const suite = Buffer.from("HPKE\x00\x20\x00\x01\x00\x02");
const tagSize = 16;

function bytes32(value: Uint8Array): Buffer {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new Error("Invalid X25519 input");
  }
  return Buffer.from(value);
}

function extractInput(scope: Buffer, label: string, input: Uint8Array): Buffer {
  return Buffer.concat([version, scope, Buffer.from(label), input]);
}

function expandInput(scope: Buffer, label: string, info: Uint8Array, length: number): Buffer {
  const size = Buffer.alloc(2);
  size.writeUInt16BE(length);
  return Buffer.concat([size, version, scope, Buffer.from(label), info]);
}

function derive(scope: Buffer, salt: Uint8Array, inputLabel: string, input: Uint8Array,
                label: string, info: Uint8Array, length: number): Buffer {
  const ikm = extractInput(scope, inputLabel, input);
  const context = expandInput(scope, label, info, length);
  return Buffer.from(crypto.hkdfSync("sha256", ikm, salt, context, length));
}

function x25519Private(raw: Uint8Array): crypto.KeyObject {
  // RFC 8410 PKCS#8 and SubjectPublicKeyInfo wrap the raw 32 bytes.
  const prefix = Buffer.from("302e020100300506032b656e04220420", "hex");
  return crypto.createPrivateKey({
    format: "der", type: "pkcs8", key: Buffer.concat([prefix, bytes32(raw)]),
  });
}

export function x25519Public(raw: Uint8Array): Buffer {
  const pub = crypto.createPublicKey(x25519Private(raw)).export({ format: "jwk" });
  if (pub.crv !== "X25519" || typeof pub.x !== "string") throw new Error("X25519 unavailable");
  return bytes32(Buffer.from(pub.x, "base64url"));
}

// DeriveKeyPair of RFC 9180, 7.1.3: the raw private half that a 32-byte seed gives.
export function x25519FromSeed(seed: Uint8Array): Buffer {
  return derive(kem, empty, "dkp_prk", bytes32(seed), "sk", empty, 32);
}

export function generateX25519(): Buffer {
  return x25519FromSeed(crypto.randomBytes(32));
}

function exchange(raw: Uint8Array, peer: Buffer): Buffer {
  const prefix = Buffer.from("302a300506032b656e032100", "hex");
  const publicKey = crypto.createPublicKey({
    format: "der", type: "spki", key: Buffer.concat([prefix, peer]),
  });
  const dh = crypto.diffieHellman({ privateKey: x25519Private(raw), publicKey });
  if (crypto.timingSafeEqual(dh, Buffer.alloc(32))) throw new Error("Invalid X25519 exchange");
  return dh;
}

// A trial exchange. Any scalar serves: X25519 clamps it, and only a point of
// small order then gives the all-zero result that the exchange refuses.
export function checkX25519Public(recipient: Uint8Array): void {
  exchange(Buffer.alloc(32, 1), bytes32(recipient));
}

// The encapsulation always precedes the recipient's public bytes.
export function decapsulateX25519(raw: Uint8Array, encapsulation: Uint8Array): Buffer {
  const enc = bytes32(encapsulation);
  const recipient = x25519Public(raw);
  return derive(kem, empty, "eae_prk", exchange(raw, enc), "shared_secret",
    Buffer.concat([enc, recipient]), 32);
}

export function x25519Schedule(shared: Uint8Array, info: Uint8Array) {
  // LabeledExtract with empty salt is HMAC with a zero salt. Only the
  // digest of the header is passed to Expand, even for large headers.
  const digest = (label: string, input: Uint8Array): Buffer =>
    crypto.createHmac("sha256", empty).update(extractInput(suite, label, input)).digest();
  const context = Buffer.concat([Buffer.of(0), digest("psk_id_hash", empty), digest("info_hash", info)]);
  const material = bytes32(shared);
  const expand = (label: string, size: number): Buffer =>
    derive(suite, material, "secret", empty, label, context, size);
  return { key: expand("key", 32), baseNonce: expand("base_nonce", 12), exporter: expand("exp", 32) };
}

export function messageNonce(base: Uint8Array, sequence: bigint): Buffer {
  // RFC 9180 section 5.2 requires the post-operation increment to succeed.
  if (base.length !== 12 || sequence < 0n || sequence >= (1n << 96n) - 1n) {
    throw new Error("Invalid HPKE sequence");
  }
  const nonce = Buffer.from(base);
  for (let i = 11; i >= 0; --i) {
    nonce[i] = nonce.readUInt8(i) ^ Number(sequence & 255n);
    sequence >>= 8n;
  }
  return nonce;
}

export function beginX25519(recipientBytes: Uint8Array, info: Uint8Array) {
  const recipient = bytes32(recipientBytes);
  const ephemeral = generateX25519();
  const enc = x25519Public(ephemeral);
  const shared = derive(kem, empty, "eae_prk", exchange(ephemeral, recipient), "shared_secret",
    Buffer.concat([enc, recipient]), 32);
  const { key, baseNonce } = x25519Schedule(shared, info);
  let sequence = 0n;
  let closed = false;
  return {
    enc,
    seal(aad: Uint8Array, plaintext: Uint8Array): Buffer {
      if (closed) throw new Error("Closed HPKE sender");
      // Never continue a batch after a partial or failed encryption.
      closed = true;
      const nonce = messageNonce(baseNonce, sequence);
      const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce, { authTagLength: tagSize });
      cipher.setAAD(aad);
      const result = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
      sequence++;
      closed = false;
      return result;
    },
  };
}

// Every answer uses a fresh single-message context. Keep any bytes returned
// by update private until final has authenticated the tag.
export function openX25519(raw: Uint8Array, enc: Uint8Array, info: Uint8Array,
                            aad: Uint8Array, ciphertext: Uint8Array): Buffer {
  if (ciphertext.length < tagSize) throw new Error("Short HPKE answer");
  return openShared(decapsulateX25519(raw, enc), info, aad, ciphertext);
}

// The same for a shared secret that a key kept elsewhere has given.
export function openShared(shared: Uint8Array, info: Uint8Array,
                            aad: Uint8Array, ciphertext: Uint8Array): Buffer {
  if (ciphertext.length < tagSize) throw new Error("Short HPKE answer");
  const { key, baseNonce } = x25519Schedule(shared, info);
  const message = Buffer.from(ciphertext);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, baseNonce, { authTagLength: tagSize });
  decipher.setAAD(aad);
  decipher.setAuthTag(message.subarray(-tagSize));
  return Buffer.concat([decipher.update(message.subarray(0, -tagSize)), decipher.final()]);
}
