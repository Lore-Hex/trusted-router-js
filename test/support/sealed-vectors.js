// The shared sealed batch vectors, copied from the gateway's repository
// (sealed-batches.source.json names the commit and each file's SHA-256).
// `taken` records the cases that a test runs, for the inventory in
// sealed-vectors.test.js.
import { createDecipheriv } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { itemAAD } from "../../dist/internal/sealed-create.js";
import { decapsulateX25519, messageNonce, openX25519, x25519Schedule } from "../../dist/internal/sealed-hpke.js";
import { SealedFormatError } from "../../dist/internal/sealed-errors.js";
import { encodeHeader, parseSealedCreate } from "../../dist/internal/sealed-formats.js";
import { batchView } from "../../dist/internal/sealed-results.js";

const root = new URL("../fixtures/sealed-batches/", import.meta.url);
export const b64 = (text) => Buffer.from(text, "base64");
export const hex = (text) => Buffer.from(text, "hex");
export const vectorBytes = (name) => readFileSync(new URL(name, root));
export const vectors = (name) => JSON.parse(vectorBytes(name));
const folders = ["gateway", "primitives"];
export const vectorFiles = () => [
  ...readdirSync(root).filter((name) => !folders.includes(name)),
  ...folders.flatMap((folder) => readdirSync(new URL(`${folder}/`, root)).map((name) => `${folder}/${name}`)),
].sort();

/** Each case by its place and its name, or by its member's name. */
export function caseIds(cases) {
  if (!Array.isArray(cases)) return Object.keys(cases);
  return cases.map((entry, place) => {
    const name = ["name", "variant", "object", "mode"].map((key) => entry[key]).find((value) => value !== undefined);
    return `${place}:${name ?? ""}`;
  });
}

export const setAt = (name, path) => path.split(".").reduce((value, part) => value[part], vectors(name));

/** Every set of cases in a file, by its dotted path: a list of objects, or an object of objects. */
export function caseSets(value, path = "") {
  const isObject = (entry) => entry !== null && typeof entry === "object" && !Array.isArray(entry);
  if (Array.isArray(value)) return value.length > 0 && value.every(isObject) ? [[path, caseIds(value)]] : [];
  if (!isObject(value)) return [];
  if (path && Object.keys(value).length > 0 && Object.values(value).every(isObject)) return [[path, caseIds(value)]];
  return Object.entries(value).flatMap(([key, member]) => caseSets(member, path ? `${path}.${key}` : key));
}

export const takenCases = new Map();
export function taken(name, path, only = () => true) {
  const cases = setAt(name, path);
  const ids = caseIds(cases);
  const entries = Array.isArray(cases) ? cases : Object.values(cases);
  const key = `${name} ${path}`;
  const chosen = entries.filter((entry, place) => {
    if (!only(entry)) return false;
    if (!takenCases.has(key)) takenCases.set(key, new Set());
    takenCases.get(key).add(ids[place]);
    return true;
  });
  return chosen;
}

export const X25519 = "x25519-hkdf-sha256-aes-256-gcm";
export const XWING = "xwing-hkdf-sha256-aes-256-gcm";
export const epochs = vectors("epochs.json").epochs;
export const epochId = epochs.epoch.record.epoch_id;
export const signing = Object.fromEntries(
  Object.entries(epochs).map(([name, epoch]) => [name, b64(epoch.result_signing.public_b64)]));

/** The batch of a case, as a client that holds its header and enc sees it. */
export const viewOf = (batch, signer = "epoch") => batchView({
  header: b64(batch.header_b64), enc: b64(batch.enc_b64), epoch: epochId, signingPublic: signing[signer],
});

/** Opens with an X25519 private half as the vectors give it, not from its seed. */
export const opensWith = (raw) => async (enc, info, ciphertext) => {
  try {
    return openX25519(raw, enc, info, Buffer.alloc(0), ciphertext);
  } catch {
    throw new SealedFormatError("hpke_open");
  }
};

/**
 * What the gateway makes of a sealed create: the header that the body gives
 * with an owner, and each request, or null for one that does not open. Request
 * i is the i-th message of one HPKE context.
 */
export function openCreate(raw, owner, recipient) {
  const { endpoint, model, pool, seal, requests } = parseSealedCreate(Buffer.from(raw));
  const { suite, keyId, count, enc, sealId, resultSuite, resultPublic } = seal;
  const header = encodeHeader({ suite, keyId, endpoint, model, count, owner, sealId, resultSuite, resultPublic, pool });
  const { key, baseNonce } = x25519Schedule(decapsulateX25519(recipient, enc), header);
  const open = (sealed, index) => {
    const decipher = createDecipheriv("aes-256-gcm", key, messageNonce(baseNonce, BigInt(index)));
    decipher.setAAD(itemAAD(index));
    decipher.setAuthTag(sealed.subarray(-16));
    try {
      return Buffer.concat([decipher.update(sealed.subarray(0, -16)), decipher.final()]);
    } catch {
      return null;
    }
  };
  return { header, enc, requests: requests.map(open) };
}
