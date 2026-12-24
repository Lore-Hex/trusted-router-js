// The shared sealed batch vectors, copied from the gateway's repository
// (sealed-batches.source.json names the commit and each file's SHA-256).
// `taken` records the cases that a test runs, for the inventory in
// sealed-vectors.test.js.
import { readFileSync, readdirSync } from "node:fs";
import { openX25519 } from "../../dist/internal/sealed-hpke.js";
import { SealedFormatError } from "../../dist/internal/sealed-errors.js";
import { batchView } from "../../dist/internal/sealed-results.js";

const root = new URL("../fixtures/sealed-batches/", import.meta.url);
export const b64 = (text) => Buffer.from(text, "base64");
export const hex = (text) => Buffer.from(text, "hex");
export const vectorBytes = (name) => readFileSync(new URL(name, root));
export const vectors = (name) => JSON.parse(vectorBytes(name));
export const vectorFiles = () => [
  ...readdirSync(root).filter((name) => name !== "primitives"),
  ...readdirSync(new URL("primitives/", root)).map((name) => "primitives/" + name),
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
