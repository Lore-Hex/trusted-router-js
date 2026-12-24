// The production check of the sealing key: it fetches the evidence of steps 2
// and 4 for itself, over connections of its own, and keeps the Sigstore root
// and the history of custody lists for the life of the process.
import { Buffer } from "node:buffer";
import https, { type RequestOptions } from "node:https";
import tls from "node:tls";
import { GCP_JWKS_URI } from "../attestation.js";
import {
  BUNDLE_PATH, CustodyVerifier, HOSTS, LIST_PATH, loadSigstore, MAX_CUSTODY_BUNDLE_BYTES,
  type BundleVerifier, type Pair, type Sigstore,
} from "./sealed-custody.js";
import { memberOf } from "./sealed-formats.js";
import {
  MAX_CUSTODY_LIST_BYTES, parseEnvelope, refuse, strictObject, type CheckedSealingKey, type Remember,
  type SealingKeyChecker,
} from "./sealed-evidence.js";

const maxKeySet = 256 * 1024;
const fetchMs = 10_000;
const rootMaxAge = 12 * 3600;
// A first update that fails must not leave every list refused for half a day.
const rootRetry = 10 * 60;

/** `GET url`: the body of a 200 answer of at most `limit` bytes, or null. */
export type TrustFetch = (url: string, limit: number, signal?: AbortSignal) => Promise<Buffer | null>;

/**
 * A trust fetch takes nothing from the environment or from the client: its
 * certificates are checked against the authorities that ship with Node, no
 * proxy is used, no redirect is followed, no credential and no cookie is sent.
 * It has 10 seconds in all, from the name lookup to the end of the body, on a
 * connection of its own. Whatever goes wrong is null, with nothing of the answer.
 */
export function trustFetchWith(overrides: RequestOptions = {}): TrustFetch {
  return (url, limit, signal) => new Promise((resolve) => {
    const agent = new https.Agent({ keepAlive: false });
    const request = https.request(url, {
      agent, ca: [...tls.rootCertificates], rejectUnauthorized: true,
      headers: { "user-agent": "trustedrouter-js", accept: "application/json", "accept-encoding": "identity" },
      ...overrides,
    });
    const finish = (body: Buffer | null) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", stop);
      request.destroy();
      agent.destroy();
      resolve(body);
    };
    const stop = () => { finish(null); };
    const timer = setTimeout(stop, fetchMs);
    request.on("error", stop);
    request.on("response", (response) => {
      const coding = (response.headers["content-encoding"] ?? "identity").trim().toLowerCase();
      if (response.statusCode !== 200 || coding !== "identity") {
        stop();
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      response.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > limit) stop();
        else chunks.push(chunk);
      });
      // A body that is cut short ends in an error, never here.
      response.on("end", () => { finish(size <= limit ? Buffer.concat(chunks) : null); });
      response.on("error", stop);
      response.on("close", stop);
    });
    signal?.addEventListener("abort", stop, { once: true });
    if (signal?.aborted) stop();
    else request.end();
  });
}

/** Where the check takes its evidence from. Only tests give another. */
export interface TrustSources {
  fetch: TrustFetch;
  sigstore: () => Sigstore;
  /** Unix seconds. */
  clock: () => number;
}

const production: TrustSources = {
  fetch: trustFetchWith(),
  sigstore: loadSigstore,
  clock: () => Date.now() / 1000,
};

/** Stop waiting once `signal` says so. What was waited for goes on, for others that wait for it. */
async function unlessAborted<T>(work: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (!signal) return work;
  let stop = () => {};
  const aborted = new Promise<never>((_, reject) => {
    stop = () => { reject(signal.reason instanceof Error ? signal.reason : new Error("The call was aborted")); };
    if (signal.aborted) stop();
    else signal.addEventListener("abort", stop, { once: true });
  });
  try {
    return await Promise.race([work, aborted]);
  } finally {
    signal.removeEventListener("abort", stop);
  }
}

/**
 * All six steps, on evidence that this checker fetches for itself: Google's key
 * set, then the custody list and its bundle from each trust host. A host that
 * fails either file supplies no pair, and no host vouches for a list: each list
 * is checked against its own bundle.
 *
 * The Sigstore root is updated at the first check, and at the first check after
 * the last update is 12 hours old by the clock (or the clock has gone back). An
 * update that fails keeps the root in use, which is the one that ships with
 * @sigstore/tuf until an update succeeds, and is tried again 10 minutes later.
 */
export class ProductionSealingKeyChecker implements SealingKeyChecker {
  readonly #sources: TrustSources;
  #custody: CustodyVerifier | null = null;
  #lastUpdate: { at: number; failed: boolean } | null = null;
  #updating: Promise<void> | null = null;

  constructor(sources: Partial<TrustSources> = {}) {
    this.#sources = { ...production, ...sources };
  }

  async ready(): Promise<void> {
    this.#sources.sigstore();
  }

  async check(answer: Buffer, now: number, suites: readonly string[], signal?: AbortSignal): Promise<CheckedSealingKey> {
    await this.ready();
    parseEnvelope(answer); // step 1, before any evidence is fetched
    const keySet = await this.#keySet(signal);
    const pairs = await Promise.all(HOSTS.map((host) => this.#pair(host, signal)));
    signal?.throwIfAborted();
    const custody = await this.#verifier(signal);
    return custody.check(answer, keySet, now, suites, pairs);
  }

  deciding<T>(key: CheckedSealingKey, held: (remember: Remember) => T): T {
    if (this.#custody === null) throw refuse(4, "no_evidence", "this checker has not checked a list");
    return this.#custody.deciding(key, held);
  }

  async #keySet(signal?: AbortSignal): Promise<unknown> {
    const unavailable = "attestation_keys_unavailable";
    const raw = await this.#sources.fetch(GCP_JWKS_URI, maxKeySet, signal);
    signal?.throwIfAborted();
    if (raw === null) throw refuse(2, unavailable, "the attestation key set could not be fetched");
    const keySet = strictObject(raw, maxKeySet, 2, unavailable, "the attestation key set");
    if (!Array.isArray(memberOf(keySet, "keys"))) {
      throw refuse(2, unavailable, "the attestation key set has no keys list");
    }
    return keySet;
  }

  async #pair(host: string, signal?: AbortSignal): Promise<Pair | null> {
    const [raw, bundle] = await Promise.all([
      this.#sources.fetch(host + LIST_PATH, MAX_CUSTODY_LIST_BYTES, signal),
      this.#sources.fetch(host + BUNDLE_PATH, MAX_CUSTODY_BUNDLE_BYTES, signal),
    ]);
    return raw === null || bundle === null ? null : { raw, bundle };
  }

  async #verifier(signal?: AbortSignal): Promise<CustodyVerifier> {
    if (this.#updateDue()) {
      // Checks that run at the same time share one update.
      this.#updating ??= this.#update().finally(() => { this.#updating = null; });
      await unlessAborted(this.#updating, signal);
    }
    this.#custody ??= this.#withPackagedRoot();
    return this.#custody;
  }

  async #update(): Promise<void> {
    const sigstore = this.#sources.sigstore();
    let updated: BundleVerifier | null = null;
    try {
      updated = await sigstore.updatedRoot();
    } catch {
      // No network, no temporary folder, or an update that did not verify.
    }
    // A failed attempt counts even when the packaged root does not load either.
    this.#lastUpdate = { at: this.#sources.clock(), failed: updated === null };
    if (updated === null) {
      if (this.#custody === null) this.#custody = this.#withPackagedRoot();
      else this.#custody.updateFailed();
    } else if (this.#custody === null) {
      this.#custody = new CustodyVerifier(sigstore, updated, false);
    } else {
      this.#custody.use(updated);
    }
  }

  #withPackagedRoot(): CustodyVerifier {
    const sigstore = this.#sources.sigstore();
    let packaged: BundleVerifier;
    try {
      packaged = sigstore.packagedRoot();
    } catch {
      throw refuse(4, "sigstore_root_unavailable", "the packaged Sigstore root could not be loaded");
    }
    return new CustodyVerifier(sigstore, packaged, true);
  }

  #updateDue(): boolean {
    if (this.#lastUpdate === null) return true;
    const elapsed = this.#sources.clock() - this.#lastUpdate.at;
    return elapsed < 0 || elapsed >= (this.#lastUpdate.failed ? rootRetry : rootMaxAge);
  }
}

/**
 * This process's one production checker, so that its list history (never an
 * older list after a newer one) holds across creates and across clients.
 */
export const productionChecker: SealingKeyChecker = new ProductionSealingKeyChecker();
