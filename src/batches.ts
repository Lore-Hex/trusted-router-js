/**
 * Batches of requests. `client.batches.create` makes a **sealed** batch, which
 * this library encrypts, request by request, on your machine.
 *
 * Before it seals, the library checks the gateway's sealing key: when the key's
 * attestation token was minted, an enclave held the key's private half, and it
 * was running an image on the signed custody list. Each answer comes back signed
 * by the key's epoch and sealed to a result key that stays with you. What each
 * call checks is in its own comment.
 *
 * **The job file is the job.** `create` writes it, and the sealed body beside it,
 * before it sends the batch. For a result key that the library made it holds the
 * key's private seed in the clear: whoever has the file can read the answers, and
 * without it nobody can. On Linux and macOS both files are readable by their
 * owner only. Windows does not keep that mode, so keep them there in a folder
 * that only you can read. Let one program at a time work on a job file: nothing
 * locks it.
 *
 * Sealed batches are a preview, and they need Node: a job file needs a file
 * system. Importing the package in a browser goes on working. What needs Node is
 * loaded at the first sealed call. The preview covers the gateway's four batch
 * endpoints, and sealed Pool orders (`pool`, see `create`) on all of them but
 * `/v1/embeddings`. Save finished results before the time for reading ends: it is 28
 * days from the signed summary's `endedAt`, or 25 for a Pool order.
 *
 * An **unsealed** batch (`createUnsealed`) is encrypted at rest with the cloud's
 * key service, as today's API has it. A batch says which it is in its `sealed`
 * member.
 */
import type { TrustedRouter } from "./client.js";
import { unlessAborted } from "./internal/abort.js";
import { bodyUpTo, letGo } from "./internal/body.js";
import { isRecord, requireRecord } from "./internal/records.js";
import type { ReplacedBatch } from "./internal/sealed-errors.js";
import { errorChain } from "./internal/telemetry.js";
import { buildHeaders, metadataGetHeaders, parseRetryAfter, requestJson, type TransportContext } from "./internal/transport.js";
import { needsVerifiedInference, verifiedInference } from "./internal/verified-inference.js";

/** One request: your own name for it, and the endpoint's ordinary request body. */
export interface BatchRequest {
  custom_id: string;
  body: Record<string, unknown>;
}

/** The terms of a Pool order, sent as you give them. `create` says which ones a sealed order takes. */
export interface BatchPool {
  /** A percentage from `"0.01%"` to `"10000%"`. */
  max_price: string;
  /** A time such as `"90s"`, `"4h"` or `"3d"`. */
  finish_within: string;
  /** Left out, it means `"spot"`, which a sealed order cannot have. */
  on_deadline?: string;
  /** Left out, it means `"confidential"`. */
  min_privacy?: string;
}

/**
 * A result key whose private half is kept elsewhere, in a hardware key store say.
 * The job file then keeps its name and its public half only.
 */
export interface ExternalResultKey {
  /** `x25519-hkdf-sha256-aes-256-gcm`. */
  readonly suite: string;
  readonly publicKey: Uint8Array;
  readonly name: string;
  /** The KEM's shared secret, 32 bytes, for an encapsulation. */
  decapsulate(enc: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** What a job used, as its signed summary counts it. */
export interface SealedBatchUsage {
  promptTokens: number;
  completionTokens: number;
  costMicrodollars: number;
  isByok: boolean;
}

/** The final summary of a job, whose signature and form have been checked. Times are Unix seconds. */
export interface SealedBatchSummary {
  status: "completed" | "expired" | "cancelled" | "failed";
  count: number;
  completed: number;
  failed: number;
  createdAt: number;
  finalizedAt: number;
  endedAt: number;
  usage: SealedBatchUsage;
}

/** What the job file says of the job. */
export type SealedBatchState = "sealed" | "accepted" | "refused";

/** What a read of the job found. */
export interface SealedBatchStatus {
  id: string;
  state: SealedBatchState;
  /**
   * The signed summary's status once the job has ended. Before that it is the
   * gateway's word, which nothing signs.
   */
  status: string | null;
  /** The job has ended, and its signed summary verified. */
  ended: boolean;
  /** The gateway's word as it gave it: not signed, and unchecked. */
  requestCounts: unknown;
  summary: SealedBatchSummary | null;
  /**
   * This read of a running job carried a receipt that verified. It is false for a
   * job that has ended, of which the signed summary alone is checked.
   */
  receiptVerified: boolean;
  /** For a job made with `replaces`: what was found of the batch that it replaces. */
  replaced: ReplacedBatch | null;
  /** The server's hint for the next read, in seconds. */
  retryAfter: number | null;
}

/** One answer, verified and opened. */
export interface SealedBatchResult {
  /** The request's position, from 0. */
  index: number;
  customId: string | null;
  response: unknown;
  error: unknown;
  /** Names the run of a Pool order that gave the answer. Otherwise it is empty. */
  run: string;
  /** The answer as it opened. `customId`, `response` and `error` are read from it. */
  plaintext: Uint8Array;
}

/** How long a call may go on asking. */
export interface SealedBatchCallOptions {
  /**
   * Milliseconds within which a request may start, from the call's start or, for
   * a create, from the first send of its body. The first request is always made,
   * and one under way is not cut short.
   */
  timeout?: number;
  /**
   * Ends the call, whatever it waits for: the promise is rejected with the
   * signal's reason, and the library sends nothing more for it. (An update of the
   * Sigstore root that is under way goes on, since all calls share it.) What a
   * request under way, or your own result key, gives then is dropped. A batch whose
   * create had gone out may exist, and files that are written stay as they are.
   */
  signal?: AbortSignal;
}

export interface StoredSealedBatch extends SealedBatchCallOptions {
  /**
   * Its path, which ends with the file's name. A relative one starts in the folder
   * that the process is in when you make the call, and the call fails if that
   * folder is gone. On Windows a drive needs a folder with it: `C:batch.json` is
   * refused. Links on the way are followed when the library first opens the
   * folder, which is a moment after the call: one that you switch in between can
   * lead elsewhere.
   */
  jobFile: string | URL;
  resultKey?: ExternalResultKey;
}

export interface NewSealedBatch extends StoredSealedBatch {
  endpoint: string;
  model: string;
  requests: Iterable<BatchRequest>;
  /** Makes the batch an order in the Pool, with a grade as its `model`. `create` says which terms a sealed order takes. */
  pool?: BatchPool;
  /** False leaves the `custom_id` list out of the job file. */
  keepCustomIds?: boolean;
  /** The job file of a batch whose requests these are, sealed again on your word. */
  replaces?: string | URL;
}

export interface UnsealedBatch {
  endpoint: string;
  model: string;
  requests: Iterable<BatchRequest>;
  pool?: BatchPool;
}

// --- between this module and the engine, internal/sealed-engine.ts -------------------------

/** A job file's path as a call found it. */
export interface CalledPath {
  readonly file: string | URL;
  /**
   * Gives the folder that the process was in, or null where there is no process,
   * and throws the system's error when that folder could not be found.
   */
  readonly from: () => string | null;
}

/** A request of a sealed call. */
export interface SealedRequest {
  method: "GET" | "POST";
  /** The path under the API host's root. */
  path: string;
  headers?: Record<string, string>;
  /** A create's stored body, which is ASCII. */
  body?: string;
  /** The model of a create, which a caller's gateway policy goes by. */
  model?: string;
  /** The key that this request goes with. Without one it is the client's at that moment. */
  apiKey?: string;
  /** No credential goes with it, and nothing but the status of an answer other than 200 is read. */
  anonymous?: true;
  /** Read no further once the body is longer. */
  limit?: number;
}

/** No answer came. `failure` names the kind of failure and quotes nothing of it. */
export interface NoAnswer {
  failure: string;
  /** An answer came, whose content coding did not decode. */
  undecoded?: true;
}

export interface RawAnswer {
  status: number;
  /** The server's hint, in seconds. */
  retryAfter: number | null;
  chunks: Uint8Array[];
}

/** What one call of a sealed method brings with it. */
export interface SealedCall {
  /** The client's API key as the call found it, which a create belongs to and goes with. */
  apiKey: string | null;
  apiKeyNow: () => string | null;
  send: (request: SealedRequest) => Promise<RawAnswer | NoAnswer>;
  signal: AbortSignal | null;
  /** How long after the call began another request may start, in milliseconds. */
  timeout: number;
  resultKey: ExternalResultKey | null;
}

/** A job file that the engine opened. */
export interface OpenedBatch {
  id: string;
  suite: string;
  resultSuite: string;
  state: () => SealedBatchState;
  refresh: (call: SealedCall) => Promise<SealedBatchStatus>;
  wait: (call: SealedCall) => Promise<SealedBatchStatus>;
  results: (call: SealedCall) => AsyncGenerator<SealedBatchResult, void, undefined>;
  verify: (saved: Uint8Array) => SealedBatchSummary;
}

type Engine = typeof import("./internal/sealed-engine.js");
const isEngine = (engine: Partial<Engine>): engine is Engine => typeof engine.create === "function";

// package.json leaves the engine out of a bundle for a browser.
async function sealedEngine(): Promise<Engine> {
  const engine: Partial<Engine> = await import("./internal/sealed-engine.js");
  if (!isEngine(engine)) throw new Error("Sealed batches need Node: a job file needs a file system.");
  return engine;
}

/**
 * Read in the call itself. The engine takes the path apart only once it is
 * loaded, and by then the process can be in another folder, and a URL changed.
 * A folder that is gone is an error only for a path that starts in it.
 */
function calledPath(file: string | URL): CalledPath {
  return { file: file instanceof URL ? new URL(file) : file, from: folderNow() };
}

function folderNow(): CalledPath["from"] {
  if (typeof process === "undefined") return () => null; // a browser
  try {
    const folder = process.cwd();
    return () => folder;
  } catch (error) {
    return () => { throw error; };
  }
}

/** The prototype that `{}` has, in this realm or another. Every such one has this method of its own. */
const isRootPrototype = (prototype: unknown): boolean => isRecord(prototype) && Object.hasOwn(prototype, "isPrototypeOf");

/**
 * The caller's own copy of the terms, or null for none. Only a plain object is
 * taken, as `JSON.parse` gives it: a copy would lose a term that the object
 * inherits, and what is no object at all would be left out without a word.
 */
function termsOf(pool: BatchPool | null | undefined): Record<string, unknown> | null {
  if (pool == null) return null;
  const isObject = Object.prototype.toString.call(pool) === "[object Object]"; // no array, `arguments` or module
  const prototype: unknown = isObject ? Object.getPrototypeOf(pool) : undefined;
  if (prototype !== null && !isRootPrototype(prototype)) {
    throw new TypeError("pool has to be a plain object with the terms of a Pool order");
  }
  return { ...pool };
}

const createTimeout = 300_000;
const readTimeout = 60_000;
const unsealedPath = "/api/beta/batches";

// --- sending ------------------------------------------------------------------------

/** The batch routes and `/sealing-key` are at the API host's root. */
const hostRoot = (client: TrustedRouter): string => client.baseUrl.replace(/\/v1$/, "");

/** One request on the client's own fetch, or on a verified connection where the client has a policy for one. */
function exchange(client: TrustedRouter, url: string, init: RequestInit): Promise<Response> {
  return client.gatewayPolicy ? verifiedInference(url, init, client.gatewayPolicy) : client.fetch(url, init);
}

function requirePolicy(client: TrustedRouter, body: unknown): void {
  if (!client.gatewayPolicy && needsVerifiedInference(client.baseUrl, body)) {
    throw new Error("Private inference requires an image-pinned gatewayPolicy.");
  }
}

/** The kind of a failure, in a word that quotes nothing of it: its system code, or its class. */
function failureOf(error: unknown): { code: string | null; name: string } {
  const links = errorChain(error).filter(isRecord);
  const code = links.map((link) => link.code).find((value) => typeof value === "string" && /^[A-Z][A-Z0-9_]{1,60}$/.test(value));
  const name = links[0]?.name;
  return {
    code: typeof code === "string" ? code : null,
    name: typeof name === "string" && /^[A-Za-z]{1,60}$/.test(name) ? name : "Error",
  };
}

// How the codes of Node's decoders start: zlib (gzip and deflate), Brotli and Zstandard.
const decoderCode = /^(?:Z_|ERR_BROTLI_|ERR__ERROR_|ZSTD_)/;

/** The bytes came, and their content coding did not decode. The network has other codes. */
const undecoded = (error: unknown): boolean => errorChain(error).filter(isRecord)
  .some(({ code }) => typeof code === "string" && decoderCode.test(code));

function requestInit(client: TrustedRouter, request: SealedRequest): RequestInit {
  const { method, headers, body, apiKey, anonymous } = request;
  const shared: RequestInit = { method, redirect: "manual" };
  if (anonymous) {
    // Like the attestation document: nothing of the client's goes with it.
    const plain = { ...metadataGetHeaders(), accept: "application/json", "accept-encoding": "identity" };
    return { ...shared, headers: plain, credentials: "omit" };
  }
  const sent = buildHeaders(client, headers ? { headers } : {});
  const bearer = apiKey ?? client.apiKey;
  if (bearer) {
    // The batch belongs to this key, whatever the client's default headers say.
    sent.set("authorization", `Bearer ${bearer}`);
    sent.delete("x-api-key");
  }
  return { ...shared, headers: sent, ...(body === undefined ? {} : { body }) };
}

/** Send one request of a sealed call. What fails on its way is no answer. */
async function send(client: TrustedRouter, request: SealedRequest, signal: AbortSignal | null): Promise<RawAnswer | NoAnswer> {
  const { path, model, anonymous, limit = Infinity } = request;
  const url = hostRoot(client) + path;
  // A name or a password in the URL could take the place of the batch's owner.
  const { username, password } = new URL(url);
  if (username || password) return { failure: "a URL with user information" };
  if (!anonymous) requirePolicy(client, { model });
  const init: RequestInit = { ...requestInit(client, request), ...(signal ? { signal } : {}) };
  // After an abort nothing goes out, whether or not the fetch listens to the
  // signal. Building the headers can run code of the caller's, so it comes first.
  signal?.throwIfAborted();
  try {
    // A fetch of the caller's need not listen to the signal, nor the stream that it gives.
    const sent = anonymous ? client.fetch(url, init) : exchange(client, url, init);
    const response = await unlessAborted(sent, signal, ({ body }) => { letGo(body); });
    const { status, headers } = response;
    if (anonymous && status !== 200) {
      letGo(response.body);
      return { status, retryAfter: null, chunks: [] };
    }
    return { status, retryAfter: parseRetryAfter(headers), chunks: await bodyUpTo(response, limit, signal) };
  } catch (error) {
    signal?.throwIfAborted();
    const { code, name } = failureOf(error);
    // On a verified connection a refusal of the gateway is no failure of the network.
    if (code === null && client.gatewayPolicy && !anonymous) throw error;
    return { failure: code ?? name, ...(undecoded(error) ? { undecoded: true } : {}) };
  }
}

// --- the public surface -----------------------------------------------------------------

function callOf(client: TrustedRouter, { timeout, signal }: SealedBatchCallOptions, usual: number,
                resultKey: ExternalResultKey | undefined): SealedCall {
  const allowed = timeout ?? usual;
  if (typeof allowed !== "number" || !(allowed >= 0)) throw new TypeError("timeout must be a number of milliseconds");
  const stop = signal ?? null;
  stop?.throwIfAborted();
  return {
    apiKey: client.apiKey, apiKeyNow: () => client.apiKey, send: (request) => send(client, request, stop),
    signal: stop, timeout: allowed, resultKey: resultKey ?? null,
  };
}

/** A sealed batch, by its job file. `create` and `open` give it. */
export class SealedBatchJob {
  readonly id: string;
  readonly jobFile: string;
  /** The suite that the requests are sealed with, and the one of the answers. */
  readonly suite: string;
  readonly resultSuite: string;
  readonly #opened: OpenedBatch;
  readonly #call: (options: SealedBatchCallOptions, usual: number) => SealedCall;

  /** @internal */
  constructor(client: TrustedRouter, jobFile: string, opened: OpenedBatch, resultKey?: ExternalResultKey) {
    ({ id: this.id, suite: this.suite, resultSuite: this.resultSuite } = opened);
    this.jobFile = jobFile;
    this.#opened = opened;
    this.#call = (options, usual) => callOf(client, options, usual, resultKey);
  }

  /** What the job file says now. */
  async state(): Promise<SealedBatchState> {
    return this.#opened.state();
  }

  /**
   * Read the job. While it runs, `status` and `requestCounts` are the gateway's
   * word, unsigned and unchecked, and its receipt is checked. Once it has ended,
   * its signed summary alone is, and the status is that summary's. Whether the
   * answers are all there, and verify, is for `results`. `timeout` is 60 seconds
   * unless you give one.
   */
  async refresh(options: SealedBatchCallOptions = {}): Promise<SealedBatchStatus> {
    return this.#opened.refresh(this.#call(options, readTimeout));
  }

  /**
   * `refresh` until the job has ended, and give that status. A job that ended as
   * `expired` or `failed` is given like one that `completed`: what became of each
   * request is in its answer. Between reads the call pauses as the server
   * suggests, for at most 60 seconds at a time. For a job made with `replaces`,
   * each read is followed by one of the batch that it replaces.
   *
   * A Pool order runs for at most its `finish_within` and 25 hours, counted from
   * the create. The summary normally comes right after the order's end, and later
   * if the gateway was interrupted. When `timeout` is over first, call this again
   * on the same job.
   */
  async wait(options: SealedBatchCallOptions & { timeout: number }): Promise<SealedBatchStatus> {
    return this.#opened.wait(this.#call(options, Number.NaN));
  }

  /**
   * Every answer of the finished job, in request order, each verified and opened.
   * Nothing is given before the signed summary and the whole set of answers have
   * passed their checks. An answer that then does not open ends the iteration
   * with `SealedCheckError` (check 4). Answers are opened one at a time.
   */
  async *results(options: SealedBatchCallOptions = {}): AsyncGenerator<SealedBatchResult, void, undefined> {
    yield* this.#opened.results(this.#call(options, readTimeout));
  }

  /**
   * Check, without the network, the answer to a read of the finished job that you
   * saved as it came: the signed summary, one answer for every request, and each
   * answer's signature. Nothing is opened.
   */
  async verify(saved: Uint8Array): Promise<SealedBatchSummary> {
    return this.#opened.verify(saved);
  }
}

/** `client.batches`: sealed batches, and unsealed ones on request. */
export class Batches {
  readonly #client: TrustedRouter;

  /** @internal */
  constructor(client: TrustedRouter) {
    this.#client = client;
  }

  /**
   * Make a sealed batch, or send a stored one again.
   *
   * **A new batch** needs `endpoint`, `model`, `requests` and a `jobFile` that
   * does not exist yet. The library gets the sealing key and checks it, seals,
   * writes the job file and the sealed body beside it (its name with `.body`),
   * sends the create, checks the signed receipt, marks the job file accepted and
   * removes the stored body. If a check of the key fails (`SealingKeyError`),
   * nothing is sealed, no batch is sent, and no file is left.
   *
   * A create whose outcome is not known is sent again, the same bytes, while
   * `timeout` allows (300 seconds unless you give one). After that
   * `SealedCreateUncertainError` says that the batch may exist, and both files
   * stay. Every attempt goes with the API key that the call began with. When the
   * client's key has changed, nothing more is sent.
   *
   * **`jobFile` alone** sends the stored body of such a create again, with no new
   * look at the sealing key.
   *
   * **`pool`** makes the batch an order in the Pool, with a grade as its `model`
   * (`professional`, say) and terms such as `{ max_price: "85%", finish_within:
   * "4h", on_deadline: "cancel" }`. For now a sealed order takes a `finish_within`
   * from 60 seconds to three days, and not `"instant"`. Its `on_deadline` has to be
   * given, as `"cancel"`: left out, it means `"spot"`, which a sealed order cannot
   * have. Its `min_privacy` is `"confidential"`, or left out. The terms are sent as
   * you give them. A `pool` that is no plain object ends the call with a `TypeError`,
   * and one without a valid form with `SealedFormatError`, both before anything is
   * sealed or sent (`null` is the same as none). A term that the
   * gateway does not take ends it with `SealedCreateError`, whose `param` names it.
   * The create does not check the credit for the order. If the gateway records a
   * refusal for too little credit, the job ends as `failed`. If it first records that
   * the time to place the order is over (one hour from the create, or `finish_within`
   * if that is shorter), the job ends as `expired`. Neither costs anything.
   *
   * `replaces` names the job file of a batch whose requests these are, sealed
   * again on your word: a second batch may then run and be charged beside the
   * first. It names only a job that is not known to be accepted.
   *
   * A private model needs a client with an image-pinned `gatewayPolicy` even when
   * the batch is sealed. Without one both files are kept and no create is sent.
   *
   * What goes wrong with the batch is a `SealedBatchError` of one kind or another.
   * An error of another family that comes after the files were written, such as
   * a policy that is not met or your signal's reason, leaves both files in place:
   * the batch may exist if an attempt was made before it.
   */
  create(options: NewSealedBatch): Promise<SealedBatchJob>;
  create(options: StoredSealedBatch): Promise<SealedBatchJob>;
  async create(options: StoredSealedBatch & Partial<NewSealedBatch>): Promise<SealedBatchJob> {
    const { endpoint, model, requests, pool, keepCustomIds, replaces, resultKey } = options;
    const jobFile = calledPath(options.jobFile);
    const replaced = replaces == null ? null : calledPath(replaces);
    const terms = termsOf(pool);
    const call = callOf(this.#client, options, createTimeout, resultKey);
    const engine = await sealedEngine();
    call.signal?.throwIfAborted();
    let place;
    let created;
    if (endpoint != null && model != null && requests != null) {
      const [made, old] = engine.newPlaces(jobFile, replaced);
      place = made;
      created = await engine.create(call, place, {
        endpoint, model, requests, pool: terms, keepCustomIds: keepCustomIds ?? true, replaces: old,
      });
    } else if (endpoint != null || model != null || requests != null) {
      throw new TypeError("a new sealed batch needs endpoint, model and requests; to send a stored body again, pass "
        + "jobFile alone");
    } else {
      const extra = Object.entries({ pool, keepCustomIds, replaces }).filter(([, value]) => value != null);
      if (extra.length > 0) {
        throw new TypeError(`${extra.map(([name]) => name).join(", ")} only go with a new batch; to send a stored body `
          + "again, pass jobFile alone");
      }
      place = engine.oldPlace(jobFile);
      created = await engine.resend(call, place);
    }
    return new SealedBatchJob(this.#client, place.given, engine.openJob(place, created.batchId), resultKey);
  }

  /** Open a job file, which is checked to hold together. No network. */
  async open(jobFile: string | URL, { resultKey }: Pick<StoredSealedBatch, "resultKey"> = {}): Promise<SealedBatchJob> {
    const called = calledPath(jobFile);
    const engine = await sealedEngine();
    const place = engine.oldPlace(called);
    return new SealedBatchJob(this.#client, place.given, engine.openJob(place), resultKey);
  }

  /**
   * Make an unsealed batch: no job file and no seal. Gives the batch object. The
   * terms in a `pool` go to the gateway as you give them, for it to judge. Without
   * one, or with `null`, the batch is no Pool order. Anything else that is no plain
   * object ends the call with a `TypeError` before anything is sent.
   */
  async createUnsealed({ endpoint, model, requests, pool }: UnsealedBatch): Promise<Record<string, unknown>> {
    const terms = termsOf(pool);
    const body = { endpoint, model, ...(terms && { pool: terms }), requests: [...requests] };
    return this.#json("POST", unsealedPath, body);
  }

  /** An unsealed batch by its id, with its results once it has ended. */
  async retrieveUnsealed(id: string): Promise<Record<string, unknown>> {
    if (typeof id !== "string" || !/^batch_(pool_)?[0-9a-f]{32}$/.test(id)) throw new TypeError("not a batch id");
    return this.#json("GET", `${unsealedPath}/${id}`);
  }

  async #json(method: string, path: string, body?: Record<string, unknown>): Promise<Record<string, unknown>> {
    const client = this.#client;
    requirePolicy(client, body);
    const root = hostRoot(client);
    const context: TransportContext = {
      fetch: (url, init) => exchange(client, String(url), init ?? {}),
      defaultHeaders: client.defaultHeaders, apiKey: client.apiKey, workspaceId: client.workspaceId,
      baseUrl: root, baseUrls: [root], regionAffinityPending: false, regionAffinityPromise: null,
      regionProbeTimeout: client.regionProbeTimeout, maxRetries: client.maxRetries, regionalFailover: false,
    };
    return requireRecord(await requestJson(context, method, path, { _baseUrls: [root], ...(body ? { body } : {}) }));
  }
}
