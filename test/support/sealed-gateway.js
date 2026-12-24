// A stand-in gateway for the tests of sealed batches, without a network. It
// opens a sealed create with its epoch's private half, as the enclave does, and
// signs receipts, refusals, validation details, answers and summaries with the
// epoch's key. A test gives it the answers to come, one at a time, to play an
// instance without the epoch, one that signs with another key, a lost answer,
// and so on.
import { createDecipheriv } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TrustedRouter } from "../../dist/index.js";
import { createOwner, itemAAD } from "../../dist/internal/sealed-create.js";
import { machine } from "../../dist/internal/sealed-engine.js";
import { authenticatedDocument, checkedKey, parseCustodyList } from "../../dist/internal/sealed-evidence.js";
import * as formats from "../../dist/internal/sealed-formats.js";
import { beginX25519, decapsulateX25519, messageNonce, x25519Public, x25519Schedule } from "../../dist/internal/sealed-hpke.js";
import { batchView } from "../../dist/internal/sealed-results.js";
import { NOW } from "./sealed-authority.js";
import { Holder } from "./sealed-evidence.js";

const base64 = (data) => Buffer.from(data).toString("base64");

export const reply = (status, document, headers = {}) =>
  new Response(typeof document === "string" ? document : JSON.stringify(document), {
    status, headers: { "content-type": "application/json", ...headers },
  });
export const refuse = (status, code, { param = null, headers = {}, more = {} } = {}) =>
  reply(status, { error: { message: code, type: "invalid_request_error", param, code, source: "router", ...more } }, headers);
/** The answer, byte for byte, of a gateway that does not know the `seal` block. */
export const unknownSeal = () => reply(400, '{"error":{"code":"bad_request","message":"unknown field \\"seal\\"",'
  + '"param":"seal","source":"router","type":"invalid_request_error"}}');
export const lost = () => { throw Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNRESET" } }); };

export class Gateway {
  constructor() {
    this.epoch = new Holder();
    this.epochs = [this.epoch];
    this.jobs = new Map();
    this.seen = [];
    this.keyAnswers = [];
    this.createAnswers = [];
    this.readAnswers = [];
    this.onCreate = () => {};
    this.run = "9-1";
    this.fetch = async (url, init = {}) => {
      const request = {
        method: init.method, url: String(url), path: new URL(url).pathname, headers: new Headers(init.headers),
        body: init.body, init,
      };
      this.seen.push(request);
      return this.route(request);
    };
  }

  /** What was asked, in order. */
  get asked() {
    return this.seen.map(({ method, path }) => `${method} ${path}`);
  }

  /**
   * A checker that makes its steps on this gateway's evidence, whose list is the
   * newest one. The trust hosts and Sigstore have tests of their own.
   */
  checker() {
    return {
      ready: async () => {},
      check: async (answer, now, suites) => {
        const raw = this.epoch.list();
        const custody = parseCustodyList(raw);
        const chosen = { custody, raw, bundle: Buffer.from("{}"), root: 0, lists: [custody] };
        return checkedKey(authenticatedDocument(answer, this.epoch.keySet(), now), chosen, now, suites);
      },
      deciding: (_key, held) => held(() => {}),
    };
  }

  // --- what the enclave does ---

  owner({ headers }) {
    return createOwner(headers.get("authorization").replace("Bearer ", ""));
  }

  /** Open a sealed create. The same bytes twice are one batch. */
  open(request) {
    const { endpoint, model, pool, seal, requests } = formats.parseSealedCreate(Buffer.from(request.body));
    const { suite, keyId, count, enc, sealId, resultSuite, resultPublic } = seal;
    const header = formats.encodeHeader({
      suite, keyId, endpoint, model, count, owner: this.owner(request), sealId, resultSuite, resultPublic, pool,
    });
    const epoch = this.epochs.find(({ recipient }) => formats.keyId(suite, x25519Public(recipient)) === keyId);
    const { key, baseNonce } = x25519Schedule(decapsulateX25519(epoch.recipient, enc), header);
    const opened = requests.map((sealed, index) => {
      const decipher = createDecipheriv("aes-256-gcm", key, messageNonce(baseNonce, BigInt(index)));
      decipher.setAAD(itemAAD(index));
      decipher.setAuthTag(sealed.subarray(-16));
      return Buffer.concat([decipher.update(sealed.subarray(0, -16)), decipher.final()]);
    });
    const view = batchView({ header, enc, epoch: epoch.epochId, signingPublic: epoch.signing.publicKey });
    if (!this.jobs.has(view.batchId)) {
      this.jobs.set(view.batchId, { ...view, by: epoch.signing, requests: opened, ended: false });
    }
    return this.jobs.get(view.batchId);
  }

  seal(job, by = job.by) {
    const receipt = by.sign(formats.receiptMessage(job.batchId, job.headerHash));
    return { epoch: job.epoch, header_hash: job.headerHash, receipt: base64(receipt) };
  }

  batch(job, more = {}) {
    return { id: job.batchId, object: "batch", status: "in_progress", sealed: true, ...more };
  }

  accept(request, status = 202) {
    const job = this.open(request);
    return reply(status, this.batch(job, { status: "validating", seal: this.seal(job) }));
  }

  /** A 409 with a signed refusal. */
  refusal(request, { by, reason = "seal_window_closed", edit = () => {} } = {}) {
    const job = this.open(request);
    const sig = (by ?? job.by).sign(formats.refusalMessage(job.batchId, job.headerHash, reason));
    const refusal = { batch_id: job.batchId, epoch: job.epoch, reason, sig: base64(sig) };
    edit(refusal);
    return refuse(409, "sealing_key_expired", { more: { refusal } });
  }

  /** A 400 with a sealed and signed detail. */
  detail(request, plaintext, { by, edit = () => {} } = {}) {
    const job = this.open(request);
    const { enc, seal } = beginX25519(job.parsed.resultPublic, formats.createErrorInfo(job.batchId, job.headerHash));
    const ciphertext = seal(Buffer.alloc(0), Buffer.from(plaintext));
    const sig = (by ?? job.by).sign(formats.createErrorMessage(job.batchId, job.headerHash, enc, ciphertext));
    const detail = { enc: base64(enc), ciphertext: base64(ciphertext), sig: base64(sig) };
    edit(detail);
    return refuse(400, "sealed_request_rejected", { more: { detail } });
  }

  plaintext({ requests }, index) {
    const { custom_id: customId, body } = JSON.parse(requests[index]);
    return JSON.stringify({ custom_id: customId, response: { status_code: 200, body: { echo: body } }, error: null });
  }

  /** Answer `index`, sealed to the job's result key, and signed. */
  answerOf(job, index, { by = job.by, run = job.parsed.pool ? this.run : "", plaintext, to = job.parsed.resultPublic } = {}) {
    const place = { batchId: job.batchId, headerHash: job.headerHash, index, count: job.count, run };
    const { enc, seal } = beginX25519(to, formats.answerInfo(place));
    const ciphertext = seal(Buffer.alloc(0), Buffer.from(plaintext ?? this.plaintext(job, index)));
    const sig = by.sign(formats.answerMessage(place, enc, ciphertext));
    return { index, run, enc: base64(enc), ciphertext: base64(ciphertext), sig: base64(sig) };
  }

  summaryOf(job, { by = job.by, ...changes } = {}) {
    const { batchId, count } = job;
    const value = {
      v: 1, batch_id: batchId, header_hash: job.headerHash, epoch: job.epoch, status: "completed", count,
      completed: count, failed: 0, created_at: NOW, finalized_at: NOW + 600, ended_at: NOW + 600,
      usage: { prompt_tokens: 10, completion_tokens: 20, cost_microdollars: 30, is_byok: false },
      ...(job.parsed.pool ? { kept: [{ run: this.run, items: count === 1 ? "0" : `0-${count - 1}` }] } : {}),
      sig: base64(Buffer.alloc(64)),
    };
    for (const [name, change] of Object.entries(changes)) value[name] = change;
    const unsigned = formats.writeOneSpelling(value, formats.FINAL_SUMMARY);
    value.sig = base64(by.sign(formats.summaryMessage(batchId, unsigned)));
    return value;
  }

  finished(job, { summary = this.summaryOf(job), answers = job.requests.map((_, index) => this.answerOf(job, index)) } = {}) {
    return this.batch(job, { status: "completed", final: summary, results: answers });
  }

  // --- the routes ---

  /** The job that a read names by its id, header and enc, with its owner's key. */
  jobFor(request) {
    const job = this.jobs.get(request.path.split("/").pop());
    const held = (name) => Buffer.from(request.headers.get(name) ?? "", "base64");
    const own = job && held("tr-sealed-header").equals(job.header) && held("tr-sealed-enc").equals(job.enc)
      && this.owner(request) === job.parsed.owner;
    return own ? job : null;
  }

  running(job) {
    const counts = { total: job.count, completed: 0, failed: 0 };
    return this.batch(job, { request_counts: counts, seal: this.seal(job) });
  }

  route(request) {
    const { method, path } = request;
    if (method === "GET" && path === "/sealing-key") {
      const next = this.keyAnswers.shift() ?? (() => new Response(this.epoch.answer()));
      return next(request);
    }
    if (method === "POST" && path === "/api/beta/batches") {
      this.onCreate(request);
      const next = this.createAnswers.shift() ?? ((sent) => this.accept(sent));
      return next(request);
    }
    if (method !== "GET" || !path.startsWith("/api/beta/batches/")) return refuse(404, "unknown_route");
    const next = this.readAnswers.shift();
    if (next) return next(request);
    const job = this.jobFor(request);
    if (job === null) return refuse(404, "not_found");
    return reply(200, job.ended ? this.finished(job) : this.running(job));
  }
}

export const orders = [
  { custom_id: "first", body: { messages: [{ role: "user", content: "Hello." }] } },
  { custom_id: "second", body: { messages: [{ role: "user", content: "Bonjour, caf\u00e9." }] } },
  { custom_id: "third", body: { messages: [], temperature: 0.5 } },
];
export const caller = "unit-caller";
export const wire = { endpoint: "/v1/chat/completions", model: "unit/model" };

/**
 * A gateway, a client of it, a folder for its files, and a time of its own: a
 * pause moves it at once, and is noted.
 */
export function world(t, options = {}) {
  const gateway = new Gateway();
  const dir = mkdtempSync(join(tmpdir(), "sealed-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const time = { now: 0, unix: NOW, pauses: [], late: 0 };
  Object.assign(machine, {
    checker: gateway.checker(), clock: () => time.unix, elapsed: () => time.now,
    sleep: async (ms, signal) => {
      signal?.throwIfAborted();
      time.pauses.push(ms);
      time.now += ms + time.late;
    },
  });
  const clientOf = (more = {}) => new TrustedRouter({
    apiKey: caller, baseUrl: "https://gateway.test/v1", telemetry: false, fetchImpl: gateway.fetch, ...options, ...more,
  });
  const client = clientOf();
  const file = (name = "orders.sealed.json") => join(dir, name);
  return {
    gateway, dir, time, client, clientOf, file,
    body: (name) => file(name).replace(/\.json$/, ".body"),
    stored: (name) => JSON.parse(readFileSync(file(name))),
    create: (more = {}, by = client) => by.batches.create({ ...wire, requests: orders, jobFile: file(), ...more }),
  };
}

/** The check of an error by its class, its reason, and whatever else is named. */
export const refusal = (name, reason, more = {}, text = /^/) => (error) => {
  const found = Object.fromEntries(Object.keys(more).map((key) => [key, error[key]]));
  if (error.name !== name || error.reason !== reason || JSON.stringify(found) !== JSON.stringify(more)
      || !text.test(error.message)) {
    throw new Error(`not ${name} (${reason}) ${JSON.stringify(more)} ${text}: ${error.stack} ${JSON.stringify(found)}`);
  }
  return true;
};
