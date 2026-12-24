// The production check: what it fetches and in what order, how a fetch ends,
// and when it updates the Sigstore root. The hosts are stand-ins on the loopback
// address, or a table of answers.
import assert from "node:assert/strict";
import { EventEmitter, once } from "node:events";
import { readdirSync } from "node:fs";
import https, { createServer } from "node:https";
import test from "node:test";
import { rootCertificates } from "node:tls";
import { gzipSync } from "node:zlib";
import { GCP_JWKS_URI } from "../dist/attestation.js";
import { BUNDLE_PATH, HOSTS, LIST_PATH } from "../dist/internal/sealed-custody.js";
import { machine } from "../dist/internal/sealed-engine.js";
import { SealingKeyError } from "../dist/internal/sealed-errors.js";
import { decideThen } from "../dist/internal/sealed-evidence.js";
import { SUITE_X25519 } from "../dist/internal/sealed-formats.js";
import { ProductionSealingKeyChecker, trustFetchWith } from "../dist/internal/sealed-trust.js";
import { Authority, NOW, standIn } from "./support/sealed-authority.js";
import { Holder } from "./support/sealed-evidence.js";
import { world } from "./support/sealed-gateway.js";

const authority = new Authority();
const holder = new Holder();
const suites = [SUITE_X25519];
const refusal = (step, reason, text = /^/) => (error) => {
  assert.deepEqual([error.name, error.step, error.reason], ["SealingKeyError", step, reason], String(error));
  assert.match(error.message, text);
  assert.equal(error.cause, undefined);
  return true;
};
const spell = (value) => Buffer.from(JSON.stringify(value));

// --- one fetch ---

/** A trust host on the loopback address, with a certificate of the test's authority. */
async function host(t, names, answer) {
  const { ca, ...identity } = authority.server(names);
  const seen = [];
  const server = createServer(identity, (request, response) => {
    seen.push({ method: request.method, url: request.url, headers: request.headers });
    answer(response, request);
  });
  server.on("tlsClientError", () => {});
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => { server.closeAllConnections(); server.close(); });
  const lookup = (_, options, done) => options.all ? done(null, [{ address: "127.0.0.1", family: 4 }]) : done(null, "127.0.0.1", 4);
  return { seen, server, ca, options: { ca, port: server.address().port, lookup } };
}
const url = "https://unit.invalid/gcp/list.json";

test("a trust fetch sends nothing but its request, and takes a whole 200 answer up to the limit", async (t) => {
  const { seen, options } = await host(t, ["unit.invalid"], (response) => {
    response.setHeader("set-cookie", "a=b");
    response.end("12345");
  });
  const fetch = trustFetchWith(options);
  assert.equal((await fetch(url, 5)).toString(), "12345");
  assert.equal(await fetch(url, 4), null);
  assert.equal((await fetch(url, 6, new AbortController().signal)).toString(), "12345");
  for (const { method, url: path, headers } of seen) {
    assert.deepEqual([method, path], ["GET", "/gcp/list.json"]);
    const { host: name, ...sent } = headers;
    assert.equal(name, `unit.invalid:${options.port}`);
    assert.deepEqual(sent, {
      "user-agent": "trustedrouter-js", accept: "application/json", "accept-encoding": "identity", connection: "close",
    });
  }
});
for (const [name, answer] of [
  ["another status", (response) => { response.statusCode = 404; response.end("1"); }],
  ["a redirect", (response) => { response.writeHead(302, { location: "/other" }); response.end("1"); }],
  ["a compressed body", (response) => { response.setHeader("content-encoding", "gzip"); response.end(gzipSync("1")); }],
  ["a body that is cut short", (response) => {
    response.writeHead(200, { "content-length": "10" });
    response.write("1");
    setTimeout(() => { response.destroy(); }, 20);
  }],
  ["a body past the limit that does not end", (response) => { response.write(Buffer.alloc(101)); }],
  ["no HTTP", (response) => { response.socket.end("no\r\n\r\n"); }],
  ["no answer", (response) => { response.socket.destroy(); }],
]) {
  test(`a trust fetch gives nothing for ${name}`, async (t) => {
    const { seen, options } = await host(t, ["unit.invalid"], answer);
    const started = performance.now();
    assert.equal(await trustFetchWith(options)(url, 100), null);
    assert.ok(performance.now() - started < 5000, "it does not wait for its 10 seconds");
    assert.equal(seen.length, 1);
  });
}
test("a trust fetch takes the authorities that ship with Node, and no agent that is shared", async (t) => {
  let given;
  t.mock.method(https, "request", (_, options) => {
    given = options;
    const request = Object.assign(new EventEmitter(), { destroy() {}, end() { this.emit("error", new Error("unit")); } });
    return request;
  });
  assert.equal(await trustFetchWith()(url, 100), null);
  assert.deepEqual(given.ca, [...rootCertificates]);
  assert.equal(given.rejectUnauthorized, true);
  assert.notEqual(given.agent, https.globalAgent);
});
test("a trust fetch checks the certificate against its own authorities and the host's name", async (t) => {
  const { seen, options } = await host(t, ["other.invalid"], (response) => { response.end("1"); });
  const previous = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  t.after(() => {
    if (previous === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    else process.env.NODE_TLS_REJECT_UNAUTHORIZED = previous;
  });
  assert.equal(await trustFetchWith(options)(url, 100), null);
  const { ca, ...public_ } = options;
  assert.ok(ca);
  assert.equal(await trustFetchWith(public_)("https://other.invalid/", 100), null);
  assert.equal(seen.length, 0);
  assert.equal((await trustFetchWith(options)("https://other.invalid/", 100)).toString(), "1");
});
test("a trust fetch ends after 10 seconds, wherever it is, and at an abort", async (t) => {
  let step = "body";
  const waiting = [];
  const { options, server } = await host(t, ["unit.invalid"], (response) => {
    if (step === "body") response.write("1");
    for (const next of waiting.splice(0)) next();
  });
  const reached = () => new Promise((resolve) => { waiting.push(resolve); });
  t.mock.timers.enable({ apis: ["setTimeout"] });
  // What a fetch has given by now. Nothing waits for one that does not end.
  const started = (more, signal) => {
    let given;
    void trustFetchWith({ ...options, ...more })(url, 100, signal).then((body) => { given = body; });
    return async () => {
      await new Promise(setImmediate);
      return given;
    };
  };
  for (step of ["body", "headers"]) {
    const there = reached();
    const given = started();
    await there;
    t.mock.timers.tick(9_999);
    assert.equal(await given(), undefined);
    t.mock.timers.tick(1);
    assert.equal(await given(), null);
  }
  // A name lookup that does not return, and an authority that never answers.
  const stalled = started({ lookup: () => {} });
  t.mock.timers.tick(10_000);
  assert.equal(await stalled(), null);
  const stop = new AbortController();
  const there = reached();
  const aborted = started({}, stop.signal);
  await there;
  stop.abort();
  assert.equal(await aborted(), null);
  assert.equal(await started({}, stop.signal)(), null);
  await new Promise(setImmediate);
  assert.equal(await new Promise((resolve) => { server.getConnections((_, open) => resolve(open <= 4)); }), true);
});

test("a trust fetch that ends after its 10 seconds gives nothing, though its timer comes late", async (t) => {
  let now = 0;
  let took;
  const { options } = await host(t, ["unit.invalid"], (response) => {
    now += took; // the whole process stood still for so long
    response.end("12345");
  });
  t.mock.method(performance, "now", () => now);
  for (const [ms, given] of [[10_000, "12345"], [10_001, undefined]]) {
    took = ms;
    assert.equal((await trustFetchWith(options)(url, 5))?.toString(), given);
  }
});

// --- the check ---

const [primary, mirror] = HOSTS;
const pairAt = (seconds, options) => {
  const raw = holder.list((value) => { value.issued_at += seconds; });
  return [raw, spell(authority.bundle(raw, options))];
};
const table = (entries = {}) => {
  const [raw, bundle] = pairAt(0);
  return new Map(Object.entries({
    [GCP_JWKS_URI]: spell(holder.keySet()),
    [primary + LIST_PATH]: raw, [primary + BUNDLE_PATH]: bundle,
    [mirror + LIST_PATH]: raw, [mirror + BUNDLE_PATH]: bundle, ...entries,
  }));
};
const updated = () => standIn.verifierFor(authority);
function checkerOf({ answers = table(), update = () => { throw new Error("no network"); }, packaged = updated } = {}) {
  const state = { answers, fetched: [], updates: 0, now: NOW, update };
  state.checker = new ProductionSealingKeyChecker({
    fetch: (address, limit) => {
      state.fetched.push([address, limit]);
      return Promise.resolve(state.answers.get(address) ?? null);
    },
    sigstore: () => ({
      ...standIn, packagedRoot: packaged,
      updatedRoot: async () => { state.updates += 1; return state.update(); },
    }),
    clock: () => state.now,
  });
  state.check = (answer = holder.answer(), signal) => state.checker.check(answer, NOW, suites, signal);
  return state;
}

test("the check fetches Google's key set, then each host's list and bundle, within their limits", async () => {
  const state = checkerOf();
  const key = await state.check();
  assert.equal(key.epoch.epochId, holder.epochId);
  assert.deepEqual(state.fetched, [
    ["https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com", 262_144],
    ["https://trust.trustedrouter.com/gcp/custody-accepted.json", 16_384],
    ["https://trust.trustedrouter.com/gcp/custody-accepted.json.bundle", 65_536],
    ["https://trust.quill.lorehex.co/gcp/custody-accepted.json", 16_384],
    ["https://trust.quill.lorehex.co/gcp/custody-accepted.json.bundle", 65_536],
  ]);
  assert.equal(decideThen(state.checker, key, () => NOW, () => "made"), "made");
});
test("without the packages the check refuses at step 4, before anything is fetched", async () => {
  const checker = new ProductionSealingKeyChecker({
    fetch: () => assert.fail("it fetched"),
    sigstore: () => { throw new SealingKeyError("none", "sigstore_missing", 4); },
  });
  await assert.rejects(checker.ready(), refusal(4, "sigstore_missing"));
  await assert.rejects(checker.check(Buffer.from("no"), NOW, suites), refusal(4, "sigstore_missing"));
});
test("an answer out of its form is refused at step 1, before anything is fetched", async () => {
  const state = checkerOf();
  await assert.rejects(state.check(Buffer.from("no")), refusal(1, "invalid_envelope"));
  assert.deepEqual([state.fetched, state.updates], [[], 0]);
});
test("a key set that cannot be used refuses at step 2", async () => {
  for (const keys of [null, Buffer.from("no"), Buffer.from("[]"), Buffer.from("{}"), Buffer.from('{"keys":{}}'),
    Buffer.from('{"keys":[],"keys":[]}')]) {
    const state = checkerOf({ answers: table({ [GCP_JWKS_URI]: keys }) });
    await assert.rejects(state.check(), refusal(2, "attestation_keys_unavailable"));
    assert.equal(state.fetched.length, 1);
  }
});
test("a host that fails either file supplies no pair, and pairs are never mixed", async () => {
  const [newer, newerBundle] = pairAt(100);
  for (const missing of [LIST_PATH, BUNDLE_PATH]) {
    const answers = table({ [primary + LIST_PATH]: newer, [primary + BUNDLE_PATH]: newerBundle });
    answers.delete(primary + missing);
    assert.equal((await checkerOf({ answers }).check()).freshness.list.issuedAt, NOW - 3600);
    answers.delete(mirror + missing);
    await assert.rejects(checkerOf({ answers }).check(), refusal(4, "custody_list_unavailable"));
  }
  const swapped = table({ [primary + LIST_PATH]: newer, [mirror + BUNDLE_PATH]: newerBundle });
  await assert.rejects(checkerOf({ answers: swapped }).check(), refusal(4, "custody_signature_invalid"));
  const split = table({ [primary + LIST_PATH]: newer, [mirror + BUNDLE_PATH]: newerBundle });
  split.delete(primary + BUNDLE_PATH);
  split.delete(mirror + LIST_PATH);
  await assert.rejects(checkerOf({ answers: split }).check(), refusal(4, "custody_list_unavailable"));
});
test("nothing is decided before a list was checked", () => {
  assert.throws(() => checkerOf().checker.deciding({}, () => assert.fail("it ran")), refusal(4, "no_evidence"));
});

// --- the root's updates ---

test("the root is updated at the first check, then after 12 hours, or when the clock has gone back", async () => {
  const state = checkerOf({ update: updated, packaged: () => assert.fail("the packaged root was used") });
  const at = async (now, updates) => {
    state.now = now;
    const key = await state.check();
    assert.equal(state.updates, updates, String(now - NOW));
    return key;
  };
  await at(NOW, 1);
  const key = await at(NOW + 43_199.9, 1);
  await at(NOW + 43_200, 2);
  assert.throws(() => decideThen(state.checker, key, () => NOW, () => 1), refusal(4, "sigstore_root_changed"));
  await at(NOW + 43_199, 3);
  await at(NOW + 43_199, 3);
});
test("an update that fails keeps the root in use and is tried again after 10 minutes", async () => {
  const state = checkerOf();
  const unsigned = table({ [primary + BUNDLE_PATH]: null, [mirror + BUNDLE_PATH]: pairAt(0, { issuer: "x" })[1] });
  const note = (text) => refusal(4, "custody_signature_invalid", text);
  const signed = state.answers;
  await state.check();
  assert.equal(state.updates, 1);
  state.now += 599;
  state.answers = unsigned;
  await assert.rejects(state.check(), note(/updated: the packaged Sigstore root may be outdated$/));
  assert.equal(state.updates, 1);
  state.now += 1;
  state.update = updated;
  await assert.rejects(state.check(), note(/could not be verified$/));
  assert.equal(state.updates, 2);
  state.now += 43_200;
  state.update = () => { throw new Error("no network"); };
  await assert.rejects(state.check(), note(/updated: the root in use may be outdated$/));
  state.answers = signed;
  const key = await state.check();
  assert.equal(state.updates, 3);
  // A failed update changes no root, so a key checked before it can be decided on.
  state.now += 600;
  await state.check();
  assert.equal(state.updates, 4);
  assert.equal(decideThen(state.checker, key, () => NOW, () => "made"), "made");
});
test("an update is counted from its end, and also when no root can be loaded", async () => {
  const state = checkerOf({ packaged: () => { throw new Error("no file"); } });
  state.update = () => { state.now += 100; throw new Error("no network"); };
  await assert.rejects(state.check(), refusal(4, "sigstore_root_unavailable"));
  state.now += 599;
  await assert.rejects(state.check(), refusal(4, "sigstore_root_unavailable"));
  assert.equal(state.updates, 1);
  state.now += 1;
  await assert.rejects(state.check(), refusal(4, "sigstore_root_unavailable"));
  assert.equal(state.updates, 2);
});
test("checks at the same time share one update and one history", async () => {
  let release;
  const state = checkerOf({ update: () => new Promise((resolve) => { release = () => resolve(updated()); }) });
  const checks = [state.check(), state.check(), state.check()];
  while (!release) await new Promise(setImmediate);
  release();
  const keys = await Promise.all(checks);
  assert.equal(state.updates, 1);
  for (const key of keys) assert.equal(decideThen(state.checker, key, () => NOW, () => "made"), "made");
});
test("an aborted check stops waiting, and the update goes on for the others", async () => {
  let release;
  const state = checkerOf({ update: () => new Promise((resolve) => { release = () => resolve(updated()); }) });
  const stop = new AbortController();
  const aborted = state.check(holder.answer(), stop.signal);
  const other = state.check();
  while (!release) await new Promise(setImmediate);
  const reason = { unit: "no Error" };
  stop.abort(reason);
  await assert.rejects(aborted, (error) => error === reason);
  release();
  assert.equal((await other).epoch.epochId, holder.epochId);
  await assert.rejects(state.check(holder.answer(), stop.signal), (error) => error === reason);
  assert.equal(state.updates, 1);
});

// --- a create that is given up while the check waits ---

const google = new URL(GCP_JWKS_URI).hostname;
for (const [what, held, count] of [
  ["Google's key set", (name) => name === google, 1],
  ["both hosts' lists and bundles", (name) => name !== google, 4],
]) {
  test(`an abort of a create that waits for ${what} closes its connections, and leaves nothing`, { timeout: 10_000 }, async (t) => {
    const { gateway, dir, file, create } = world(t);
    const stop = new AbortController();
    const reason = { unit: "no Error" };
    const raw = gateway.epoch.list();
    const files = {
      [new URL(GCP_JWKS_URI).pathname]: spell(gateway.epoch.keySet()), [LIST_PATH]: raw, [BUNDLE_PATH]: spell(authority.bundle(raw)),
    };
    const closed = [];
    let holds = false;
    let during;
    const names = [google, ...HOSTS.map((address) => new URL(address).hostname)];
    const { options } = await host(t, names, (response, { headers, socket, url: path }) => {
      if (!holds || !held(headers.host.split(":")[0])) {
        response.end(files[path]);
        return;
      }
      closed.push(new Promise((resolve) => { socket.once("close", resolve); }));
      if (closed.length < count) return;
      during = readdirSync(dir);
      stop.abort(reason);
    });
    const fetch = trustFetchWith(options);
    let signal;
    machine.checker = new ProductionSealingKeyChecker({
      fetch: (address, limit, given) => {
        assert.equal(given, signal, address);
        return fetch(address, limit, given);
      },
      sigstore: () => ({ ...standIn, packagedRoot: updated, updatedRoot: updated }),
      clock: () => NOW,
    });
    // One that nobody gives up, so that the Sigstore root is not due for an update in the next.
    await create({ jobFile: file("first.sealed.json") });
    const [before, asked] = [readdirSync(dir), gateway.seen.length];
    holds = true;
    ({ signal } = stop);
    await assert.rejects(create({ signal }), (error) => error === reason);
    await Promise.all(closed);
    assert.equal(closed.length, count);
    // The body's file had its temporary name while the check waited.
    assert.deepEqual([during.length, readdirSync(dir)], [before.length + 1, before]);
    assert.deepEqual(gateway.asked.slice(asked), ["GET /sealing-key"]);
  });
}
