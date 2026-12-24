// Sealed batches from the create to its outcome, against a stand-in gateway.
import assert from "node:assert/strict";
import { once } from "node:events";
import fs, {
  existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmdirSync, rmSync, statSync, symlinkSync, writeFileSync,
} from "node:fs";
import http from "node:http";
import { basename, join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { brotliCompressSync, deflateSync, gzipSync } from "node:zlib";
import { SealedFormatError, SealedJobFileError } from "../dist/internal/sealed-errors.js";
import { SUITE_X25519 } from "../dist/internal/sealed-formats.js";
import { generateX25519, x25519Public } from "../dist/internal/sealed-hpke.js";
import { signingPair } from "./support/sealed-evidence.js";
import { folderFails, meanwhile } from "./support/sealed-files.js";
import { caller, lost, orders, refusal, refuse, reply, unknownSeal, wire, world } from "./support/sealed-gateway.js";

const other = signingPair();
const createPath = "POST /api/beta/batches";
const keyPath = "GET /sealing-key";
const readPath = (id) => `GET /api/beta/batches/${id}`;
const uncertain = (reason, more, text) => refusal("SealedCreateUncertainError", reason, { outcome: "uncertain", ...more }, text);

test("a create writes the job file and the body before it sends them", async (t) => {
  const { gateway, dir, file, body, stored, create } = world(t);
  const files = [];
  gateway.onCreate = ({ body: sent }) => {
    assert.equal(readFileSync(body(), "latin1"), sent);
    assert.deepEqual([stored().state, stored().body], ["sealed", "orders.sealed.body"]);
    for (const name of readdirSync(dir)) files.push([name, statSync(`${dir}/${name}`).mode & 0o777]);
  };
  const job = await create();
  assert.deepEqual(files, [["orders.sealed.body", 0o600], ["orders.sealed.json", 0o600]]);
  const [opened] = gateway.jobs.values();
  assert.deepEqual(opened.requests.map((raw) => JSON.parse(raw)), orders);
  assert.deepEqual([job.id, job.jobFile, await job.state()], [opened.batchId, file(), "accepted"]);
  assert.deepEqual([job.suite, job.resultSuite], [opened.parsed.suite, opened.parsed.resultSuite]);
  assert.deepEqual(gateway.asked, [keyPath, createPath]);
  // Accepted: the receipt is kept, and the body is gone.
  assert.deepEqual(readdirSync(dir), ["orders.sealed.json"]);
  const { state, receipt, body: named, custom_ids: customIds } = stored();
  assert.deepEqual([state, receipt, named], ["accepted", gateway.seal(opened).receipt, undefined]);
  assert.deepEqual(customIds, ["first", "second", "third"]);
});

test("the result key's private half is in the job file and nowhere else", async (t) => {
  const { gateway, stored, create } = world(t);
  const job = await create();
  const seed = stored().result_key.private_seed;
  for (const { url, headers, body } of gateway.seen) {
    for (const text of [url, JSON.stringify([...headers]), body ?? ""]) assert.ok(!text.includes(seed));
  }
  for (const value of [job, gateway]) assert.ok(!JSON.stringify(Object.getOwnPropertyDescriptors(value)).includes(seed));
});

const mine = { workspaceId: "unit-workspace", headers: { "x-unit": "1", "x-api-key": "unit" } };

test("the sealing key is fetched without anything of the client's", async (t) => {
  const { gateway, create } = world(t, mine);
  await create();
  const [key] = gateway.seen;
  assert.equal(key.url, "https://gateway.test/sealing-key");
  assert.deepEqual([...key.headers.keys()].sort(), ["accept", "accept-encoding", "user-agent"]);
  assert.equal(key.headers.get("accept-encoding"), "identity");
  assert.equal(key.init.credentials, "omit");
});

test("no redirect is followed", async (t) => {
  const { gateway, create } = world(t);
  const job = await create();
  await job.refresh();
  assert.deepEqual(gateway.seen.map(({ init }) => init.redirect), ["manual", "manual", "manual"]);
});

test("a create carries the client's headers, and no other key beside its own", async (t) => {
  const { gateway, create } = world(t, mine);
  await create();
  const [, sent] = gateway.seen;
  assert.equal(sent.url, "https://gateway.test/api/beta/batches");
  for (const [name, value] of [
    ["authorization", `Bearer ${caller}`], ["x-trustedrouter-workspace", "unit-workspace"], ["x-unit", "1"],
    ["content-type", "application/json"], ["x-api-key", null],
  ]) assert.equal(sent.headers.get(name), value, name);
});

test("a create goes with the key that its owner was hashed from, whatever the default headers say", async (t) => {
  const { gateway, create } = world(t, { headers: { Authorization: "Bearer another" } });
  await create();
  assert.equal(gateway.seen[1].headers.get("authorization"), `Bearer ${caller}`);
});

test("a job file can be named by a file URL", async (t) => {
  const { create, file, client } = world(t);
  const job = await create({ jobFile: pathToFileURL(file()) });
  assert.equal(job.jobFile, file());
  assert.equal((await client.batches.open(pathToFileURL(file()))).id, job.id);
});

test("custom ids stay out of the job file when they are not to be kept", async (t) => {
  const { create, stored } = world(t);
  await create({ keepCustomIds: false });
  assert.equal(stored().custom_ids, undefined);
});

test("a Pool order's terms are bound to the batch", async (t) => {
  const { gateway, create } = world(t);
  const pool = { max_price: "0.5", finish_within: "24h" };
  const job = await create({ pool });
  assert.match(job.id, /^batch_pool_/);
  assert.deepEqual(JSON.parse(gateway.seen[1].body).pool, pool);
  const [{ parsed }] = gateway.jobs.values();
  assert.deepEqual(parsed.pool, { ...pool, on_deadline: "spot", min_privacy: "confidential" });
});

test("an answer 200 that hands the receipt on is an acceptance", async (t) => {
  const { gateway, create } = world(t);
  gateway.createAnswers.push((request) => {
    const job = gateway.open(request);
    return reply(200, { id: job.batchId, sealed: true, seal: gateway.seal(job) });
  });
  assert.equal(await (await create()).state(), "accepted");
});

// --- before anything is sent -----------------------------------------------------------

/** An answer whose body fails as the body of Node's own fetch does. */
const failingBody = (code, status = 200) => new Response(new ReadableStream({
  start(controller) { controller.enqueue(Buffer.from("{")); },
  pull(controller) { controller.error(new TypeError("terminated", { cause: Object.assign(new Error("unit"), { code }) })); },
}), { status });

const nothingMade = async (made, error) => {
  await assert.rejects(made.create(made.options), error);
  assert.deepEqual(readdirSync(made.dir), []);
  assert.ok(!made.gateway.asked.includes(createPath));
};

for (const [name, reason, answer, text] of [
  ["is answered 503", "sealing_key_unavailable", () => refuse(503, "unit"), /status 503; nothing was sealed$/],
  ["is answered by a redirect", "sealing_key_unavailable", () => new Response(null, { status: 307 }), /status 307;/],
  ["is not answered", "sealing_key_unavailable", lost, /no answer \(ECONNRESET\); nothing was sealed$/],
  ["ends in the middle", "sealing_key_unavailable", () => failingBody("UND_ERR_SOCKET"), /no answer \(UND_ERR_SOCKET\);/],
  ["is over 1 MiB", "invalid_envelope", () => new Response(Buffer.alloc(1024 * 1024 + 1, 32)), /1048576/],
  ["is not the evidence", "invalid_envelope", () => reply(200, {}), /^/],
  ["does not decode", "invalid_envelope", () => failingBody("Z_DATA_ERROR"), /the answer does not decode/],
]) {
  test(`without a sealing key nothing is sealed or left: the fetch ${name}`, async (t) => {
    const made = world(t);
    made.gateway.keyAnswers.push(answer);
    await nothingMade(made, refusal("SealingKeyError", reason, { step: 1 }, text));
    assert.deepEqual(made.gateway.asked, [keyPath]);
  });
}

test("over a real connection, a key answer that does not decode is told from one that is cut off", async (t) => {
  const made = world(t, { fetchImpl: undefined });
  const answer = Buffer.from(made.gateway.epoch.answer());
  const damaged = (packed) => { packed[packed.length >> 1] ^= 0xff; packed[0] ^= 0xff; return packed; };
  let respond;
  const server = http.createServer((request, response) => {
    assert.deepEqual([request.url, request.headers["accept-encoding"]], ["/sealing-key", "identity"]);
    respond(response);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => { server.closeAllConnections(); server.close(); });
  const client = made.clientOf({ baseUrl: `http://127.0.0.1:${server.address().port}/v1` });
  const packed = (coding, body) => (response) => { response.writeHead(200, { "content-encoding": coding }).end(body); };
  for (const [name, reason, given] of [
    ["gzip that is none", "invalid_envelope", packed("gzip", answer)],
    ["damaged gzip", "invalid_envelope", packed("gzip", damaged(gzipSync(answer)))],
    ["damaged deflate", "invalid_envelope", packed("deflate", damaged(deflateSync(answer)))],
    ["damaged Brotli", "invalid_envelope", packed("br", damaged(brotliCompressSync(answer)))],
    ["gzip that is cut short", "invalid_envelope", packed("gzip", gzipSync(answer).subarray(0, 40))],
    ["a coding that nobody knows", "invalid_envelope", packed("unit", gzipSync(answer))],
    ["a small body that unpacks to over 1 MiB", "invalid_envelope", packed("gzip", gzipSync(Buffer.alloc(1024 * 1024 + 1, 32)))],
    ["a connection that is cut off", "sealing_key_unavailable", (response) => {
      response.writeHead(200, { "content-length": answer.length });
      response.write(answer.subarray(0, 40), () => { response.destroy(); });
    }],
  ]) {
    respond = given;
    await assert.rejects(made.create({}, client), refusal("SealingKeyError", reason, { step: 1 }), name);
  }
  assert.deepEqual(readdirSync(made.dir), []);
});

test("no more of an answer to the key fetch is read than its limit needs", async (t) => {
  const made = world(t);
  let pulled = 0;
  let cancelled = false;
  made.gateway.keyAnswers.push(() => new Response(new ReadableStream({
    pull(controller) {
      if (++pulled === 64) controller.close();
      else controller.enqueue(new Uint8Array(256 * 1024));
    },
    cancel() { cancelled = true; },
  }, { highWaterMark: 0 })));
  await nothingMade(made, refusal("SealingKeyError", "invalid_envelope", { step: 1 }));
  assert.deepEqual([pulled, cancelled], [5, true]);
});

test("nothing of a refused key answer's body is read", async (t) => {
  const made = world(t);
  let cancelled = false;
  made.gateway.keyAnswers.push(() => new Response(new ReadableStream({
    pull() { assert.fail("read"); }, cancel() { cancelled = true; },
  }, { highWaterMark: 0 }), { status: 500 }));
  await nothingMade(made, refusal("SealingKeyError", "sealing_key_unavailable", { step: 1 }));
  assert.ok(cancelled);
});

test("a URL with user information is asked nothing", async (t) => {
  const made = world(t, { baseUrl: "https://unit:unit@gateway.test/v1" });
  await nothingMade(made, refusal("SealingKeyError", "sealing_key_unavailable", { step: 1 }, /a URL with user information/));
  assert.deepEqual(made.gateway.asked, []);
});

test("a check that cannot be made here refuses before anything is fetched", async (t) => {
  const made = world(t);
  const { machine } = await import("../dist/internal/sealed-engine.js");
  machine.checker = { ...machine.checker, ready: async () => { throw new Error("unit: missing"); } };
  await nothingMade(made, /unit: missing/);
  assert.deepEqual(made.gateway.asked, []);
});

test("when the evidence has gone stale at the decision, the key is checked once more", async (t) => {
  const { gateway, create, time } = world(t);
  const stale = () => {
    const answer = new Response(gateway.epoch.answer());
    time.unix += 3601; // the token's hour has gone by before the decision
    return answer;
  };
  const { machine } = await import("../dist/internal/sealed-engine.js");
  const { check } = machine.checker;
  machine.checker.check = (answer, _now, suites) => check(answer, 1801100000, suites);
  gateway.keyAnswers.push(stale, () => new Response(gateway.epoch.answer()), () => refuse(503, "unit"));
  gateway.epoch.now = 1801100000;
  await assert.rejects(create(), refusal("SealingKeyError", "token_expired", { step: 2 }));
  assert.deepEqual(gateway.asked, [keyPath, keyPath]);
});

test("a batch is sealed on the evidence of the second check, when the first went stale", async (t) => {
  const { gateway, create, stored } = world(t);
  const { machine } = await import("../dist/internal/sealed-engine.js");
  const { SealingKeyError } = await import("../dist/internal/sealed-errors.js");
  const { checker } = machine;
  let decisions = 0;
  machine.checker = { ...checker, deciding(key, held) {
    if (++decisions === 1) throw new SealingKeyError("unit", "custody_list_superseded", 4);
    return checker.deciding(key, held);
  } };
  const first = gateway.epoch;
  gateway.keyAnswers.push(() => {
    const answer = new Response(first.answer());
    gateway.renew(); // the next answer names another epoch
    return answer;
  });
  await create();
  assert.deepEqual([gateway.asked, decisions], [[keyPath, keyPath, createPath], 2]);
  assert.notEqual(gateway.epoch.epochId, first.epochId);
  assert.deepEqual([stored().epoch.id, stored().state], [gateway.epoch.epochId, "accepted"]);
});

test("an endless disagreement of two lists is not asked about again", async (t) => {
  const made = world(t);
  const { machine } = await import("../dist/internal/sealed-engine.js");
  const { SealingKeyError } = await import("../dist/internal/sealed-errors.js");
  machine.checker.deciding = () => { throw new SealingKeyError("unit", "custody_list_conflict", 4); };
  await nothingMade(made, refusal("SealingKeyError", "custody_list_conflict", { step: 4 }));
  assert.deepEqual(made.gateway.asked, [keyPath]);
});

for (const [name, requests, text, index = 0] of [
  ["none", [], /at least one request/, null],
  ["a request that is no object", ["x"], /must be an object/],
  ["a request without a custom_id", [{ body: {} }], /string custom_id and a body object/],
  ["a custom_id that is a number", [{ custom_id: 1, body: {} }], /string custom_id/],
  ["a body that is a list", [{ custom_id: "a", body: [] }], /a body object/],
  ["a second request without a body", [orders[0], { custom_id: "b" }], /a body object/, 1],
  ["a number that JSON cannot say", [{ custom_id: "a", body: { n: Infinity } }], /not JSON/],
  ["a big integer", [{ custom_id: "a", body: { n: 1n } }], /not JSON/],
  ["half of a surrogate pair", [{ custom_id: "a", body: { text: "\ud800" } }], /not JSON/],
  ["half of a surrogate pair in a name", [{ custom_id: "a", body: { "\udc00": 1 } }], /not JSON/],
  ["half of a surrogate pair in a custom_id", [{ custom_id: "\ud800", body: {} }], /not JSON/],
  ["another spelling of its own", [{ custom_id: "a", body: {}, toJSON: () => ({ custom_id: "b" }) }], /toJSON/],
]) {
  test(`requests that cannot be sealed: ${name}`, async (t) => {
    const made = world(t);
    made.options = { requests };
    await nothingMade(made, refusal("SealedFormatError", "invalid_request", { index }, text));
    assert.deepEqual(made.gateway.asked, []);
  });
}

test("a cycle is refused and nothing of the request is quoted", async (t) => {
  const made = world(t);
  const body = { private: "unit words" };
  body.body = body;
  made.options = { requests: [{ custom_id: "a", body }] };
  await nothingMade(made, (error) => {
    assert.equal(error.cause, undefined);
    assert.ok(!error.stack.includes("unit words"));
    return refusal("SealedFormatError", "invalid_request")(error);
  });
});

test("more than 50,000 requests are refused, and no more are taken", async (t) => {
  const made = world(t);
  let taken = 0;
  made.options = { requests: { *[Symbol.iterator]() {
    while (taken < 60_000) { taken++; yield { custom_id: "a", body: {} }; }
  } } };
  await nothingMade(made, refusal("SealedFormatError", "invalid_request", { index: null }, /more than 50000 requests/));
  assert.equal(taken, 50_001);
});

test("a body over 10 MiB is refused before the key is fetched, with the number that fits", async (t) => {
  const made = world(t);
  const large = { custom_id: "a", body: { text: "x".repeat(3 * 1024 * 1024) } };
  made.options = { requests: [large, large, large] };
  await nothingMade(made, refusal("SealedFormatError", "create_too_large", {}, /the first 2 of the 3 requests fit$/));
  assert.deepEqual(made.gateway.asked, []);
});

for (const [name, options, reason] of [
  ["an endpoint with a quote", { endpoint: 'a"' }, "invalid_value"], ["an empty model", { model: "" }, "invalid_value"],
  ["a pool with another term", { pool: { max_price: "1", finish_within: "1h", note: "x" } }, "invalid_fields"],
]) {
  test(`a new batch is refused for ${name}`, async (t) => {
    const made = world(t);
    made.options = options;
    await nothingMade(made, refusal("SealedFormatError", reason));
    assert.deepEqual(made.gateway.asked, []);
  });
}

for (const [name, apiKey, reason] of [
  ["no API key", null, "api_key_missing"], ["an empty API key", "", "api_key_missing"],
  ["an API key with a space", "unit caller", "api_key_invalid"],
  ["an API key outside ASCII", "unit-\u00e9", "api_key_invalid"],
]) {
  test(`a batch has no owner with ${name}`, async (t) => {
    const made = world(t, { apiKey });
    await nothingMade(made, refusal("SealedFormatError", reason));
    assert.deepEqual(made.gateway.asked, []);
  });
}

test("a file that exists is never written over", async (t) => {
  const { gateway, create, file, body } = world(t);
  for (const name of [file(), body()]) {
    writeFileSync(name, "mine");
    await assert.rejects(create(), refusal("SealedJobFileError", "job_file_exists", { path: name }));
    assert.equal(readFileSync(name, "utf8"), "mine");
    rmSync(name);
  }
  assert.deepEqual(gateway.asked, []);
});

test("a file that appears while the key is checked is not written over", async (t) => {
  const { gateway, dir, create, file, body } = world(t);
  gateway.keyAnswers.push(() => {
    writeFileSync(file(), "mine");
    return new Response(gateway.epoch.answer());
  });
  await assert.rejects(create(), refusal("SealedJobFileError", "job_file_exists"));
  assert.equal(readFileSync(file(), "utf8"), "mine");
  assert.deepEqual(readdirSync(dir), ["orders.sealed.json"], "the body went with it");
  rmSync(file());
  gateway.keyAnswers.push(() => {
    writeFileSync(body(), "mine");
    return new Response(gateway.epoch.answer());
  });
  await assert.rejects(create(), refusal("SealedJobFileError", "job_file_exists"));
  assert.deepEqual([readdirSync(dir), readFileSync(body(), "utf8")], [["orders.sealed.body"], "mine"]);
  assert.ok(!gateway.asked.includes(createPath));
});

// --- where the files are, and what a system cannot do with them -------------------------

test("a path that goes through a link and `..` names the same folder for both files", async (t) => {
  const { gateway, create, client, dir, stored } = world(t);
  mkdirSync(join(dir, "data/child"), { recursive: true });
  symlinkSync("data/child", join(dir, "current"));
  const given = `${dir}/current/../j.json`; // in data, for the system
  gateway.createAnswers.push((request) => { gateway.open(request); return lost(); }, lost, lost);
  await assert.rejects(create({ jobFile: given, timeout: 0 }), uncertain("no_answer", { jobFile: given }));
  assert.deepEqual([readdirSync(dir), readdirSync(join(dir, "data"))], [["current", "data"], ["child", "j.body", "j.json"]]);
  // The stored body is found again by the same path, and by the one that the system has.
  for (const jobFile of [given, join(dir, "data/j.json")]) {
    await assert.rejects(client.batches.create({ jobFile, timeout: 0 }), uncertain("no_answer", { jobFile }));
    assert.equal(gateway.seen.at(-1).body, gateway.seen[1].body);
  }
  assert.equal(gateway.seen.length, 4);
  const job = await client.batches.open(given);
  assert.deepEqual([job.jobFile, await job.state()], [given, "sealed"]);
  assert.equal((await job.refresh()).state, "accepted");
  assert.deepEqual([stored("data/j.json").state, readdirSync(join(dir, "data"))], ["accepted", ["child", "j.json"]]);
});

test("a job stays in the folder that it was made in, wherever a link or the process goes", async (t) => {
  const { create, client, dir } = world(t);
  for (const name of ["first", "second"]) mkdirSync(join(dir, name));
  const link = join(dir, "current");
  symlinkSync("first", link);
  const job = await create({ jobFile: join(link, "j.json") });
  rmSync(link);
  symlinkSync("second", link);
  assert.equal((await job.refresh()).state, "accepted");
  const here = process.cwd();
  process.chdir(join(dir, "first"));
  let beside;
  try {
    beside = await client.batches.open("j.json");
  } finally {
    process.chdir(here);
  }
  assert.deepEqual([beside.jobFile, await beside.state()], ["j.json", "accepted"]);
});

/** The error for an empty file. It promises nothing: whether the batch was sent, and the files can go, hangs on an "if". */
const isEmpty = (path, name = basename(path)) => (error) => {
  const [said, ...rest] = error.message.split(/(?<=\.) /);
  assert.equal(said, `${name} is empty, and nothing in it says why.`);
  assert.deepEqual(rest.map((sentence) => sentence.split(" ", 5).join(" ")), ["If a new batch was", "If the file may ever"]);
  return refusal("SealedJobFileError", "job_file_empty", { path })(error);
};
test("a relative path starts in the folder that the process is in at the call, wherever it goes after that", async (t) => {
  const { gateway, create, client, dir } = world(t);
  const [first, second] = [join(dir, "first"), join(dir, "second")];
  for (const name of [join(first, "data/child"), second]) mkdirSync(name, { recursive: true });
  symlinkSync("data/child", join(first, "current"));
  const here = process.cwd();
  /** Make the call in the first folder, and be in the second as soon as it has given its promise. */
  const called = (call) => {
    process.chdir(first);
    const made = call();
    process.chdir(second);
    return made;
  };
  try {
    gateway.createAnswers.push((request) => { gateway.open(request); return lost(); });
    await assert.rejects(called(() => create({ jobFile: "old.json", timeout: 0 })), uncertain("no_answer", { jobFile: "old.json" }));
    assert.deepEqual(readdirSync(first), ["current", "data", "old.body", "old.json"]);
    assert.equal(await (await called(() => client.batches.open("old.json"))).state(), "sealed");
    const job = await called(() => create({ jobFile: "new.json", replaces: "old.json" }));
    assert.equal(job.jobFile, "new.json"); // as it was given
    assert.equal(await (await called(() => client.batches.create({ jobFile: "old.json" }))).state(), "accepted");
    await called(() => create({ jobFile: "current/../linked.json" })); // in data, for the system
    const url = pathToFileURL(join(first, "url.json"));
    await called(() => {
      const made = create({ jobFile: url });
      url.href = pathToFileURL(join(second, "url.json")).href;
      return made;
    });
  } finally {
    process.chdir(here);
  }
  assert.deepEqual([first, join(first, "data"), second].map((name) => readdirSync(name)),
    [["current", "data", "new.json", "old.json", "url.json"], ["child", "linked.json"], []]);
});

test("a relative path has the system's error when the folder of the call is gone, and is not sought in a later one", async (t) => {
  const { gateway, create, client, dir } = world(t);
  const [gone, later] = [join(dir, "gone"), join(dir, "later")];
  mkdirSync(later);
  gateway.createAnswers.push((request) => { gateway.open(request); return lost(); });
  await assert.rejects(create({ jobFile: join(later, "old.json"), timeout: 0 }), uncertain("no_answer", { jobFile: join(later, "old.json") }));
  const now = () => [gateway.asked.length, ...readdirSync(later).map((name) => [name, readFileSync(join(later, name), "utf8")])];
  const before = now();
  const here = process.cwd();
  /** Make the call in a folder that has just been removed, and be in a later one as soon as it has given its promise. */
  const called = (call) => {
    mkdirSync(gone);
    process.chdir(gone);
    rmdirSync(gone);
    const made = call();
    process.chdir(later);
    return made;
  };
  try {
    for (const call of [
      () => create({ jobFile: "new.json" }), () => client.batches.create({ jobFile: "old.json" }), () => client.batches.open("old.json"),
      () => create({ jobFile: join(later, "new.json"), replaces: "old.json" }),
      () => create({ jobFile: join(later, "none", "new.json"), replaces: "old.json" }), // before the look at a folder that is not there
    ]) await assert.rejects(called(call), { name: "Error", code: "ENOENT", syscall: "uv_cwd" });
    assert.deepEqual(now(), before);
    // A path that starts in no folder does not need this one.
    const [old, again] = [join(later, "old.json"), join(later, "new.json")];
    assert.equal(await (await called(() => client.batches.open(old))).state(), "sealed");
    assert.equal((await called(() => create({ jobFile: pathToFileURL(again), replaces: old }))).jobFile, again);
    assert.equal(await (await called(() => client.batches.create({ jobFile: pathToFileURL(old) }))).state(), "accepted");
  } finally {
    process.chdir(here);
  }
});

test("a path that ends with a separator or a dot names a folder, and no job file", async (t) => {
  const { gateway, create, client, dir, file } = world(t);
  await create();
  const refused = (path) => refusal("SealedJobFileError", "job_file_invalid", { path }, /so it names a folder$/);
  for (const end of ["/", "/.", "/.."]) {
    const [free, taken] = [file("q.json") + end, file() + end];
    for (const [call, path] of [
      [() => create({ jobFile: free }), free], [() => client.batches.create({ jobFile: taken }), taken],
      [() => client.batches.open(taken), taken], [() => create({ jobFile: file("q.json"), replaces: taken }), taken],
    ]) await assert.rejects(call, refused(path), path);
  }
  await assert.rejects(client.batches.open(pathToFileURL(`${file()}/`)), refused(`${file()}/`));
  assert.deepEqual([readdirSync(dir), gateway.asked.length], [["orders.sealed.json"], 2]);
});

const noLinks = (t) => t.mock.method(fs, "linkSync", () => { throw Object.assign(new Error("unit"), { code: "ENOTSUP" }); });

test("where there are no hard links, what an ended create left is empty, and nothing of it was sent", async (t) => {
  const { gateway, create, client, dir, file, body } = world(t);
  noLinks(t);
  // What is there when a file is about to take its name: a process can end here.
  const sizes = () => readdirSync(dir).filter((name) => !name.endsWith(".tmp"))
    .map((name) => [name, statSync(join(dir, name)).size > 0]);
  const steps = [];
  const { renameSync: rename } = fs;
  const renames = t.mock.method(fs, "renameSync", (from, to) => {
    steps.push([sizes(), gateway.asked]);
    rename(from, to);
  });
  await create();
  assert.deepEqual(steps.slice(0, 2), [
    [[["orders.sealed.body", false]], [keyPath]],
    [[["orders.sealed.body", true], ["orders.sealed.json", false]], [keyPath]],
  ]);
  renames.mock.restore();
  rmSync(file());
  gateway.seen.length = 0;

  // Of an empty body alone only a new batch knows, since a job is found by its job file.
  const [fresh, ...stored] = [
    () => create(), () => client.batches.create({ jobFile: file() }), () => client.batches.open(file()),
    () => create({ jobFile: file("second.json"), replaces: file() }),
  ];
  writeFileSync(body(), "");
  await assert.rejects(fresh, isEmpty(file(), "orders.sealed.body"));
  for (const call of stored) await assert.rejects(call, refusal("SealedJobFileError", "job_file_missing", { path: file() }));
  // An empty job file is the same to all, with a body beside it and without one.
  writeFileSync(file(), "");
  writeFileSync(body(), "{}");
  for (const call of [fresh, ...stored]) await assert.rejects(call, isEmpty(file()));
  rmSync(body());
  for (const call of [fresh, ...stored]) await assert.rejects(call, isEmpty(file()));
  assert.deepEqual([gateway.asked, readdirSync(dir)], [[], ["orders.sealed.json"]]);
  // Here a create did leave it, so the name can go, and is free again.
  rmSync(file());
  assert.equal(await (await create()).state(), "accepted");
});

test("an empty file that may have held a job is not said to be of a batch that was never sent, and nothing is touched", async (t) => {
  const { gateway, again, clientOf, dir, file } = await uncertainJob(t);
  // The gateway stored this batch. Something else then cut its job file short.
  writeFileSync(file(), "");
  assert.equal(gateway.jobs.size, 1);
  for (const call of [() => clientOf().batches.open(file()), again]) await assert.rejects(call, isEmpty(file()));
  // An empty file of someone else's beside a working job that has the name of its body.
  const job = await clientOf().batches.create({ ...wire, requests: orders, jobFile: file("old.body") });
  writeFileSync(file("old.json"), "");
  const contents = () => readdirSync(dir).map((name) => [name, readFileSync(join(dir, name), "latin1")]);
  const before = contents();
  assert.deepEqual(before.map(([name]) => name), ["old.body", "old.json", "orders.sealed.body", "orders.sealed.json"]);
  await assert.rejects(clientOf().batches.open(file("old.json")), isEmpty(file("old.json")));
  assert.deepEqual(contents(), before);
  assert.equal((await job.refresh()).state, "accepted");
});

for (const [name, second] of [["the body", false], ["the job file", true]]) {
  test(`when ${name} has its name and the folder cannot be synced, the batch is not sent and the job stays`, async (t) => {
    const { gateway, create, client, dir, file, stored } = world(t);
    const failing = folderFails(t, "EIO", () => existsSync(file()) === second);
    await assert.rejects(create(), refusal("SealedCreateError", "folder_not_synced",
      { outcome: "stopped", jobFile: file(), statusCode: null }, /could not be synced \(EIO\).* The batch was not sent\. .*create\(\{ jobFile \}\) sends/));
    assert.deepEqual([gateway.asked, readdirSync(dir), stored().state], [[keyPath], ["orders.sealed.body", "orders.sealed.json"], "sealed"]);
    failing.mock.restore();
    assert.equal(await (await client.batches.create({ jobFile: file() })).state(), "accepted");
    assert.deepEqual(gateway.asked, [keyPath, createPath]);
  });
}

test("a stored body is sent again only once its folder is synced", async (t) => {
  const { gateway, again, file } = await uncertainJob(t);
  const failing = folderFails(t, "ENOSPC");
  await assert.rejects(again(), refusal("SealedCreateError", "folder_not_synced", { outcome: "stopped", jobFile: file() },
    /\(ENOSPC\).* This call sent nothing\./));
  assert.equal(gateway.asked.length, 2);
  failing.mock.restore();
  assert.equal(await (await again()).state(), "accepted");
});

test("a create goes on where the system cannot sync a folder, and once an answer has come", async (t) => {
  const first = world(t);
  const missing = folderFails(t, "EINVAL");
  assert.equal(await (await first.create()).state(), "accepted");
  missing.mock.restore();
  const second = world(t);
  second.gateway.onCreate = () => { folderFails(t, "EIO"); };
  assert.equal(await (await second.create()).state(), "accepted");
  assert.deepEqual(readdirSync(second.dir), ["orders.sealed.json"]);
});

for (const [name, reason, change] of [
  ["the body is gone", "body_missing", ({ body }) => { rmSync(body()); }],
  ["other bytes are in the body's place", "body_mismatch", ({ body }) => { writeFileSync(body(), "{}"); }],
  ["another file has the body's bytes and its name", "body_changed", ({ body }) => {
    writeFileSync(`${body()}.other`, readFileSync(body()));
    renameSync(`${body()}.other`, body());
  }],
  ["the job file holds something else", "job_file_changed", ({ file }) => { writeFileSync(file(), "{}"); }],
]) {
  test(`nothing is sent when, after the files were written, ${name}`, async (t) => {
    const made = world(t);
    const { linkSync } = fs;
    let links = 0;
    t.mock.method(fs, "linkSync", (from, to) => {
      linkSync(from, to);
      // The body gets its name first, and then the job file.
      if (++links === 2) change(made);
    });
    await assert.rejects(made.create(), refusal("SealedJobFileError", reason));
    assert.deepEqual([links, made.gateway.asked], [2, [keyPath]]);
  });
}

test("what does not go together is refused by name", async (t) => {
  const { client, file, create } = world(t);
  const { batches } = client;
  await assert.rejects(batches.create({ jobFile: file(), ...wire }), /needs endpoint, model and requests/);
  await assert.rejects(batches.create({ jobFile: file(), pool: {}, keepCustomIds: false, replaces: "x" }),
    /^TypeError: pool, keepCustomIds, replaces only go with a new batch/);
  await assert.rejects(create({ timeout: -1 }), /^TypeError: timeout must be/);
  await assert.rejects(create({ timeout: "1" }), /^TypeError: timeout must be/);
  await assert.rejects(create({ jobFile: "" }), /^TypeError: a job file is named by/);
});

// --- a create whose outcome is not known -------------------------------------------------

const uncertainAnswers = [
  ["no answer", lost, "no_answer", null, /no answer \(ECONNRESET\)/],
  ["a 500", () => refuse(500, "unit"), "unknown_code", 500, /500 with a code that this library does not name/],
  ["a 502 without a body", () => new Response(null, { status: 502 }), "502", 502, /last answer was 502, and/],
  ["a 503 with a code", () => refuse(503, "sealing_key_unavailable"), "sealing_key_unavailable", 503, /503 sealing_key_unavailable/],
  ["a 429", () => refuse(429, "bad_request"), "bad_request", 429, /429 bad_request/],
  ["a 409 of an instance without the key", () => refuse(409, "sealing_key_unknown"), "sealing_key_unknown", 409, /409/],
  ["a 409 without a code", () => reply(409, {}), "conflict", 409, /last answer was 409, and/],
  ["a 409 that is too long to be read", () => refuse(409, "batch_id_conflict", { more: { note: "x".repeat(4096) } }),
    "conflict", 409, /409/],
  ["a receipt of another key", (request, gateway) => {
    const job = gateway.open(request);
    return reply(202, gateway.batch(job, { seal: gateway.seal(job, other) }));
  }, "receipt_unverified", 202, /a 202 without a receipt that verifies \(receipt_signature\)/],
  ["a 200 without a receipt", (request, gateway) => reply(200, gateway.batch(gateway.open(request))),
    "receipt_unverified", 200, /a 200 without a receipt that verifies/],
  ["a refusal of another key", (request, gateway) => gateway.refusal(request, { by: other }),
    "refusal_unverified", 409, /without a refusal that verifies \(refusal_signature\)/],
  ["a refusal without a signature", () => refuse(409, "sealing_key_expired"), "refusal_unverified", 409, /without a refusal/],
];

for (const [name, answer, reason, statusCode, text] of uncertainAnswers) {
  test(`after ${name} the same bytes are sent again`, async (t) => {
    const { gateway, create, time } = world(t);
    gateway.createAnswers.push((request) => answer(request, gateway));
    const job = await create();
    assert.equal(await job.state(), "accepted");
    assert.deepEqual(gateway.asked, [keyPath, createPath, createPath]);
    assert.equal(gateway.seen[1].body, gateway.seen[2].body);
    assert.deepEqual(time.pauses, [1000]);
  });

  test(`a create that ends with ${name} may exist, and both files stay`, async (t) => {
    const { gateway, create, file, body, stored } = world(t);
    gateway.createAnswers.push((request) => answer(request, gateway));
    await assert.rejects(create({ timeout: 0 }), uncertain(reason, { jobFile: file(), statusCode }, text));
    assert.equal(stored().state, "sealed");
    assert.ok(existsSync(body()));
    assert.deepEqual(gateway.asked, [keyPath, createPath]);
  });
}

test("an uncertain create says that the batch may exist and what can be done", async (t) => {
  const { gateway, create } = world(t);
  gateway.createAnswers.push(lost);
  await assert.rejects(create({ timeout: 0 }), uncertain("no_answer", {},
    /The batch may exist and may be running\..* `replaces` \(then a second batch may run and be charged beside the first\)\.$/));
});

test("a pause doubles up to 30 seconds, and none is made that would end after the time allowed", async (t) => {
  const { gateway, create, time } = world(t);
  gateway.createAnswers.push(...Array.from({ length: 20 }, () => lost));
  await assert.rejects(create({ timeout: 100_000 }), uncertain("no_answer"));
  assert.deepEqual(time.pauses, [1000, 2000, 4000, 8000, 16_000, 30_000, 30_000]);
  assert.equal(gateway.asked.length, 1 + 8);
});

test("a create goes on for 300 seconds unless a time is given", async (t) => {
  const { gateway, create, time } = world(t);
  gateway.createAnswers.push(...Array.from({ length: 40 }, () => lost));
  await assert.rejects(create(), uncertain("no_answer"));
  assert.ok(time.now <= 300_000 && time.now > 270_000, String(time.now));
});

test("a pause that ends late makes no further attempt", async (t) => {
  const { gateway, create, time } = world(t);
  time.late = 60_000;
  gateway.createAnswers.push(lost);
  await assert.rejects(create({ timeout: 30_000 }), uncertain("no_answer"));
  assert.deepEqual([gateway.asked.length, time.pauses], [2, [1000]]);
});

for (const [hint, pause] of [["7", 7000], ["0", 1000]]) {
  test(`Retry-After: ${hint} is a floor under the pause`, async (t) => {
    for (const status of [429, 500, 503]) {
      const { gateway, create, time } = world(t);
      gateway.createAnswers.push(() => refuse(status, "unit", { headers: { "retry-after": hint } }));
      await create();
      assert.deepEqual(time.pauses, [pause], String(status));
    }
  });
}

for (const [name, answer] of [
  ["a 409", (headers) => refuse(409, "sealing_key_unknown", { headers })],
  ["a 202 without a receipt", (headers, request, gateway) => reply(202, gateway.batch(gateway.open(request)), headers)],
]) {
  test(`Retry-After on ${name} moves nothing: only a 429 and a 5xx say when to ask again`, async (t) => {
    const { gateway, create, time } = world(t);
    gateway.createAnswers.push((request) => answer({ "retry-after": "5" }, request, gateway));
    assert.equal(await (await create({ timeout: 3000 })).state(), "accepted");
    assert.deepEqual(time.pauses, [1000]);
  });
}

test("the time of a create counts from its first send", async (t) => {
  const { gateway, create, time } = world(t);
  gateway.keyAnswers.push(() => {
    time.now += 500_000;
    return new Response(gateway.epoch.answer());
  });
  gateway.createAnswers.push(lost);
  await create({ timeout: 1000 });
  assert.equal(gateway.asked.length, 3);
});

test("an answer lost after the batch was stored is settled by the same bytes", async (t) => {
  const { gateway, create } = world(t);
  gateway.createAnswers.push((request) => {
    gateway.open(request);
    return lost();
  });
  await create();
  assert.equal(gateway.jobs.size, 1);
});

test("a body that ends early is no answer", async (t) => {
  const { gateway, create } = world(t);
  gateway.createAnswers.push((request) => {
    gateway.accept(request);
    return new Response(new ReadableStream({
      start(controller) { controller.enqueue(Buffer.from('{"id":')); },
      pull(controller) { controller.error(new TypeError("terminated", { cause: { code: "UND_ERR_SOCKET" } })); },
    }), { status: 202 });
  });
  await assert.rejects(create({ timeout: 0 }), uncertain("no_answer", { statusCode: null }, /no answer \(UND_ERR_SOCKET\)/));
});

test("a failure is named by its kind, and nothing of it is quoted", async (t) => {
  for (const [thrown, name] of [
    [new Error("unit words"), "Error"], [Object.assign(new Error("unit words"), { name: "unit words" }), "Error"],
    [new DOMException("unit words", "TimeoutError"), "TimeoutError"], ["unit words", "Error"],
    [Object.assign(new Error("unit words"), { code: "unit words" }), "Error"],
  ]) {
    const { gateway, create } = world(t);
    gateway.createAnswers.push(() => { throw thrown; });
    await assert.rejects(create({ timeout: 0 }), (error) => {
      assert.ok(!error.stack.includes("unit words"));
      assert.equal(error.cause, undefined);
      return uncertain("no_answer", {}, new RegExp(`no answer \\(${name}\\)`))(error);
    });
  }
});

test("a call that is given up ends with the signal's reason, and the files stay", async (t) => {
  for (const timeout of [undefined, 0]) { // with time for another attempt, and without
    const { gateway, create, stored, body } = world(t);
    const stop = new AbortController();
    gateway.createAnswers.push(({ init }) => {
      assert.equal(init.signal, stop.signal);
      stop.abort(new Error("unit: enough"));
      return lost();
    });
    await assert.rejects(create({ signal: stop.signal, timeout }), /unit: enough/);
    assert.deepEqual([stored().state, existsSync(body())], ["sealed", true]);
  }
});

/** Three requests that can be taken once, and how many of them were. */
function oneUse() {
  const made = { taken: 0 };
  made.requests = (function* () { for (const order of orders) { made.taken++; yield order; } })();
  return made;
}

test("a call whose signal has fired gets its reason before anything of its own is used", async (t) => {
  const { gateway, dir, file, create, client } = world(t);
  const reason = { unit: "no Error" };
  const signal = AbortSignal.abort(reason);
  const isReason = (error) => error === reason;
  const once = oneUse();
  await assert.rejects(create({ requests: once.requests, signal }), isReason);
  assert.deepEqual([once.taken, readdirSync(dir), gateway.asked], [0, [], []]);
  const job = await create({ requests: once.requests }); // which can still be sealed
  assert.equal(once.taken, 3);
  for (const call of [() => create({ signal }), () => client.batches.create({ jobFile: file(), signal })]) {
    await assert.rejects(call, isReason); // the name is taken, by a job that is accepted
  }
  rmSync(file());
  for (const call of [
    () => job.refresh({ signal }), () => job.wait({ timeout: 0, signal }), () => job.results({ signal }).next(),
  ]) await assert.rejects(call, isReason);
  assert.equal(gateway.asked.length, 2);
});

test("an abort right after the call counts before the files at the name do", async (t) => {
  const { gateway, file, create, client } = world(t);
  await create();
  for (const call of [(signal) => create({ signal }), (signal) => client.batches.create({ jobFile: file(), signal })]) {
    const stop = new AbortController();
    const reason = new Error("unit: enough");
    const made = call(stop.signal);
    stop.abort(reason);
    await assert.rejects(made, (error) => error === reason);
  }
  assert.equal(gateway.asked.length, 2);
});

test("an abort while the check's packages are looked for leaves the requests untouched", async (t) => {
  const { gateway, dir, create } = world(t);
  const stop = new AbortController();
  const reason = new Error("unit: enough");
  const { machine } = await import("../dist/internal/sealed-engine.js");
  machine.checker = { ...machine.checker, ready: async () => { stop.abort(reason); } };
  const once = oneUse();
  await assert.rejects(create({ requests: once.requests, signal: stop.signal }), (error) => error === reason);
  assert.deepEqual([once.taken, readdirSync(dir), gateway.asked], [0, [], []]);
});

test("an abort while the headers are built sends nothing", async (t) => {
  const stop = new AbortController();
  const reason = new Error("unit: enough");
  const headers = { get "x-unit"() { stop.abort(reason); return "1"; } };
  const { gateway, create, stored, body } = world(t, { headers });
  await assert.rejects(create({ signal: stop.signal }), (error) => error === reason);
  assert.deepEqual([gateway.asked, stored().state, existsSync(body())], [[keyPath], "sealed", true]);
});

for (const [name, at, status] of [["the sealing key", "keyAnswers", 200], ["a create", "createAnswers", 202]]) {
  test(`an abort ends the wait for an answer to ${name}, though the fetch does not listen to it`, async (t) => {
    const { gateway, create } = world(t);
    const stop = new AbortController();
    const reason = { unit: "no Error" };
    let answer;
    gateway[at].push(() => {
      stop.abort(reason);
      return new Promise((resolve) => { answer = resolve; });
    });
    await assert.rejects(create({ signal: stop.signal }), (error) => error === reason);
    let cancelled = false;
    answer(new Response(new ReadableStream({ cancel() { cancelled = true; } }), { status }));
    await new Promise(setImmediate);
    assert.ok(cancelled, "the late answer is let go of");
  });

  test(`an abort ends the reading of an answer to ${name}, though its stream stays open`, async (t) => {
    const { gateway, create } = world(t);
    const stop = new AbortController();
    const reason = new Error("unit: enough");
    let cancelled = false;
    gateway[at].push(() => new Response(new ReadableStream({
      start(controller) { controller.enqueue(Buffer.from("{")); },
      pull() {
        stop.abort(reason);
        return new Promise(() => {});
      },
      cancel() { cancelled = true; },
    }), { status }));
    await assert.rejects(create({ signal: stop.signal }), (error) => error === reason);
    assert.ok(cancelled);
  });
}

test("a stream that does not end when it is cancelled holds nothing up", async (t) => {
  const { gateway, create } = world(t);
  const open = (status) => new Response(new ReadableStream({ cancel: () => new Promise(() => {}) }), { status });
  gateway.keyAnswers.push(() => open(503));
  await assert.rejects(create(), refusal("SealingKeyError", "sealing_key_unavailable", { step: 1 }));
  const large = new ReadableStream({
    pull(controller) { controller.enqueue(new Uint8Array(1024 * 1024 + 1)); }, cancel: () => new Promise(() => {}),
  });
  gateway.keyAnswers.push(() => new Response(large));
  await assert.rejects(create(), refusal("SealingKeyError", "invalid_envelope", { step: 1 }));
});

// --- a create that is refused -----------------------------------------------------------------

test("a signed refusal ends the create when nothing signed is found by the id", async (t) => {
  const { gateway, create, file, body, stored, client } = world(t);
  gateway.createAnswers.push((request) => gateway.refusal(request));
  gateway.readAnswers.push(() => refuse(404, "not_found"));
  await assert.rejects(create(), refusal("SealedCreateRefusedError", "sealing_key_expired",
    { outcome: "refused", refusalReason: "seal_window_closed", jobFile: file(), statusCode: 409 },
    /refused the batch, under its signature \(seal_window_closed\).*may exist all the same/));
  const [id] = gateway.jobs.keys();
  assert.deepEqual(gateway.asked, [keyPath, createPath, readPath(id)]);
  const { state, refusal: kept, receipt } = stored();
  assert.deepEqual([state, typeof kept, receipt, existsSync(body())], ["refused", "string", undefined, true]);
  assert.equal(await (await client.batches.open(file())).state(), "refused");
});

for (const [name, answer] of [
  ["a receipt", (gateway, job) => gateway.running(job)],
  ["a signed summary", (gateway, job) => gateway.batch(job, { final: gateway.summaryOf(job) })],
  ["one signed answer", (gateway, job) => gateway.batch(job, { results: [{}, gateway.answerOf(job, 1)] })],
]) {
  test(`after a signed refusal, ${name} found by the id is an acceptance`, async (t) => {
    const { gateway, create, stored, body } = world(t);
    gateway.createAnswers.push((request) => gateway.refusal(request));
    gateway.readAnswers.push((request) => reply(200, answer(gateway, gateway.jobFor(request))));
    assert.equal(await (await create()).state(), "accepted");
    assert.deepEqual([stored().refusal, existsSync(body())], [undefined, false]);
  });
}

for (const [name, answer] of [
  ["signed by another key", (gateway, job) => gateway.batch(job, {
    seal: gateway.seal(job, other), final: gateway.summaryOf(job, { by: other }),
    results: [gateway.answerOf(job, 0, { by: other })],
  })],
  ["that does not say that it is sealed", (gateway, job) => ({
    ...gateway.finished(job), seal: gateway.seal(job), sealed: false,
  })],
  ["of another batch", (gateway, job) => ({ ...gateway.running(job), id: "batch_" + "0".repeat(32) })],
  ["that is no object", () => []],
]) {
  test(`after a signed refusal, a read ${name} proves nothing`, async (t) => {
    const { gateway, create } = world(t);
    gateway.createAnswers.push((request) => gateway.refusal(request));
    gateway.readAnswers.push((request) => reply(200, answer(gateway, gateway.jobFor(request))));
    await assert.rejects(create(), refusal("SealedCreateRefusedError", "sealing_key_expired"));
  });
}

const detail = '{"index":1,"rule":"unit_rule","message":"messages must not be empty"}';

test("a request that is not valid is named by the detail that the gateway sealed", async (t) => {
  const { gateway, create, file, stored, body } = world(t);
  gateway.createAnswers.push((request) => gateway.detail(request, detail));
  await assert.rejects(create(), refusal("SealedRequestRejectedError", "sealed_request_rejected", {
    outcome: "rejected", index: 1, rule: "unit_rule", detailMessage: "messages must not be empty", jobFile: file(), statusCode: 400,
  }, /^request 1 is not valid \(unit_rule\): messages must not be empty$/));
  assert.deepEqual([stored().state, existsSync(body())], ["sealed", true]);
});

test("an abort ends the wait for a result key that is kept elsewhere, with any reason", async (t) => {
  for (const reason of [new Error("unit: enough"), new SealedFormatError("unit"), new SealedJobFileError("unit", "unit")]) {
    const { gateway, create, stored } = world(t);
    const stop = new AbortController();
    const resultKey = {
      suite: SUITE_X25519, publicKey: x25519Public(generateX25519()), name: "unit",
      decapsulate: () => {
        stop.abort(reason);
        return new Promise(() => {});
      },
    };
    gateway.createAnswers.push((request) => gateway.detail(request, detail));
    await assert.rejects(create({ resultKey, signal: stop.signal }), (error) => error === reason);
    assert.equal(stored().state, "sealed");
  }
});

for (const [name, answer, why] of [
  ["signed by another key", (request, gateway) => gateway.detail(request, detail, { by: other }), "detail_signature"],
  ["that does not open", (request, gateway) => gateway.detail(request, "{}"), "."],
  ["that is not there", () => refuse(400, "sealed_request_rejected"), "."],
]) {
  test(`a detail ${name} is not shown`, async (t) => {
    const { gateway, create } = world(t);
    gateway.createAnswers.push((request) => answer(request, gateway));
    await assert.rejects(create(), refusal("SealedCreateError", "detail_unverified", { outcome: "unchecked", statusCode: 400 },
      new RegExp(`its answer could not be checked \\(${why}`)));
  });
}

const helps = /sending the same body again now would not help.*create\(\{ jobFile \}\) sends the same bytes again\. The answer is not signed/;
const lostForGood = /sending the same body again would not help/;
for (const [status, code, outcome, text, reason = code] of [
  [400, "sealed_request_invalid", "stopped", lostForGood], [400, "sealed_pool_unavailable", "stopped", lostForGood],
  [400, "bad_request", "stopped", lostForGood], [400, null, "stopped", lostForGood, "bad_request"],
  [401, "invalid_api_key", "stopped", helps], [403, "sealed_model_unavailable", "stopped", helps],
  [404, "not_found", "stopped", helps], [413, "batch_too_large", "stopped", helps],
  [404, "batch_deleted", "stopped", lostForGood], [402, null, "stopped", lostForGood, "402"],
  [409, "batch_id_conflict", "stopped", lostForGood], [307, null, "stopped", lostForGood, "307"],
  [410, "batch_deleted", "gone", lostForGood], [410, "sealing_key_lost", "gone", /contact support with the batch ID/],
  [410, "batch_expired", "gone", /The 28-day read window from endedAt has closed/], [410, null, "gone", lostForGood, "gone"],
  [418, "a code of its own", "stopped", /418 with a code that this library does not name/, "unknown_code"],
]) {
  test(`a ${status} ${code} ends the create`, async (t) => {
    const { gateway, create, file, body, stored } = world(t);
    gateway.createAnswers.push(() => code === null ? new Response(null, { status }) : refuse(status, code));
    await assert.rejects(create(), refusal("SealedCreateError", reason, { outcome, jobFile: file(), statusCode: status }, text));
    assert.deepEqual([gateway.asked.length, stored().state, existsSync(body())], [2, "sealed", true]);
  });
}

test("a 400 over its limit is not read for a code", async (t) => {
  const { gateway, create } = world(t);
  gateway.createAnswers.push(() => refuse(400, "sealed_request_invalid", { more: { note: "x".repeat(16_438) } }));
  await assert.rejects(create(), refusal("SealedCreateError", "too_large", { outcome: "stopped" }, /over 16438 bytes/));
});

test("a gateway that does not know the seal block does not take sealed batches", async (t) => {
  const { gateway, create, file, body, stored } = world(t);
  gateway.createAnswers.push(unknownSeal);
  await assert.rejects(create(), refusal("SealedBatchesNotTakenError", "sealed_batches_not_taken",
    { outcome: "not_taken", jobFile: file(), statusCode: 400 }, /This sending of the body created nothing\./));
  assert.deepEqual([stored().state, existsSync(body())], ["sealed", true]);
});

test("after a lost answer, a gateway that does not know the seal block settles nothing", async (t) => {
  const { gateway, create, client, file } = world(t);
  const settled = uncertain("sealed_batches_not_taken", { statusCode: 400 }, /another instance may have taken it/);
  gateway.createAnswers.push(lost, unknownSeal, unknownSeal);
  await assert.rejects(create(), settled);
  // A stored body may have been sent before, by a call that nobody remembers.
  await assert.rejects(client.batches.create({ jobFile: file() }), settled);
});

for (const [name, answer] of [
  ["another field", () => refuse(400, "bad_request", { param: "model" })],
  ["another code", () => refuse(400, "sealed_request_invalid", { param: "seal" })],
]) {
  test(`a 400 about ${name} does not say that sealed batches are not taken`, async (t) => {
    const { gateway, create } = world(t);
    gateway.createAnswers.push(answer);
    await assert.rejects(create(), (error) => error.name === "SealedCreateError" && error.outcome === "stopped");
  });
}

// --- the same bytes from the job file ----------------------------------------------------------

test("a later process sends the stored body, with no new look at the key", async (t) => {
  const { gateway, create, clientOf, file, dir } = world(t);
  gateway.createAnswers.push(lost);
  await assert.rejects(create({ timeout: 0 }), uncertain("no_answer"));
  const first = gateway.seen[1].body;
  const job = await clientOf().batches.create({ jobFile: file() });
  assert.deepEqual(gateway.asked, [keyPath, createPath, createPath]);
  assert.equal(gateway.seen[2].body, first);
  assert.deepEqual([await job.state(), readdirSync(dir)], ["accepted", ["orders.sealed.json"]]);
  await clientOf().batches.create({ jobFile: file() });
  assert.equal(gateway.asked.length, 3, "an accepted job is not sent again");
});

const uncertainJob = async (t, options) => {
  const made = world(t, options);
  made.gateway.createAnswers.push((request) => {
    made.gateway.open(request);
    return lost();
  });
  await assert.rejects(made.create({ timeout: 0 }), uncertain("no_answer"));
  made.again = (more, by = made.client) => by.batches.create({ jobFile: made.file(), ...more });
  return made;
};

test("a stored body goes only with its owner's key", async (t) => {
  const { gateway, again, clientOf, file } = await uncertainJob(t);
  await assert.rejects(again({}, clientOf({ apiKey: "unit-other" })),
    refusal("SealedCreateError", "owner_mismatch", { outcome: "stopped", jobFile: file() }));
  assert.equal(gateway.asked.length, 2);
});

test("with the body gone the batch is read by its id, and nothing is sealed", async (t) => {
  const { gateway, again, body, stored } = await uncertainJob(t);
  rmSync(body());
  gateway.readAnswers.push(() => refuse(404, "not_found"));
  await assert.rejects(again(), uncertain("body_missing", {}, /found nothing that the epoch signed/));
  assert.equal(stored().state, "sealed");
  assert.equal(await (await again()).state(), "accepted");
  const [id] = gateway.jobs.keys();
  assert.deepEqual(gateway.asked.slice(2), [readPath(id), readPath(id)]);
});

for (const [name, reason, change] of [
  ["another batch's create", "body_mismatch", async (made) => {
    const name = "other.sealed.json";
    made.gateway.createAnswers.push(lost);
    await assert.rejects(made.create({ jobFile: made.file(name), timeout: 0 }), uncertain("no_answer"));
    return readFileSync(made.body(name));
  }],
  ["no sealed create", "body_invalid", async () => "{}"],
  ["over 10 MiB", "body_invalid", async () => Buffer.alloc(10 * 1024 * 1024 + 1)],
  ["another encapsulation", "body_mismatch", async (made) => {
    const value = JSON.parse(readFileSync(made.body()));
    value.seal.enc = Buffer.alloc(32, 9).toString("base64");
    return JSON.stringify(value);
  }],
]) {
  test(`a stored body that is ${name} is not sent`, async (t) => {
    const made = await uncertainJob(t);
    const data = await change(made);
    const before = made.gateway.asked.length;
    writeFileSync(made.body(), data);
    await assert.rejects(made.again(), refusal("SealedJobFileError", reason, { path: made.body() }));
    assert.equal(made.gateway.asked.length, before);
  });
}

// --- the client's key changes --------------------------------------------------------------------

test("a create whose key changes before the first send does not send its batch", async (t) => {
  const { gateway, create, client, file, stored, body } = world(t);
  gateway.keyAnswers.push(() => {
    client.apiKey = "unit-other";
    return new Response(gateway.epoch.answer());
  });
  await assert.rejects(create(), refusal("SealedCreateError", "api_key_changed",
    { outcome: "stopped", jobFile: file() }, /the client's API key changed during the create, and the batch was not sent\./));
  assert.deepEqual([gateway.asked, stored().state, existsSync(body())], [[keyPath], "sealed", true]);
});

test("a create goes with the key that it was checked with, whatever the client says after that", async (t) => {
  const { gateway, create, client } = world(t);
  let held = caller;
  let checking = false;
  Object.defineProperty(client, "apiKey", { get: () => {
    const key = held;
    if (checking) held = "unit-other"; // from the second look on
    return key;
  } });
  gateway.keyAnswers.push(() => {
    checking = true;
    return new Response(gateway.epoch.answer());
  });
  assert.equal(await (await create()).state(), "accepted");
  assert.equal(client.apiKey, "unit-other");
  assert.equal(gateway.seen[1].headers.get("authorization"), `Bearer ${caller}`);
});

test("a create whose key changes between attempts sends no more", async (t) => {
  const { gateway, create, client } = world(t);
  gateway.createAnswers.push(() => {
    client.apiKey = "unit-other";
    return lost();
  });
  await assert.rejects(create(), uncertain("api_key_changed", {}, /nothing more is sent\. The batch may exist/));
  assert.deepEqual(gateway.asked, [keyPath, createPath]);
});

test("the read after a refusal, or without the body, goes with the create's key or not at all", async (t) => {
  const { gateway, create, client, body, file } = world(t);
  gateway.createAnswers.push((request) => {
    client.apiKey = "unit-other";
    return gateway.refusal(request);
  });
  await assert.rejects(create(), uncertain("api_key_changed"));
  assert.deepEqual(gateway.asked, [keyPath, createPath]);
  rmSync(body());
  let reads = 0;
  Object.defineProperty(client, "apiKey", { get: () => reads++ === 0 ? caller : "unit-other" });
  await assert.rejects(client.batches.create({ jobFile: file() }), uncertain("api_key_changed", {}, /The stored body is gone/));
  assert.equal(gateway.asked.length, 2);
});

// --- files that change under the call ----------------------------------------------------------------

test("a job accepted meanwhile by another process is not moved back", async (t) => {
  for (const answer of [(gateway) => (request) => gateway.refusal(request), () => unknownSeal]) {
    const { gateway, create, file, clientOf, stored } = world(t);
    gateway.createAnswers.push(async (request) => {
      await clientOf().batches.create({ jobFile: file() });
      return answer(gateway)(request);
    });
    gateway.readAnswers.push(() => refuse(404, "not_found"));
    const job = await create();
    assert.equal(await job.state(), "accepted");
    assert.ok(stored().receipt);
  }
});

test("an acceptance that another program saves while a refusal is written is not moved back", async (t) => {
  const { gateway, again, stored, dir, file, body } = await uncertainJob(t);
  const [opened] = gateway.jobs.values();
  const { body: _, ...rest } = stored();
  const accepted = JSON.stringify({ ...rest, state: "accepted", receipt: gateway.seal(opened).receipt });
  gateway.createAnswers.push((request) => gateway.refusal(request));
  gateway.readAnswers.push(() => {
    meanwhile(t, () => {
      writeFileSync(file(), accepted);
      rmSync(body());
    });
    return refuse(404, "not_found");
  });
  assert.equal(await (await again()).state(), "accepted");
  assert.deepEqual([readFileSync(file(), "utf8"), readdirSync(dir)], [accepted, ["orders.sealed.json"]]);
});

test("a refusal that another program saves while an acceptance is written gives way to it", async (t) => {
  const { gateway, again, stored, file, dir } = await uncertainJob(t);
  const sealed = readFileSync(file());
  gateway.createAnswers.push((request) => gateway.refusal(request));
  gateway.readAnswers.push(() => refuse(404, "not_found"));
  await assert.rejects(again(), refusal("SealedCreateRefusedError", "sealing_key_expired"));
  const refused = readFileSync(file());
  writeFileSync(file(), sealed);
  gateway.createAnswers.push((request) => {
    meanwhile(t, () => { writeFileSync(file(), refused); });
    return gateway.accept(request);
  });
  assert.equal(await (await again()).state(), "accepted");
  const { receipt, refusal: kept } = stored();
  assert.deepEqual([typeof receipt, kept, readdirSync(dir)], ["string", undefined, ["orders.sealed.json"]]);
});

test("a job file that now holds another batch is not written", async (t) => {
  const { gateway, create, file, body } = world(t);
  await create({ jobFile: file("other.sealed.json") });
  const other = readFileSync(file("other.sealed.json"));
  gateway.createAnswers.push((request) => {
    writeFileSync(file(), other);
    return gateway.accept(request);
  });
  await assert.rejects(create(), (error) => error.name === "SealedJobFileError");
  assert.deepEqual(readFileSync(file()), other);
  assert.ok(existsSync(body()));
});

test("the body stays when the job file does not say accepted right before the body would go", async (t) => {
  const { gateway, client, create, file, body } = world(t);
  const { renameSync: rename } = fs;
  gateway.createAnswers.push((request) => {
    const sealed = readFileSync(file());
    t.mock.method(fs, "renameSync", (from, to) => {
      rename(from, to);
      writeFileSync(file(), sealed); // another program puts back what it had read before
    }, { times: 1 });
    return gateway.accept(request);
  });
  const job = await create();
  assert.deepEqual([await job.state(), existsSync(body())], ["sealed", true]);
  // So the two are still a job, whose bytes can go again.
  assert.equal(await (await client.batches.create({ jobFile: file() })).state(), "accepted");
});

test("a body that is replaced while its job is accepted stays", async (t) => {
  const { gateway, create, body } = world(t);
  gateway.createAnswers.push((request) => {
    writeFileSync(body(), "mine");
    return gateway.accept(request);
  });
  await create();
  assert.equal(readFileSync(body(), "utf8"), "mine");
});

test("a file with the body's bytes that takes its name while the job is accepted stays", async (t) => {
  const { gateway, create, file, body, stored } = world(t);
  const { renameSync: rename } = fs;
  let arrived;
  gateway.createAnswers.push((request) => {
    t.mock.method(fs, "renameSync", (from, to) => {
      rename(from, to);
      if (to !== file() || arrived) return;
      writeFileSync(file("copy"), readFileSync(body()));
      arrived = statSync(file("copy")).ino;
      rename(file("copy"), body());
    });
    return gateway.accept(request);
  });
  await create();
  assert.equal(stored().state, "accepted");
  assert.equal(statSync(body()).ino, arrived);
});
