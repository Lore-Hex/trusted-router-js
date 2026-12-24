// Unsealed batches, and the connection that a private model needs, sealed or not.
import assert from "node:assert/strict";
import { existsSync, readdirSync } from "node:fs";
import test from "node:test";
import { caller, orders, refusal, reply, wire, world } from "./support/sealed-gateway.js";

const id = "batch_" + "0123456789abcdef".repeat(2);

test("an unsealed batch has no seal and writes no file", async (t) => {
  const { client, gateway, dir } = world(t, { workspaceId: "unit-workspace" });
  const pool = { max_price: "1", finish_within: "24h" };
  gateway.createAnswers.push(() => reply(200, { id, sealed: false }), () => reply(200, { id, sealed: false }));
  assert.deepEqual(await client.batches.createUnsealed({ ...wire, requests: orders }), { id, sealed: false });
  await client.batches.createUnsealed({ ...wire, requests: new Set(orders), pool });
  const [first, second] = gateway.seen;
  assert.deepEqual(JSON.parse(first.body), { ...wire, requests: orders });
  assert.deepEqual(JSON.parse(second.body), { ...wire, pool, requests: orders });
  assert.equal(first.url, "https://gateway.test/api/beta/batches");
  assert.equal(first.headers.get("authorization"), `Bearer ${caller}`);
  assert.equal(first.headers.get("x-trustedrouter-workspace"), "unit-workspace");
  assert.equal(first.headers.get("idempotency-key"), null);
  assert.deepEqual(readdirSync(dir), []);
  // The terms go to the gateway as they are given, also those that it will not take.
  for (const given of [{}, { ...pool, price: "85%" }]) {
    gateway.createAnswers.push(() => reply(200, { id, sealed: false }));
    await client.batches.createUnsealed({ ...wire, requests: orders, pool: given });
    assert.deepEqual(JSON.parse(gateway.seen.at(-1).body), { ...wire, pool: given, requests: orders });
  }
  gateway.createAnswers.push(() => reply(200, { id, sealed: false }));
  await client.batches.createUnsealed({ ...wire, requests: orders, pool: null });
  assert.deepEqual(JSON.parse(gateway.seen.at(-1).body), { ...wire, requests: orders });
});

test("an unsealed create is not sent again when it may have been taken", async (t) => {
  const { client, gateway } = world(t);
  gateway.createAnswers.push(() => { throw Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNRESET" } }); });
  await assert.rejects(client.batches.createUnsealed({ ...wire, requests: orders }));
  assert.equal(gateway.seen.length, 1);
});

test("an unsealed batch is read by its id, and nothing else goes into the path", async (t) => {
  const { client, gateway } = world(t);
  gateway.readAnswers.push(() => reply(200, { id, results: [] }));
  assert.deepEqual(await client.batches.retrieveUnsealed(id), { id, results: [] });
  assert.deepEqual(gateway.asked, [`GET /api/beta/batches/${id}`]);
  assert.equal(gateway.seen[0].headers.get("tr-sealed-header"), null);
  for (const wrong of ["", "batch_1", `${id}/`, `../${id}`, id.toUpperCase(), 7]) {
    await assert.rejects(client.batches.retrieveUnsealed(wrong), /^TypeError: not a batch id$/);
  }
  assert.equal(gateway.seen.length, 1);
});

const needs = /Private inference requires an image-pinned gatewayPolicy\./;

test("a private model is never sent on an ordinary connection", async (t) => {
  const { client, create, gateway, stored, body, file } = world(t);
  const model = "trustedrouter/confidential";
  await assert.rejects(client.batches.createUnsealed({ ...wire, model, requests: orders }), needs);
  assert.deepEqual(gateway.asked, []);
  // The sealed files are written first, and then the create is not sent.
  await assert.rejects(create({ model }), needs);
  assert.deepEqual([gateway.asked, stored().state, existsSync(body())], [["GET /sealing-key"], "sealed", true]);
  await assert.rejects(client.batches.create({ jobFile: file() }), needs);
  const job = await client.batches.open(file());
  assert.equal((await job.refresh().catch((error) => error)).name, "SealedBatchReadError", "a read names no model");
});

test("a private host is asked on a verified connection alone", async (t) => {
  const { client, create, gateway } = world(t, { baseUrl: "https://trusted.gateway.test/v1" });
  await assert.rejects(client.batches.retrieveUnsealed(id), needs);
  await assert.rejects(create(), needs);
  assert.deepEqual(gateway.asked, ["GET /sealing-key"], "the key is public, and its check is of the evidence");
});

test("a policy that cannot be met is no lost answer", async (t) => {
  const { create, client, gateway } = world(t, { gatewayPolicy: { imageReference: "unit" } });
  await assert.rejects(create(), /Verified inference requires HTTPS and non-debug sha256 image pins\./);
  await assert.rejects(client.batches.retrieveUnsealed(id), /image pins/);
  assert.deepEqual(gateway.asked, ["GET /sealing-key"]);
});

test("a verified connection that is not made is no answer", async (t) => {
  const { create } = world(t, {
    baseUrl: "https://127.0.0.1:9/v1", gatewayPolicy: { imageDigest: "sha256:" + "0".repeat(64) },
  });
  await assert.rejects(create({ timeout: 0 }), refusal("SealedCreateUncertainError", "no_answer", {}, /no answer \(ECONNREFUSED\)/));
});
