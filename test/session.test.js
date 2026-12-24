import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import dns from "node:dns";
import { connect as connectTcp, createServer as createTcpServer } from "node:net";
import { createServer } from "node:tls";
import test from "node:test";
import { createServer as createHttpsServer } from "node:https";
import { verifiedInference } from "../dist/internal/verified-inference.js";

import {
  fetchAttestationAgain,
  verifyGatewaySession,
} from "../dist/session.js";
import {
  EXPORTER_LABEL,
  EXPORTER_LENGTH,
  GCP_ISSUER,
} from "../dist/attestation.js";

const TEST_CERT = `-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUd0m8ZtJrberG6+Xs71DQPZzrTG4wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDcwNTE5MDc1OVoXDTM2MDcw
MjE5MDc1OVowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAh5lUGVA4611JPHsVBcu8h38KnZ1hZRs9bnyVk8RFzMNZ
ot9ox3EAobT64XrlK5pYjFOB+rq3ra9j+B0Mxt8Lbn3EYs+ClXO84eCb2IiVLucl
cjBDmW5v1xFq2a7Jpgpj7T0Kv+9YZ9GfJSZOM/mEyVMi2SX5tZbvbrVG17j9nBNj
vege+Y4g7qzzPy3Im0MwPFD6W5k8kMVZWykrWlOAdG5zLhkK5B3euk7Jle7ZsqMV
+wNoiO8l52QXGWwCi0M28KKTnFJgwgusoKcTk4/zGk1601vgioLpC3WkYagP615E
qt4d81YmLIROFqKW8xZHBXcroyAmH8eJdFJ4qZXGowIDAQABo28wbTAdBgNVHQ4E
FgQUdPfYUbJXAhkuZ6Qzz06WFa7GC/cwHwYDVR0jBBgwFoAUdPfYUbJXAhkuZ6Qz
z06WFa7GC/cwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBAGYUY8t99O0rBWtd3YwTUC3MOHWZ9JQ5
ftBXpRuJTwFJ0Qn0JqlFrzFmya3BK4gJltupWsyFQwUDFQtDr3V3/WBd+U/OPFt7
kLREuv4e7aFhmsDInokAISeK5RhzjXaufdOr0H1rpv2FrLLnLsCOCPBczZu+MFjh
kMaYiX+JolgfCYCqyvH7RqOE+3k1PDiKjV2kEp6g8aHjlzZcJ8PWKIIec+C6si7/
976AeshUJ+lUZ9QEmh4r3S74/jrVWPqACBIuTaqnMnIHn4aUspwO1MvlFcOYwZLE
ZmPxs0UxhI9CBJZCZ+Oh0NOCJTHAkjIZzb9sacrgVA6uB3l0my++H6g=
-----END CERTIFICATE-----`;

const TEST_KEY = `-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCHmVQZUDjrXUk8
exUFy7yHfwqdnWFlGz1ufJWTxEXMw1mi32jHcQChtPrheuUrmliMU4H6uretr2P4
HQzG3wtufcRiz4KVc7zh4JvYiJUu5yVyMEOZbm/XEWrZrsmmCmPtPQq/71hn0Z8l
Jk4z+YTJUyLZJfm1lu9utUbXuP2cE2O96B75jiDurPM/LcibQzA8UPpbmTyQxVlb
KStaU4B0bnMuGQrkHd66TsmV7tmyoxX7A2iI7yXnZBcZbAKLQzbwopOcUmDCC6yg
pxOTj/MaTXrTW+CKgukLdaRhqA/rXkSq3h3zViYshE4WopbzFkcFdyujICYfx4l0
UniplcajAgMBAAECggEAFWKip01bdLnlI3iROQqdL0y4wAvX65SvYb3x7yM3aOhE
OjzRbxGM1R6lqdWdJVJ1yvJz9OGUDKc1H9EhDeTpDiIf91THwPScYjlEtZKGM1FO
urgO6TidbdtNhorw5X1iWMIq8FikkNcNVNQPkFXhUckJSBrw9hPEVimZGcuPP8PP
oeoiGMKSfU2onFUbrULfoXvcOghMwpl6C/+zmOcyGfkNN1qLVI/RED4IkOfwptg7
KHsYXvDkUGqc4ONIF4OAZETw38RL6/wf2cmX2o61KISHMJcF26c9vsgWnrVTpSNH
RSXeLOr6lRal4YMM4jl10Rci6HeWjFTkIpSy99hRdQKBgQC96Qk3n8Qg3PFAgBID
oxiqCjOSvWlrhsjn6CTTx0HE1exddb+Y0Zx6Hg2V4IqxWFCdSMX1XOea8VUx6TD6
lqiI3DYhUffy1pvhvTS7PQpcSlcI9GxC7VxKdHMd9EAo2tktT4JMyQXkmp0Yn3v1
EUsZNXiaCjIbk3loz8/35Q2V/wKBgQC2ybwmRulYtJJ7YJ7hMR6NK+ou2yHl2Mc4
jq1ImoikCjAwL/HIME5jV3NKy0UI8qycc8B5JPSs7m5veCDzXrNcFx+VQgwraPs+
5pkFcG+krU2frTzKYdUq6u28EWSww+fNlR1cMtm/oENUr5hf6MLzZTpleGN+6kol
EH63ZJO3XQKBgFvPRCB7AXMtvQgEojDV8T+LLQGcxlEwWQIcLWmgo8AH93v7R8QW
WcKDsuepJQO1gUt4ehMzddhnIVu+s2oB2bpIU3bqTKc+bx/Du7FlQhP58HeoyonU
fFCWWWy6vyXBH0sTbBe4+ztYL+hOebuxP5ARVJuLoEvKkOBFzvG170p7AoGAP5Di
XJFWfuG0+zD7r6aMUF3QP+E25Z7AkVuUyWXsVNeyMF/L/mlGKWf1ETKlXFpAStw6
OCbw696zCxLEqr3pNAJammZwovwMO7Cn0Gtsd+FI2Fm/hUYGgrlWWYvW714Bk83i
evi4HtrV73JtVBU3DrvKVhVKzI0focodtxtD/4UCgYBVmrG6wVtFE5dLQF6X2zfe
2VVM8pV0WwnCLDf5RfdcG3xf7NhVK17ZY71LnerWif1YvsJZOfa5oFTjbKJF5qPD
eWIuA8l6LReDEKSlbFXhjTi4ZuV3kMf5/thIRmB/pGjRAm1WgYiFQHCbIVRMk1MF
WUF1Qs6oAfcdk8qq7d3f6w==
-----END PRIVATE KEY-----`;

const enc = (s) => new TextEncoder().encode(s);

function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function pemToDer(pem) {
  const body = pem
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s+/g, "");
  return Buffer.from(body, "base64");
}

async function genKeypair() {
  return crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
}

async function publicJwk(keyPair, kid = "session-test-kid") {
  const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  return { ...jwk, kid, alg: "RS256" };
}

async function makeJwt(keyPair, claims, { kid = "session-test-kid" } = {}) {
  const header = { alg: "RS256", typ: "JWT", kid };
  const h = b64url(enc(JSON.stringify(header)));
  const p = b64url(enc(JSON.stringify(claims)));
  const signingInput = enc(`${h}.${p}`);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", keyPair.privateKey, signingInput);
  return enc(`${h}.${p}.${b64url(sig)}`);
}

function listen(server) {
  return new Promise((resolve, reject) => {
    const cleanup = () => {
      server.off("listening", onListening);
      server.off("error", onError);
    };
    const onListening = () => {
      cleanup();
      resolve();
    };
    const onError = (err) => {
      cleanup();
      reject(err);
    };
    server.once("listening", onListening);
    server.once("error", onError);
    server.listen(0, "127.0.0.1");
  });
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

function parseNonce(requestHead) {
  const [requestLine] = requestHead.split("\r\n");
  const [, target] = requestLine.split(" ");
  const url = new URL(target, "https://localhost");
  return url.searchParams.get("nonce");
}

async function makeAttestationBody(keyPair, {
  certSha,
  exporter,
  nonce,
  audience = "quill-cloud",
  imageDigest = "sha256:loopback",
  imageReference = "localhost/test:session",
}) {
  const claims = {
    iss: GCP_ISSUER,
    aud: [audience],
    exp: Math.floor(Date.now() / 1000) + 600,
    dbgstat: "disabled-since-boot",
    swname: "CONFIDENTIAL_SPACE",
    secboot: true,
    hwmodel: "GCP_AMD_SEV",
    submods: {
      container: {
        image_digest: imageDigest,
        image_reference: imageReference,
      },
    },
    tls_cert_sha256: certSha,
    eat_nonce: [certSha, bytesToHex(exporter), nonce],
  };
  return Buffer.from(await makeJwt(keyPair, claims));
}

function readExactly(socket, byteLength, timeoutMs = 5_000) {
  if (byteLength === 0) return Promise.resolve(Buffer.alloc(0));
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    const cleanup = () => {
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("timeout", onTimeout);
      socket.setTimeout(0);
    };
    const finish = (err, bytes = null, rest = Buffer.alloc(0)) => {
      cleanup();
      socket.pause();
      if (rest.length > 0) socket.unshift(rest);
      if (err) reject(err);
      else resolve(bytes);
    };
    const onData = (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length < byteLength) return;
      finish(
        null,
        buffer.subarray(0, byteLength),
        buffer.subarray(byteLength),
      );
    };
    const onError = (err) => finish(err);
    const onTimeout = () => finish(new Error("timed out reading pinned socket"));
    socket.on("data", onData);
    socket.once("error", onError);
    socket.once("timeout", onTimeout);
    socket.setTimeout(timeoutMs);
    socket.resume();
  });
}

test("verified inference sends the POST only on the verified socket", async () => {
  const keyPair = await genKeypair();
  const jwks = {keys:[await publicJwk(keyPair)]};
  const certSha = createHash("sha256").update(pemToDer(TEST_CERT)).digest("hex");
  const imageDigest = "sha256:" + "a".repeat(64);
  const policy = {audience:"quill-cloud", imageDigest, imageReference:"localhost/test:session"};
  const verified = new WeakSet();
  let posts = 0;
  const server = createHttpsServer({key:TEST_KEY, cert:TEST_CERT, minVersion:"TLSv1.3"}, async (req,res) => {
    if (req.method === "GET" && req.url.startsWith("/attestation?")) {
      assert.equal(req.headers.authorization, undefined);
      const token = await makeAttestationBody(keyPair, {certSha, imageDigest,
        exporter:req.socket.exportKeyingMaterial(EXPORTER_LENGTH,EXPORTER_LABEL),
        nonce:new URL(req.url,"https://localhost").searchParams.get("nonce")});
      verified.add(req.socket);
      res.writeHead(200, {"Content-Length":token.length}); res.end(token); return;
    }
    assert.equal(req.method,"POST");
    assert.equal(req.headers.authorization,"Bearer synthetic");
    assert.ok(verified.has(req.socket));
    posts++; res.end("ok");
  });
  await listen(server);
  const url = `https://localhost:${server.address().port}/v1/chat/completions`;
  const verify = opts => verifyGatewaySession({...opts,jwks,ca:TEST_CERT,connectIp:"127.0.0.1"});
  const init = {method:"POST",headers:{authorization:"Bearer synthetic"},body:"{}"};
  try {
    assert.equal(await (await verifiedInference(url,init,policy,verify)).text(),"ok");
    await assert.rejects(verifiedInference(url,init,{...policy,imageDigest:"sha256:"+"b".repeat(64)},verify),/digest/i);
    assert.equal(posts,1);
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
});

for (const step of [
  "handshake", "attestation response", "fetch of the key set", "body of the key set", "check of the token",
  "last look at the socket",
]) {
  // The limit is for a wait that an abort does not end: that is to fail, and not to hang the run.
  test(`an abort ends the set-up of a session during the ${step}, and closes the connection`, { timeout: 10_000 }, async (t) => {
    const keyPair = await genKeypair();
    const certSha = createHash("sha256").update(pemToDer(TEST_CERT)).digest("hex");
    const stop = new AbortController();
    const reason = { unit: "no Error" };
    const abort = () => {
      stop.abort(reason);
      return new Promise(() => {}); // what is waited for never comes
    };
    let closed;
    const accept = (socket) => {
      closed = new Promise((resolve) => { socket.once("close", resolve); });
      t.after(() => { socket.destroy(); });
      socket.on("error", () => {});
      socket.once("data", async (head) => {
        if (step === "handshake" || step === "attestation response") return abort();
        const exporter = socket.exportKeyingMaterial(EXPORTER_LENGTH, EXPORTER_LABEL);
        const body = await makeAttestationBody(keyPair, { certSha, exporter, nonce: parseNonce(head.toString("latin1")) });
        return socket.write(Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n`), body]));
      });
    };
    const server = step === "handshake" ? createTcpServer(accept)
      : createServer({ key: TEST_KEY, cert: TEST_CERT, minVersion: "TLSv1.3" }, accept);
    let fetched = 0;
    t.mock.method(globalThis, "fetch", (_, init) => {
      fetched++;
      assert.equal(init.signal, stop.signal);
      return step === "fetch of the key set" ? abort()
        : Promise.resolve(new Response(new ReadableStream({ pull: abort }, { highWaterMark: 0 })));
    });
    await listen(server);
    t.after(() => { server.close(); });
    const keys = [await publicJwk(keyPair)];
    if (step === "last look at the socket") {
      const { setImmediate: later } = globalThis;
      t.mock.method(globalThis, "setImmediate", (...given) => { stop.abort(reason); return later(...given); });
    }
    const options = {
      baseUrl: `https://localhost:${server.address().port}/v1`, connectIp: "127.0.0.1", ca: TEST_CERT, timeoutMs: 5_000,
      // A set that is given is read when the token is checked.
      jwks: step === "check of the token" ? { get keys() { stop.abort(reason); return keys; } }
        : step === "last look at the socket" ? { keys } : null,
      policy: { audience: "quill-cloud", imageDigest: "sha256:loopback", imageReference: "localhost/test:session" },
      signal: stop.signal,
    };
    await assert.rejects(verifyGatewaySession(options), (error) => error === reason);
    await closed;
    assert.equal(fetched, step.endsWith("the key set") ? 1 : 0);
    // Once it is aborted, a signal lets nothing begin.
    const looked = t.mock.method(dns, "lookup");
    await assert.rejects(verifyGatewaySession({ ...options, connectIp: null }), (error) => error === reason);
    assert.equal(looked.mock.callCount(), 0);
  });
}

for (const verifies of [true, false]) {
  test(`an abort closes the connection though the token's signature is still being checked, and ${
    verifies ? "a late success" : "a late failure"} is dropped`, { timeout: 10_000 }, async (t) => {
    const keyPair = await genKeypair();
    const certSha = createHash("sha256").update(pemToDer(TEST_CERT)).digest("hex");
    const stop = new AbortController();
    const reason = new Error("unit: enough");
    let closed;
    const server = createServer({ key: TEST_KEY, cert: TEST_CERT, minVersion: "TLSv1.3" }, (socket) => {
      closed = new Promise((resolve) => { socket.once("close", resolve); });
      t.after(() => { socket.destroy(); });
      socket.on("error", () => {});
      socket.once("data", async (head) => {
        const exporter = socket.exportKeyingMaterial(EXPORTER_LENGTH, EXPORTER_LABEL);
        const body = await makeAttestationBody(keyPair, { certSha, exporter, nonce: parseNonce(head.toString("latin1")) });
        socket.write(Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n`), body]));
      });
    });
    await listen(server);
    t.after(() => { server.close(); });
    let finish;
    let ended = false;
    const verified = t.mock.method(crypto.subtle, "verify", () => {
      stop.abort(reason);
      return new Promise((resolve) => {
        finish = () => { ended = true; resolve(verifies); };
        const timer = setTimeout(finish, 3_000); // for a call that waits for it all the same
        t.after(() => { clearTimeout(timer); });
      });
    });
    await assert.rejects(verifyGatewaySession({
      baseUrl: `https://localhost:${server.address().port}/v1`, connectIp: "127.0.0.1", ca: TEST_CERT, timeoutMs: 5_000,
      jwks: { keys: [await publicJwk(keyPair)] }, signal: stop.signal,
      policy: { audience: "quill-cloud", imageDigest: "sha256:loopback", imageReference: "localhost/test:session" },
    }), (error) => error === reason);
    await closed;
    assert.deepEqual([verified.mock.callCount(), ended], [1, false]);
    // Only now does the check end. If its failure went unheard, it would end the run.
    finish();
    await new Promise(setImmediate);
  });
}

test("a connection that is reset while the key set is fetched is refused, and no error goes unheard", async (t) => {
  const keyPair = await genKeypair();
  const certSha = createHash("sha256").update(pemToDer(TEST_CERT)).digest("hex");
  const server = createServer({ key: TEST_KEY, cert: TEST_CERT, minVersion: "TLSv1.3" }, (socket) => {
    socket.on("error", () => {});
    socket.once("data", async (head) => {
      const exporter = socket.exportKeyingMaterial(EXPORTER_LENGTH, EXPORTER_LABEL);
      const body = await makeAttestationBody(keyPair, { certSha, exporter, nonce: parseNonce(head.toString("latin1")) });
      socket.write(Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n`), body]));
    });
  });
  // Only a plain TCP socket can be reset, so the client speaks to a relay.
  let client;
  const relay = createTcpServer((socket) => {
    client = socket;
    const behind = connectTcp(server.address().port, "127.0.0.1");
    for (const end of [socket, behind]) {
      end.on("error", () => {});
      t.after(() => { end.destroy(); });
    }
    socket.pipe(behind).pipe(socket);
  });
  for (const each of [server, relay]) {
    await listen(each);
    t.after(() => { each.close(); });
  }
  const keys = [await publicJwk(keyPair)];
  t.mock.method(globalThis, "fetch", async () => {
    client.resetAndDestroy();
    await new Promise((resolve) => { setTimeout(resolve, 50); });
    return Response.json({ keys });
  });
  await assert.rejects(verifyGatewaySession({
    baseUrl: `https://localhost:${relay.address().port}/v1`, connectIp: "127.0.0.1", ca: TEST_CERT, timeoutMs: 5_000,
    policy: { audience: "quill-cloud", imageDigest: "sha256:loopback", imageReference: "localhost/test:session" },
  }), { name: "AttestationVerificationError", message: /TLS socket ended or closed/ });
});

test("an abort closes a verified connection while the answer to its request is awaited", { timeout: 10_000 }, async (t) => {
  const keyPair = await genKeypair();
  const jwks = { keys: [await publicJwk(keyPair)] };
  const certSha = createHash("sha256").update(pemToDer(TEST_CERT)).digest("hex");
  const imageDigest = `sha256:${"a".repeat(64)}`;
  const stop = new AbortController();
  const reason = new Error("unit: enough");
  let closed;
  const server = createHttpsServer({ key: TEST_KEY, cert: TEST_CERT, minVersion: "TLSv1.3" }, async ({ method, socket, url }, response) => {
    if (method === "POST") {
      closed = new Promise((resolve) => { socket.once("close", resolve); });
      stop.abort(reason);
      const timer = setTimeout(() => { response.end("late"); }, 3_000); // for a request that goes on all the same
      t.after(() => { clearTimeout(timer); });
      return;
    }
    const nonce = new URL(url, "https://localhost").searchParams.get("nonce");
    const exporter = socket.exportKeyingMaterial(EXPORTER_LENGTH, EXPORTER_LABEL);
    const token = await makeAttestationBody(keyPair, { certSha, imageDigest, exporter, nonce });
    response.writeHead(200, { "content-length": token.length }).end(token);
  });
  await listen(server);
  t.after(() => { server.closeAllConnections(); server.close(); });
  const init = { method: "POST", headers: {}, body: "{}", signal: stop.signal };
  const policy = { audience: "quill-cloud", imageDigest, imageReference: "localhost/test:session" };
  const verify = (options) => verifyGatewaySession({ ...options, jwks, ca: TEST_CERT, connectIp: "127.0.0.1" });
  await assert.rejects(verifiedInference(`https://localhost:${server.address().port}/v1/batches`, init, policy, verify),
    (error) => error.name === "AbortError" && error.cause === reason);
  await closed;
});

test("an abort does not wait for a verification that does not listen to it, and closes its late session", async () => {
  const stop = new AbortController();
  const reason = new Error("unit: enough");
  const policy = { audience: "quill-cloud", imageDigest: `sha256:${"a".repeat(64)}`, imageReference: "localhost/test:session" };
  let finish;
  const verify = ({ signal }) => {
    assert.equal(signal, stop.signal);
    stop.abort(reason);
    return new Promise((resolve) => { finish = resolve; });
  };
  const init = { method: "GET", signal: stop.signal };
  await assert.rejects(verifiedInference("https://localhost/v1/models", init, policy, verify), (error) => error === reason);
  let destroyed = 0;
  finish({ socket: { destroy() { destroyed++; } } });
  await new Promise(setImmediate);
  assert.equal(destroyed, 1);
});

test("verifyGatewaySession rejects an untrusted TLS certificate even when Node TLS verification is disabled globally", async () => {
  const certDer = pemToDer(TEST_CERT);
  const certSha = createHash("sha256").update(certDer).digest("hex");
  const keyPair = await genKeypair();
  const jwks = { keys: [await publicJwk(keyPair)] };
  const serverErrors = [];
  const sockets = new Set();
  const policy = {
    audience: "quill-cloud",
    imageDigest: "sha256:loopback",
    imageReference: "localhost/test:session",
  };

  const server = createServer({
    key: TEST_KEY,
    cert: TEST_CERT,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    ALPNProtocols: ["http/1.1"],
  }, (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let buffer = Buffer.alloc(0);
    let handling = Promise.resolve();

    const drain = async () => {
      const headerEnd = buffer.indexOf("\r\n\r\n");
      if (headerEnd === -1) return;
      const requestHead = buffer.subarray(0, headerEnd).toString("latin1");
      buffer = buffer.subarray(headerEnd + 4);
      const nonce = parseNonce(requestHead);
      const exporter = socket.exportKeyingMaterial(EXPORTER_LENGTH, EXPORTER_LABEL);
      const body = await makeAttestationBody(keyPair, {
        certSha,
        exporter,
        nonce,
      });
      socket.write(
        Buffer.concat([
          Buffer.from(
            `HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: keep-alive\r\n\r\n`,
            "ascii",
          ),
          body,
        ]),
      );
    };

    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      handling = handling.then(drain).catch((err) => {
        serverErrors.push(err);
        socket.destroy(err);
      });
    });
  });

  await listen(server);
  const port = server.address().port;
  const previousRejectUnauthorized = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  try {
    await assert.rejects(
      () => verifyGatewaySession({
        baseUrl: `https://localhost:${port}/v1`,
        policy,
        jwks,
        connectIp: "127.0.0.1",
        timeoutMs: 5_000,
      }),
      (err) => {
        assert.match(err.message, /self-signed certificate|certificate verification/i);
        return true;
      },
    );
    assert.deepEqual(serverErrors, []);
  } finally {
    if (previousRejectUnauthorized === undefined) {
      delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    } else {
      process.env.NODE_TLS_REJECT_UNAUTHORIZED = previousRejectUnauthorized;
    }
    for (const socket of sockets) socket.destroy();
    await close(server);
  }
});

test("verifyGatewaySession rejects a socket that EOFs after a complete attestation response", async () => {
  const certDer = pemToDer(TEST_CERT);
  const certSha = createHash("sha256").update(certDer).digest("hex");
  const keyPair = await genKeypair();
  const jwks = { keys: [await publicJwk(keyPair)] };
  const serverErrors = [];
  const sockets = new Set();
  const policy = {
    audience: "quill-cloud",
    imageDigest: "sha256:loopback",
    imageReference: "localhost/test:session",
  };

  const server = createServer({
    key: TEST_KEY,
    cert: TEST_CERT,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    ALPNProtocols: ["http/1.1"],
  }, (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let buffer = Buffer.alloc(0);
    let handling = Promise.resolve();

    const drain = async () => {
      const headerEnd = buffer.indexOf("\r\n\r\n");
      if (headerEnd === -1) return;
      const requestHead = buffer.subarray(0, headerEnd).toString("latin1");
      buffer = buffer.subarray(headerEnd + 4);
      const nonce = parseNonce(requestHead);
      const exporter = socket.exportKeyingMaterial(EXPORTER_LENGTH, EXPORTER_LABEL);
      const body = await makeAttestationBody(keyPair, {
        certSha,
        exporter,
        nonce,
      });
      socket.end(
        Buffer.concat([
          Buffer.from(
            `HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n`,
            "ascii",
          ),
          body,
        ]),
      );
    };

    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      handling = handling.then(drain).catch((err) => {
        serverErrors.push(err);
        socket.destroy(err);
      });
    });
  });

  await listen(server);
  const port = server.address().port;
  try {
    await assert.rejects(
      () => verifyGatewaySession({
        baseUrl: `https://localhost:${port}/v1`,
        policy,
        jwks,
        connectIp: "127.0.0.1",
        ca: TEST_CERT,
        timeoutMs: 5_000,
      }),
      {
        name: "AttestationVerificationError",
        message: "attestation response unpinnable: TLS socket ended or closed",
      },
    );
    assert.deepEqual(serverErrors, []);
  } finally {
    for (const socket of sockets) socket.destroy();
    await close(server);
  }
});

test("verifyGatewaySession binds attestation to the live TLS exporter", async () => {
  const certDer = pemToDer(TEST_CERT);
  const certSha = createHash("sha256").update(certDer).digest("hex");
  const keyPair = await genKeypair();
  const jwks = { keys: [await publicJwk(keyPair)] };
  const serverExporters = [];
  const serverErrors = [];
  const sockets = new Set();
  const policy = {
    audience: "quill-cloud",
    imageDigest: "sha256:loopback",
    imageDigests: ["sha256:loopback"],
    imageReference: "localhost/test:session",
    imageReferences: ["localhost/test:session"],
  };

  const server = createServer({
    key: TEST_KEY,
    cert: TEST_CERT,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    ALPNProtocols: ["http/1.1"],
  }, (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let buffer = Buffer.alloc(0);
    let handling = Promise.resolve();

    const drain = async () => {
      while (true) {
        const headerEnd = buffer.indexOf("\r\n\r\n");
        if (headerEnd === -1) return;
        const requestHead = buffer.subarray(0, headerEnd).toString("latin1");
        buffer = buffer.subarray(headerEnd + 4);
        const nonce = parseNonce(requestHead);
        const exporter = socket.exportKeyingMaterial(EXPORTER_LENGTH, EXPORTER_LABEL);
        serverExporters.push(Buffer.from(exporter));
        const claims = {
          iss: GCP_ISSUER,
          aud: ["quill-cloud"],
          exp: Math.floor(Date.now() / 1000) + 600,
          dbgstat: "disabled-since-boot",
          swname: "CONFIDENTIAL_SPACE",
          secboot: true,
          hwmodel: "GCP_AMD_SEV",
          submods: {
            container: {
              image_digest: "sha256:loopback",
              image_reference: "localhost/test:session",
            },
          },
          tls_cert_sha256: certSha,
          eat_nonce: [certSha, bytesToHex(exporter), nonce],
        };
        const body = Buffer.from(await makeJwt(keyPair, claims));
        socket.write(
          `HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: keep-alive\r\n\r\n`,
        );
        socket.write(body);
      }
    };

    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      handling = handling.then(drain).catch((err) => {
        serverErrors.push(err);
        socket.destroy(err);
      });
    });
  });

  await listen(server);
  const port = server.address().port;
  let sessionA = null;
  let sessionB = null;
  try {
    sessionA = await verifyGatewaySession({
      baseUrl: `https://localhost:${port}/v1`,
      policy,
      jwks,
      connectIp: "127.0.0.1",
      ca: TEST_CERT,
      timeoutMs: 5_000,
    });
    assert.equal(bytesToHex(sessionA.exporter), bytesToHex(serverExporters[0]));
    assert.equal(sessionA.attestation.certSha256, certSha);
    assert.equal(sessionA.attestation.binding, "tls-exporter");
    assert.equal(sessionA.attestation.nonce.length, EXPORTER_LENGTH * 2);

    // Follow-up verification is pinned to snapshots captured at the initial
    // verification boundary; mutating caller-owned inputs or public result
    // buffers afterwards must not weaken or corrupt it.
    const originalPolicy = {
      ...policy,
      imageDigests: [...policy.imageDigests],
      imageReferences: [...policy.imageReferences],
    };
    const originalJwksKeys = jwks.keys.map((key) => ({ ...key }));
    const originalExporter = new Uint8Array(sessionA.exporter);
    const originalLeafDer = new Uint8Array(sessionA.leafDer);
    policy.imageDigest = "sha256:caller-mutated";
    policy.imageDigests[0] = "sha256:caller-mutated";
    policy.imageReference = "caller/mutated:latest";
    policy.imageReferences[0] = "caller/mutated:latest";
    jwks.keys[0].kid = "caller-mutated";
    sessionA.exporter.fill(0);
    sessionA.leafDer.fill(0);
    const secondAttestation = await fetchAttestationAgain(sessionA);
    Object.assign(policy, originalPolicy);
    jwks.keys = originalJwksKeys;
    sessionA.exporter.set(originalExporter);
    sessionA.leafDer.set(originalLeafDer);
    assert.equal(secondAttestation.certSha256, certSha);
    assert.equal(secondAttestation.binding, "tls-exporter");
    assert.equal(secondAttestation.nonce.length, EXPORTER_LENGTH * 2);
    assert.equal(bytesToHex(sessionA.exporter), bytesToHex(serverExporters[1]));

    sessionB = await verifyGatewaySession({
      baseUrl: `https://localhost:${port}/v1`,
      policy,
      jwks,
      connectIp: "127.0.0.1",
      ca: TEST_CERT,
      timeoutMs: 5_000,
    });
    assert.notEqual(bytesToHex(sessionA.exporter), bytesToHex(sessionB.exporter));
    assert.notEqual(bytesToHex(serverExporters[0]), bytesToHex(serverExporters[2]));
    assert.deepEqual(serverErrors, []);
  } finally {
    sessionA?.socket.destroy();
    sessionB?.socket.destroy();
    for (const socket of sockets) socket.destroy();
    await close(server);
  }
});

test("verifyGatewaySession preserves bytes after attestation Content-Length", async () => {
  const certDer = pemToDer(TEST_CERT);
  const certSha = createHash("sha256").update(certDer).digest("hex");
  const keyPair = await genKeypair();
  const jwks = { keys: [await publicJwk(keyPair)] };
  const serverErrors = [];
  const sockets = new Set();
  const extra = Buffer.from("bytes-after-attestation-body");
  const policy = {
    audience: "quill-cloud",
    imageDigest: "sha256:loopback",
    imageReference: "localhost/test:session",
  };

  const server = createServer({
    key: TEST_KEY,
    cert: TEST_CERT,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    ALPNProtocols: ["http/1.1"],
  }, (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let buffer = Buffer.alloc(0);
    let handling = Promise.resolve();

    const drain = async () => {
      const headerEnd = buffer.indexOf("\r\n\r\n");
      if (headerEnd === -1) return;
      const requestHead = buffer.subarray(0, headerEnd).toString("latin1");
      buffer = buffer.subarray(headerEnd + 4);
      const nonce = parseNonce(requestHead);
      const exporter = socket.exportKeyingMaterial(EXPORTER_LENGTH, EXPORTER_LABEL);
      const body = await makeAttestationBody(keyPair, {
        certSha,
        exporter,
        nonce,
      });
      const head = Buffer.from(
        `HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: keep-alive\r\n\r\n`,
        "ascii",
      );
      socket.write(Buffer.concat([head, body, extra]));
    };

    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      handling = handling.then(drain).catch((err) => {
        serverErrors.push(err);
        socket.destroy(err);
      });
    });
  });

  await listen(server);
  const port = server.address().port;
  let session = null;
  try {
    session = await verifyGatewaySession({
      baseUrl: `https://localhost:${port}/v1`,
      policy,
      jwks,
      connectIp: "127.0.0.1",
      ca: TEST_CERT,
      timeoutMs: 5_000,
    });
    assert.equal(
      (await readExactly(session.socket, extra.length)).toString("latin1"),
      extra.toString("latin1"),
    );
    assert.deepEqual(serverErrors, []);
  } finally {
    session?.socket.destroy();
    for (const socket of sockets) socket.destroy();
    await close(server);
  }
});

test("verifyGatewaySession rejects Connection close attestation responses", async () => {
  const certDer = pemToDer(TEST_CERT);
  const certSha = createHash("sha256").update(certDer).digest("hex");
  const keyPair = await genKeypair();
  const jwks = { keys: [await publicJwk(keyPair)] };
  const serverErrors = [];
  const sockets = new Set();
  let sawServerSocketClose = false;
  let resolveServerSocketClosed;
  const serverSocketClosed = new Promise((resolve) => {
    resolveServerSocketClosed = resolve;
  });
  const policy = {
    audience: "quill-cloud",
    imageDigest: "sha256:loopback",
    imageReference: "localhost/test:session",
  };

  const server = createServer({
    key: TEST_KEY,
    cert: TEST_CERT,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    ALPNProtocols: ["http/1.1"],
  }, (socket) => {
    sockets.add(socket);
    socket.on("close", () => {
      sawServerSocketClose = true;
      sockets.delete(socket);
      resolveServerSocketClosed();
    });
    let buffer = Buffer.alloc(0);
    let handling = Promise.resolve();

    const drain = async () => {
      const headerEnd = buffer.indexOf("\r\n\r\n");
      if (headerEnd === -1) return;
      const requestHead = buffer.subarray(0, headerEnd).toString("latin1");
      buffer = buffer.subarray(headerEnd + 4);
      const nonce = parseNonce(requestHead);
      const exporter = socket.exportKeyingMaterial(EXPORTER_LENGTH, EXPORTER_LABEL);
      const body = await makeAttestationBody(keyPair, {
        certSha,
        exporter,
        nonce,
      });
      socket.write(
        Buffer.concat([
          Buffer.from(
            `HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`,
            "ascii",
          ),
          body,
        ]),
      );
    };

    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      handling = handling.then(drain).catch((err) => {
        serverErrors.push(err);
        socket.destroy(err);
      });
    });
  });

  await listen(server);
  const port = server.address().port;
  try {
    await assert.rejects(
      () => verifyGatewaySession({
        baseUrl: `https://localhost:${port}/v1`,
        policy,
        jwks,
        connectIp: "127.0.0.1",
        ca: TEST_CERT,
        timeoutMs: 5_000,
      }),
      {
        name: "AttestationVerificationError",
        message: "attestation response unpinnable: server sent Connection: close",
      },
    );
    await serverSocketClosed;
    assert.equal(sawServerSocketClose, true);
    assert.deepEqual(serverErrors, []);
  } finally {
    for (const socket of sockets) socket.destroy();
    await close(server);
  }
});
