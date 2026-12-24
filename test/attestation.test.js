/**
 * Coverage for the GCP attestation verifier. Strategy mirrors the
 * Python SDK's tests: generate a real RSA keypair via SubtleCrypto,
 * sign a JWT with it, expose the public half as a JWKS dict, then run
 * verifyGatewayAttestation against crafted-but-real JWTs to exercise
 * both the happy path and every claim-mismatch we want to fail loudly.
 */

import assert from "node:assert/strict";
import test from "node:test";

import {
  AttestationVerificationError,
  EXPORTER_LENGTH,
  GCP_ISSUER,
  policyFromTrustRelease,
  verifyGatewayAttestation,
} from "../dist/attestation.js";

// ---- helpers -----------------------------------------------------------

const enc = (s) => new TextEncoder().encode(s);

function b64url(bytes) {
  // bytes can be Uint8Array OR ArrayBuffer
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (const b of arr) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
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

async function publicJwk(keyPair, kid = "test-kid") {
  const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  return { ...jwk, kid, alg: "RS256" };
}

async function makeJwt(keyPair, claims, { kid = "test-kid", alg = "RS256" } = {}) {
  const header = { alg, typ: "JWT", kid };
  const h = b64url(enc(JSON.stringify(header)));
  const p = b64url(enc(JSON.stringify(claims)));
  const signingInput = enc(`${h}.${p}`);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", keyPair.privateKey, signingInput);
  return enc(`${h}.${p}.${b64url(sig)}`);
}

async function sha256Hex(bytes) {
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  let hex = "";
  for (const b of new Uint8Array(buf)) hex += b.toString(16).padStart(2, "0");
  return hex;
}

function bytesToHex(bytes) {
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return hex;
}

const FAKE_CERT = enc("FAKE-CERT-DER-BYTES-FOR-TESTING");
let FAKE_CERT_SHA;

async function goodClaims({ nonce = null } = {}) {
  if (!FAKE_CERT_SHA) FAKE_CERT_SHA = await sha256Hex(FAKE_CERT);
  const nonces = nonce ? [nonce, FAKE_CERT_SHA] : [FAKE_CERT_SHA];
  return {
    iss: GCP_ISSUER,
    aud: ["quill-cloud"],
    exp: Math.floor(Date.now() / 1000) + 600,
    dbgstat: "disabled-since-boot",
    swname: "CONFIDENTIAL_SPACE",
    secboot: true,
    hwmodel: "GCP_AMD_SEV",
    submods: {
      container: {
        image_digest: "sha256:abc123",
        image_reference: "us-central1-docker.pkg.dev/proj/repo/img:tag",
      },
    },
    tls_cert_sha256: FAKE_CERT_SHA,
    eat_nonce: nonces,
  };
}

// ---- happy path --------------------------------------------------------

test("verify: happy path returns GatewayAttestation", async () => {
  const kp = await genKeypair();
  const jwks = { keys: [await publicJwk(kp)] };
  const nonce = "deadbeef".repeat(4);
  const jwt = await makeJwt(kp, await goodClaims({ nonce }));
  const policy = {
    audience: "quill-cloud",
    imageDigest: "sha256:abc123",
    imageReference: "us-central1-docker.pkg.dev/proj/repo/img:tag",
  };
  const result = await verifyGatewayAttestation(jwt, {
    policy, nonceHex: nonce, tlsCertDer: FAKE_CERT, jwks,
  });
  assert.equal(result.imageDigest, "sha256:abc123");
  assert.equal(result.nonce, nonce);
  assert.equal(result.audience, "quill-cloud");
  assert.equal(result.issuer, GCP_ISSUER);
});

for (const [field, otherPin] of [
  ["image_digest", { imageReference: "us-central1-docker.pkg.dev/proj/repo/img:tag" }],
  ["image_reference", { imageDigest: "sha256:abc123" }],
]) {
  test(`verify: unpinned ${field} rejects non-string claims`, async () => {
    const kp = await genKeypair();
    const jwks = { keys: [await publicJwk(kp)] };
    for (const value of [7, 0, {}, [], false]) {
      const claims = await goodClaims();
      claims.submods.container[field] = value;
      await assert.rejects(verifyGatewayAttestation(await makeJwt(kp, claims), {
        policy: { audience: "quill-cloud", imageDigest: null, imageReference: null, ...otherPin },
        tlsCertDer: FAKE_CERT, jwks,
      }), (error) => {
        assert.ok(error instanceof AttestationVerificationError);
        assert.match(error.message, /must be strings/);
        return true;
      });
    }
  });

  test(`verify: absent unpinned ${field} returns a string`, async () => {
    const kp = await genKeypair();
    const claims = await goodClaims();
    delete claims.submods.container[field];
    const result = await verifyGatewayAttestation(await makeJwt(kp, claims), {
      policy: { audience: "quill-cloud", imageDigest: null, imageReference: null, ...otherPin },
      tlsCertDer: FAKE_CERT, jwks: { keys: [await publicJwk(kp)] },
    });
    assert.equal(field === "image_digest" ? result.imageDigest : result.imageReference, "");
  });
}

test("verify: validated release policy matches exact JWT pins", async () => {
  const kp = await genKeypair();
  const claims = await goodClaims();
  claims.submods.container.image_digest = `sha256:${"ab".repeat(32)}`;
  const policy = await policyFromTrustRelease({ release: claims.submods.container });
  const result = await verifyGatewayAttestation(await makeJwt(kp, claims), {
    policy, tlsCertDer: FAKE_CERT, jwks: { keys: [await publicJwk(kp)] },
  });
  assert.equal(result.imageDigest, policy.imageDigest);
  assert.equal(result.imageReference, policy.imageReference);
});

test("verify: works when aud is a string not a list (RFC 7519)", async () => {
  const kp = await genKeypair();
  const jwks = { keys: [await publicJwk(kp)] };
  const claims = { ...(await goodClaims()), aud: "quill-cloud" };
  const jwt = await makeJwt(kp, claims);
  const result = await verifyGatewayAttestation(jwt, {
    policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null },
    tlsCertDer: FAKE_CERT, jwks,
  });
  assert.equal(result.audience, "quill-cloud");
});

test("verify: exporter binding passes with fresh nonce and distinct exporter", async () => {
  const kp = await genKeypair();
  const jwks = { keys: [await publicJwk(kp)] };
  const nonce = "ab".repeat(EXPORTER_LENGTH);
  const tlsExporter = new Uint8Array(EXPORTER_LENGTH).fill(7);
  const claims = await goodClaims({ nonce });
  claims.eat_nonce.push(bytesToHex(tlsExporter));
  const jwt = await makeJwt(kp, claims);
  const result = await verifyGatewayAttestation(jwt, {
    policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null },
    nonceHex: nonce,
    tlsCertDer: FAKE_CERT,
    tlsExporter,
    jwks,
  });
  assert.equal(result.nonce, nonce);
});

// ---- failure modes -----------------------------------------------------

test("verify: malformed JWT (wrong segment count) raises", async () => {
  await assert.rejects(
    verifyGatewayAttestation(enc("only.two"), { policy: { audience: "x", imageDigest: "sha256:abc123", imageReference: null }, jwks: { keys: [] } }),
    /3 JWT segments/,
  );
});

test("verify: bad base64 in JWT raises", async () => {
  await assert.rejects(
    verifyGatewayAttestation(enc("!!!.???.@@@"), { policy: { audience: "x", imageDigest: "sha256:abc123", imageReference: null }, jwks: { keys: [] } }),
    /invalid JWT/,
  );
});

test("verify: unsupported alg raises", async () => {
  const kp = await genKeypair();
  const jwt = await makeJwt(kp, await goodClaims(), { alg: "HS256" });
  await assert.rejects(
    verifyGatewayAttestation(jwt, { policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null }, jwks: { keys: [await publicJwk(kp)] } }),
    /unsupported JWT alg/,
  );
});

test("verify: missing kid in JWKS raises", async () => {
  const kp = await genKeypair();
  const jwt = await makeJwt(kp, await goodClaims(), { kid: "missing-kid" });
  await assert.rejects(
    verifyGatewayAttestation(jwt, { policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null }, jwks: { keys: [await publicJwk(kp, "other")] } }),
    /no JWK with kid/,
  );
});

test("verify: signature mismatch raises (JWT signed by A, JWKS has B)", async () => {
  const kpA = await genKeypair();
  const kpB = await genKeypair();
  const jwt = await makeJwt(kpA, await goodClaims());
  await assert.rejects(
    verifyGatewayAttestation(jwt, { policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null }, jwks: { keys: [await publicJwk(kpB)] } }),
    /signature/,
  );
});

test("verify: expired JWT raises", async () => {
  const kp = await genKeypair();
  const claims = { ...(await goodClaims()), exp: Math.floor(Date.now() / 1000) - 60 };
  const jwt = await makeJwt(kp, claims);
  await assert.rejects(
    verifyGatewayAttestation(jwt, { policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null }, jwks: { keys: [await publicJwk(kp)] } }),
    /expired/,
  );
});

for (const exp of [undefined, "soon", true]) {
  test(`verify: invalid expiration ${String(exp)} raises`, async () => {
    const kp = await genKeypair();
    const claims = await goodClaims();
    if (exp === undefined) delete claims.exp;
    else claims.exp = exp;
    const jwt = await makeJwt(kp, claims);
    await assert.rejects(
      verifyGatewayAttestation(jwt, {
        policy: { audience: "quill-cloud", imageDigest: "sha256:abc123" },
        jwks: { keys: [await publicJwk(kp)] },
      }),
      /valid expiration/,
    );
  });
}

for (const field of ["dbgstat", "swname", "secboot", "hwmodel"]) {
  test(`verify: missing production claim ${field} raises`, async () => {
    const kp = await genKeypair();
    const claims = await goodClaims();
    delete claims[field];
    const jwt = await makeJwt(kp, claims);
    await assert.rejects(
      verifyGatewayAttestation(jwt, {
        policy: { audience: "quill-cloud", imageDigest: "sha256:abc123" },
        jwks: { keys: [await publicJwk(kp)] },
      }),
      AttestationVerificationError,
    );
  });
}

test("verify: debug workload requires explicit development opt-out", async () => {
  const kp = await genKeypair();
  const claims = { ...(await goodClaims()), dbgstat: "enabled" };
  const jwt = await makeJwt(kp, claims);
  const jwks = { keys: [await publicJwk(kp)] };
  await assert.rejects(
    verifyGatewayAttestation(jwt, { policy: { audience: "quill-cloud", imageDigest: "sha256:abc123" }, jwks }),
    /disabled-since-boot/,
  );
  const result = await verifyGatewayAttestation(jwt, {
    policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", allowDebug: true },
    jwks,
  });
  assert.equal(result.rawClaims.dbgstat, "enabled");
});

test("verify: invalid audience shape raises", async () => {
  const kp = await genKeypair();
  const claims = { ...(await goodClaims()), aud: { "quill-cloud": true } };
  const jwt = await makeJwt(kp, claims);
  await assert.rejects(
    verifyGatewayAttestation(jwt, {
      policy: { audience: "quill-cloud", imageDigest: "sha256:abc123" },
      jwks: { keys: [await publicJwk(kp)] },
    }),
    /aud must/,
  );
});

test("verify: wrong issuer raises", async () => {
  const kp = await genKeypair();
  const claims = { ...(await goodClaims()), iss: "https://evil.example/issuer" };
  const jwt = await makeJwt(kp, claims);
  await assert.rejects(
    verifyGatewayAttestation(jwt, { policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null }, jwks: { keys: [await publicJwk(kp)] } }),
    /issuer/,
  );
});

test("verify: wrong audience raises", async () => {
  const kp = await genKeypair();
  const claims = { ...(await goodClaims()), aud: ["someone-else"] };
  const jwt = await makeJwt(kp, claims);
  await assert.rejects(
    verifyGatewayAttestation(jwt, { policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null }, jwks: { keys: [await publicJwk(kp)] } }),
    /audience/,
  );
});

test("verify: image_digest mismatch raises", async () => {
  const kp = await genKeypair();
  const jwt = await makeJwt(kp, await goodClaims());
  await assert.rejects(
    verifyGatewayAttestation(jwt, {
      policy: { audience: "quill-cloud", imageDigest: "sha256:DIFFERENT", imageReference: null },
      tlsCertDer: FAKE_CERT, jwks: { keys: [await publicJwk(kp)] },
    }),
    /image_digest mismatch/,
  );
});

test("verify: image_reference mismatch raises", async () => {
  const kp = await genKeypair();
  const jwt = await makeJwt(kp, await goodClaims());
  await assert.rejects(
    verifyGatewayAttestation(jwt, {
      policy: { audience: "quill-cloud", imageDigest: null, imageReference: "europe-docker.pkg.dev/x/y/z:t" },
      tlsCertDer: FAKE_CERT, jwks: { keys: [await publicJwk(kp)] },
    }),
    /image_reference mismatch/,
  );
});

test("verify: missing nonce echo raises (replay defense)", async () => {
  const kp = await genKeypair();
  const jwt = await makeJwt(kp, await goodClaims()); // no caller nonce in claims
  await assert.rejects(
    verifyGatewayAttestation(jwt, {
      policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null },
      nonceHex: "expected-nonce-hex",
      tlsCertDer: FAKE_CERT,
      jwks: { keys: [await publicJwk(kp)] },
    }),
    /nonce/,
  );
});

test("verify: exporter binding raises when exporter is absent from nonces", async () => {
  const kp = await genKeypair();
  const nonce = "cd".repeat(EXPORTER_LENGTH);
  const jwt = await makeJwt(kp, await goodClaims({ nonce }));
  await assert.rejects(
    verifyGatewayAttestation(jwt, {
      policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null },
      nonceHex: nonce,
      tlsCertDer: FAKE_CERT,
      tlsExporter: new Uint8Array(EXPORTER_LENGTH).fill(8),
      jwks: { keys: [await publicJwk(kp)] },
    }),
    /TLS exporter/,
  );
});

test("verify: exporter binding requires a fresh nonce", async () => {
  const kp = await genKeypair();
  const tlsExporter = new Uint8Array(EXPORTER_LENGTH).fill(9);
  const claims = await goodClaims();
  claims.eat_nonce.push(bytesToHex(tlsExporter));
  const jwt = await makeJwt(kp, claims);
  await assert.rejects(
    verifyGatewayAttestation(jwt, {
      policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null },
      tlsCertDer: FAKE_CERT,
      tlsExporter,
      jwks: { keys: [await publicJwk(kp)] },
    }),
    /fresh nonce required with exporter binding/,
  );
});

test("verify: exporter binding rejects single-slot relay nonce", async () => {
  const kp = await genKeypair();
  const tlsExporter = new Uint8Array(EXPORTER_LENGTH).fill(10);
  const exporterHex = bytesToHex(tlsExporter);
  const jwt = await makeJwt(kp, await goodClaims({ nonce: exporterHex }));
  await assert.rejects(
    verifyGatewayAttestation(jwt, {
      policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null },
      nonceHex: exporterHex,
      tlsCertDer: FAKE_CERT,
      tlsExporter,
      jwks: { keys: [await publicJwk(kp)] },
    }),
    /distinct/,
  );
});

test("verify: missing cert binding raises", async () => {
  const kp = await genKeypair();
  const claims = await goodClaims();
  delete claims.tls_cert_sha256;
  claims.eat_nonce = []; // also no cert sha in nonces
  const jwt = await makeJwt(kp, claims);
  await assert.rejects(
    verifyGatewayAttestation(jwt, {
      policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null },
      tlsCertDer: FAKE_CERT, jwks: { keys: [await publicJwk(kp)] },
    }),
    /TLS cert/,
  );
});

test("verify: JWT cert sha mismatch with actual TLS cert raises", async () => {
  const kp = await genKeypair();
  const claims = await goodClaims();
  claims.tls_cert_sha256 = "0".repeat(64); // wrong cert
  claims.eat_nonce = ["0".repeat(64)];
  const jwt = await makeJwt(kp, claims);
  await assert.rejects(
    verifyGatewayAttestation(jwt, {
      policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null },
      tlsCertDer: FAKE_CERT, jwks: { keys: [await publicJwk(kp)] },
    }),
    /TLS cert mismatch/,
  );
});

test("verify: explicit policy.certSha256 mismatch raises", async () => {
  const kp = await genKeypair();
  const jwt = await makeJwt(kp, await goodClaims());
  await assert.rejects(
    verifyGatewayAttestation(jwt, {
      policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null, certSha256: "0".repeat(64) },
      tlsCertDer: FAKE_CERT, jwks: { keys: [await publicJwk(kp)] },
    }),
    /policy pin/,
  );
});

// ---- policyFromTrustRelease -------------------------------------------

test("policyFromTrustRelease pulls digest + reference from release dict", async () => {
  const policy = await policyFromTrustRelease({
    release: {
      image_digest: `sha256:${"b".repeat(64)}`,
      accepted_image_digests: [`sha256:${"a".repeat(64)}`, `sha256:${"b".repeat(64)}`],
      image_reference: "us-central1-docker.pkg.dev/p/r/i:tag",
      accepted_image_references: [
        "us-central1-docker.pkg.dev/p/r/i:old",
        "us-central1-docker.pkg.dev/p/r/i:tag",
      ],
    },
  });
  assert.equal(policy.imageDigest, `sha256:${"b".repeat(64)}`);
  assert.deepEqual(policy.imageDigests, [`sha256:${"a".repeat(64)}`, `sha256:${"b".repeat(64)}`]);
  assert.equal(policy.imageReference, "us-central1-docker.pkg.dev/p/r/i:tag");
  assert.deepEqual(policy.imageReferences, [
    "us-central1-docker.pkg.dev/p/r/i:old",
    "us-central1-docker.pkg.dev/p/r/i:tag",
  ]);
  assert.equal(policy.audience, "quill-cloud");
});

test("policyFromTrustRelease refuses a release with no image identity", async () => {
  // Previously this returned a policy with empty accepted lists, which made
  // both image checks no-op and downgraded verification to "some Confidential
  // Space workload" without surfacing an error. See attestation-properties.test.js.
  await assert.rejects(
    () => policyFromTrustRelease({ release: {} }),
    /pins no image identity/,
  );
});

test("verify: rollout policy accepts any published image", async () => {
  const kp = await genKeypair();
  const jwt = await makeJwt(kp, await goodClaims());
  const result = await verifyGatewayAttestation(jwt, {
    policy: {
      audience: "quill-cloud",
      imageDigest: "sha256:new",
      imageDigests: ["sha256:abc123", "sha256:new"],
      imageReference: "us-central1-docker.pkg.dev/proj/repo/img:new",
      imageReferences: [
        "us-central1-docker.pkg.dev/proj/repo/img:tag",
        "us-central1-docker.pkg.dev/proj/repo/img:new",
      ],
    },
    jwks: { keys: [await publicJwk(kp)] },
  });
  assert.equal(result.imageDigest, "sha256:abc123");
});

test("AttestationVerificationError exposes name", () => {
  const e = new AttestationVerificationError("x");
  assert.equal(e.name, "AttestationVerificationError");
  assert.equal(e.message, "x");
});

test("Boundary audit: JWT header and claims must be records", async () => {
  const kp = await genKeypair();
  const jwks = { keys: [await publicJwk(kp)] };
  const policy = { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null };
  for (const payload of [null, [], 7]) {
    await assert.rejects(verifyGatewayAttestation(await makeJwt(kp, payload), { policy, jwks }),
      (error) => error instanceof AttestationVerificationError && /header and claims must be objects/.test(error.message));
  }
  const jwt = await makeJwt(kp, await goodClaims());
  const parts = new TextDecoder().decode(jwt).split(".");
  parts[0] = b64url(enc("null"));
  await assert.rejects(verifyGatewayAttestation(parts.join("."), { policy, jwks }), /header and claims must be objects/);
});

test("Boundary audit: JWKS fetched and supplied keys must be records", async () => {
  const kp = await genKeypair();
  const policy = { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null };
  const jwt = await makeJwt(kp, await goodClaims());
  for (const keys of [[null], [[]], "bad"]) {
    await assert.rejects(verifyGatewayAttestation(jwt, { policy, jwks: { keys } }),
      (error) => error instanceof AttestationVerificationError && /keys must be objects/.test(error.message));
    await assert.rejects(verifyGatewayAttestation(jwt, {
      policy, fetchImpl: async () => new Response(JSON.stringify({ keys })),
    }), (error) => error instanceof AttestationVerificationError && /JWKS response/.test(error.message));
  }
});

// ---- the fetch of the key set, with a signal and without one ----------------

/** A stream that gives what `pull` puts into it, and counts what is asked of it. */
function counted(pull = () => {}) {
  const counts = { pulls: 0, cancellations: 0 };
  const stream = new ReadableStream({
    pull(controller) { counts.pulls++; return pull(controller); },
    cancel() { counts.cancellations++; },
  }, { highWaterMark: 0 });
  return { counts, stream };
}
/** A document that gets as far as the fetch of the key set. */
const unchecked = [b64url(enc("{}")), b64url(enc("{}")), ""].join(".");
const fetchedWith = (fetchImpl, signal, document = unchecked) => verifyGatewayAttestation(document, {
  policy: { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null }, tlsCertDer: FAKE_CERT, fetchImpl, signal,
});
const reason = { unit: "no Error" };
const isReason = (error) => error === reason;

test("key set: a signal that has fired already calls no fetch", async () => {
  let calls = 0;
  await assert.rejects(fetchedWith(() => { calls++; return Response.json({ keys: [] }); }, AbortSignal.abort(reason)), isReason);
  assert.equal(calls, 0);
});

test("key set: an abort gives its stream back, and nothing more is asked of it", { timeout: 10_000 }, async () => {
  const stop = new AbortController();
  let late;
  const { counts, stream } = counted((controller) => {
    stop.abort(reason);
    return new Promise((resolve) => {
      late = () => {
        try { controller.enqueue(enc("{}")); } catch { /* it has been cancelled */ }
        resolve();
      };
    });
  });
  await assert.rejects(fetchedWith(async () => new Response(stream), stop.signal), isReason);
  assert.deepEqual(counts, { pulls: 1, cancellations: 1 });
  late();
  await new Promise(setImmediate);
  assert.deepEqual(counts, { pulls: 1, cancellations: 1 });
});

test("key set: an abort does not wait for a fetch that does not listen, and gives its late answer back", { timeout: 10_000 }, async () => {
  const stop = new AbortController();
  let answer;
  const held = () => { stop.abort(reason); return new Promise((resolve) => { answer = resolve; }); };
  await assert.rejects(fetchedWith(held, stop.signal), isReason);
  const { counts, stream } = counted();
  answer(new Response(stream));
  await new Promise(setImmediate);
  assert.deepEqual(counts, { pulls: 0, cancellations: 1 });
});

test("key set: an answer that is no success is given back unread", async () => {
  for (const signal of [null, new AbortController().signal]) {
    const { counts, stream } = counted();
    const others = [undefined, null, {}, { cancel() {} }, { cancel() { throw new Error("unit"); } }];
    for (const answer of [new Response(stream, { status: 503 }), ...others.map((body) => ({ ok: false, status: 503, body }))]) {
      await assert.rejects(fetchedWith(async () => answer, signal),
        (error) => error instanceof AttestationVerificationError && /JWKS fetch returned HTTP 503/.test(error.message));
    }
    assert.deepEqual(counts, { pulls: 0, cancellations: 1 });
  }
});

test("key set: it is read the same with a signal and without one, from a stream or from what stands in for a Response", async () => {
  const kp = await genKeypair();
  const kid = "cl\u00e9"; // two bytes for one letter
  const jwks = { keys: [await publicJwk(kp, kid)] };
  const jwt = await makeJwt(kp, await goodClaims(), { kid });
  const bytes = enc(JSON.stringify(jwks));
  const inParts = (all) => new Response(new ReadableStream({
    start(controller) {
      for (const byte of all) controller.enqueue(Uint8Array.of(byte));
      controller.close();
    },
  }));
  for (const signal of [null, new AbortController().signal]) {
    for (const answer of [
      () => inParts(bytes), () => inParts([0xef, 0xbb, 0xbf, ...bytes]), // a byte order mark
      () => ({ ok: true, json: async () => jwks }), () => ({ ok: true, body: {}, json: async () => jwks }),
    ]) assert.equal((await fetchedWith(async () => answer(), signal, jwt)).issuer, GCP_ISSUER);
    // No JSON at all, and a set with half a letter behind it.
    for (const all of [enc("no"), [...bytes, 0xc3]]) await assert.rejects(fetchedWith(async () => inParts(all), signal, jwt), SyntaxError);
  }
});

test("key set: a fetch of the caller's is enough where there is no global Response and no Blob", async (t) => {
  const kp = await genKeypair();
  const [jwt, jwks] = [await makeJwt(kp, await goodClaims()), { keys: [await publicJwk(kp)] }];
  const answer = () => ({
    ok: true, json: async () => jwks,
    body: new ReadableStream({ start(controller) { controller.enqueue(enc(JSON.stringify(jwks))); controller.close(); } }),
  });
  for (const name of ["Response", "Blob"]) {
    const own = Object.getOwnPropertyDescriptor(globalThis, name);
    if (own) t.after(() => Object.defineProperty(globalThis, name, own)); // `node --no-experimental-fetch` has no Response
    delete globalThis[name];
  }
  for (const signal of [null, new AbortController().signal]) {
    assert.equal((await fetchedWith(async () => answer(), signal, jwt)).issuer, GCP_ISSUER);
  }
});

test("Boundary audit: RSA JWK fields must be strings", async () => {
  const kp = await genKeypair();
  const jwk = await publicJwk(kp);
  const policy = { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null };
  await assert.rejects(verifyGatewayAttestation(await makeJwt(kp, await goodClaims()), {
    policy, jwks: { keys: [{ ...jwk, n: [] }] },
  }), /RSA JWK n and e must be strings/);
});

test("Boundary audit: attestation nested records and nonce shape", async () => {
  const kp = await genKeypair();
  const jwks = { keys: [await publicJwk(kp)] };
  const policy = { audience: "quill-cloud", imageDigest: "sha256:abc123", imageReference: null };
  for (const submods of [[], null, { container: [] }, { container: null }]) {
    await assert.rejects(verifyGatewayAttestation(await makeJwt(kp, { ...await goodClaims(), submods }), { policy, jwks }),
      /submods.container must be an object/);
  }
  await assert.rejects(verifyGatewayAttestation(await makeJwt(kp, { ...await goodClaims(), eat_nonce: {} }), { policy, jwks }),
    /nonces must be a string or array/);
});
