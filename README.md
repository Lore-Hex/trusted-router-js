# TrustedRouter JavaScript SDK and CLI

[![npm version](https://img.shields.io/npm/v/@lore-hex/trusted-router?logo=npm)](https://www.npmjs.com/package/@lore-hex/trusted-router)
[![npm downloads](https://img.shields.io/npm/dm/@lore-hex/trusted-router?logo=npm)](https://www.npmjs.com/package/@lore-hex/trusted-router)
[![CI](https://github.com/Lore-Hex/trusted-router-js/actions/workflows/ci.yml/badge.svg)](https://github.com/Lore-Hex/trusted-router-js/actions/workflows/ci.yml)
[![TypeScript types](https://img.shields.io/badge/types-included-3178c6?logo=typescript&logoColor=white)](https://www.npmjs.com/package/@lore-hex/trusted-router)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Verifiable trust](https://img.shields.io/badge/trust-attested-16a34a)](https://trust.trustedrouter.com)

The included TypeScript declarations are verified in CI with consumer type tests, declaration export sync, and attw/publint package checks.

OpenAI-compatible JS/TS client for [TrustedRouter](https://trustedrouter.com) —
the hosted, attested LLM router that lets you point one OpenAI-shaped client
at every provider (Anthropic, OpenAI, Google Vertex, Gemini, DeepSeek,
Mistral, Cerebras) and *prove* the prompt path doesn't log.

- Inference API: `https://api.trustedrouter.com/v1`
- Control API: `https://trustedrouter.com/v1`
- Trust release: `https://trust.trustedrouter.com`
- Source: `https://github.com/Lore-Hex/trusted-router-js`
- License: Apache-2.0

```bash
npm install @lore-hex/trusted-router
```

Runs on Node 20+, Deno, Bun, and modern browsers — no native deps. The
attestation verifier uses the WebCrypto SubtleCrypto API.

## Get a key

```bash
npx -y trustedrouter@latest login
```

It prints a sign-in link. After you sign in and approve, the key is written to
`.env` (or `.env.local` if you have one), and that name is added to
`.gitignore` unless git ignores it already. In a terminal the command opens the
link if it can and waits. In CI and for coding agents it prints the link and
ends; the agent shows you the link and runs the same command again after you
approve. `--wait` and `--no-wait` choose between the two.

Use the key at `https://api.trustedrouter.com/v1` and start with
`anthropic/claude-haiku-5.5`. Change its limit or revoke it at
https://trustedrouter.com/console/api-keys.

## Command-line interface

The same npm package includes the official `trustedrouter` CLI. Install it
globally, run it once with `npx -y trustedrouter@latest` (a small package that
only starts this CLI), or keep it as a project dependency:

```bash
npm install --global @lore-hex/trusted-router
export TRUSTEDROUTER_API_KEY="sk-tr-v1-..."

trustedrouter chat "Explain confidential computing in one paragraph"
printf '%s\n' 'Summarize this input' | trustedrouter chat - --stream
trustedrouter models --json
trustedrouter providers --json
trustedrouter regions --json
trustedrouter trust --json
trustedrouter attest --verify --json
trustedrouter attest --session --json

# No global install:
npx -y trustedrouter@latest models --json
```

`chat` accepts a positional prompt, an explicit `-`, or piped stdin when the
prompt is omitted. Stdin must be valid UTF-8, is capped at 8 MiB, and preserves
its leading/trailing whitespace. It defaults to `trustedrouter/auto`; use
`--model` and `--max-tokens` to override that. `--stream --json` emits one
compact JSONL `chat.delta` record per non-empty text delta followed by
`chat.done`. Compact JSON and JSONL recursively sort object keys so byte output
is deterministic.

Every non-streaming command success in `--json` mode has the stable shape
`{"command":"...","data":...,"ok":true}`, except `login --json`, which emits
`{"status":"waiting","link":...,"next":...}` or
`{"status":"ready","env_file":...,"base_url":...,"model":...}`; when waiting,
it prints two lines on stdout: `{"status":"waiting","link":...}` and then the
ready object. Errors go only to stderr as
`{"error":{"message":"...","type":"..."},"ok":false}`, with `status_code` and
`request_id` when available. Exit codes are stable by family: `0` success, `1`
API/runtime/timeout failure, `2` usage/input error, and `3`
authentication/permission failure.

`attest --verify` sends a fresh nonce and checks the document's signature,
workload identity, and nonce echo against the published trust release; like
`verifyGatewayAttestationDocument()`, it reports `binding: "none"`.
`attest --session` additionally binds the check to the live connection's TLS
exporter and runs a same-socket follow-up challenge.

The CLI reads `TRUSTEDROUTER_API_KEY` (or the legacy `TR_API_KEY`) and never
accepts a bearer as a command-line argument, where it could leak through shell
history or the process list. `login` never prints the key. Optional deployment
overrides are `TRUSTEDROUTER_BASE_URL`, `TRUSTEDROUTER_CONTROL_BASE_URL`, and
`TRUSTEDROUTER_WORKSPACE_ID`; `TR_BASE_URL` remains a legacy base-URL alias.
Explicit `--help` output is always plain text, even alongside `--json`. Run
`trustedrouter --help` or `trustedrouter login --help` for the complete command
reference. Invoking `trustedrouter` with no arguments runs `login` when no key
is in the environment, or prints help otherwise.

## Quick start

```js
import { TrustedRouter, AUTO_MODEL } from "@lore-hex/trusted-router";

const client = new TrustedRouter({ apiKey: "sk-tr-v1-..." });

const resp = await client.chatCompletions({
  model: AUTO_MODEL,                  // "trustedrouter/auto" — multi-provider failover
  messages: [{ role: "user", content: "hello" }],
});

console.log(resp.choices[0].message.content);
```

`chatCompletions(...)` defaults to `AUTO_MODEL` when `model` is omitted.

## Routing, privacy, and orchestration

The package exports stable aliases for normal routing (`AUTO_MODEL`,
`FAST_MODEL`), privacy (`ZDR_MODEL`, `E2E_MODEL`, `CONFIDENTIAL_MODEL`,
`EU_MODEL`, `US_MODEL`), and named orchestration models including
`SOCRATES_MODEL`, `PROMETHEUS_MODEL`, `ZEUS_MODEL`, and `ATHENA_MODEL`.

Use `ProviderPreferences` when privacy or US provider jurisdiction must remain
a hard routing requirement with an explicit model. Use `EU_MODEL` for the
EU-focused routing pool:

```js
import { ProviderPreferences, TrustedRouter } from "@lore-hex/trusted-router";
import { policyFromTrustRelease } from "@lore-hex/trusted-router/attestation";

// The explicit Confidential level needs Node and a policy that pins the gateway's
// image. "Attestation verification" below says what the policy is for.
const gatewayPolicy = await policyFromTrustRelease();
const client = new TrustedRouter({ apiKey: "sk-tr-v1-...", gatewayPolicy });

const response = await client.chatCompletions({
  model: "z-ai/glm-5.2",
  messages: [{ role: "user", content: "Review this contract." }],
  provider: ProviderPreferences.confidential(),
});
```

All five atomic orchestration primitives have typed builders with matching
wire formats across the official SDKs: `fusionTool` (Synth), `advisorTool`,
`selectorTool`, `mapReduceTool`, and `subagentTool`.

## Cost allocation tags

Attach up to 50 AWS-style string tags to any inference request. Tags remain
outside model prompts and provider payloads and appear in TrustedRouter
generation and activity metadata.

```js
const response = await client.chatCompletions({
  model: "trustedrouter/zdr",
  messages: [{ role: "user", content: "Summarize this contract." }],
  tags: {
    environment: "production",
    team: "legal",
    "cost-center": "legal-01",
  },
  user: "user_123",
  session_id: "matter_456",
});
```

The same `tags`, `user`, `session_id`, and `trace` fields work with Responses,
Messages, and Embeddings. Request tags override API key default tags with the
same key.

## Node TLS session verification

G6 TLS session pinning uses Node TLS sockets, so import it from the Node-only
session subpath rather than the browser-safe package root:

```js
import {
  verifyGatewaySession,
  fetchAttestationAgain,
} from "@lore-hex/trusted-router/session";
```

`session.attestation` and every follow-up report `binding: "tls-exporter"`.
`fetchAttestationAgain(session)` re-fetches and verifies the document over the
already-pinned socket and returns a verified `GatewayAttestation`. This is a
return-type change from the earlier raw `Uint8Array`; an HTTP 200 alone is no
longer exposed as though it were a trusted follow-up.

## Fusion

Fan a request across a panel of models and let a judge model pick or synthesize
one answer. `fusion(...)` returns the same OpenAI-shape `chat.completion` as
`chatCompletions`. `FUSION_FREEDOM_PANEL` / `FUSION_FREEDOM_FALLBACK_JUDGES` are
the recommended most-permissive configuration.

```js
import {
  TrustedRouter,
  FUSION_FREEDOM_PANEL,
  FUSION_FREEDOM_FALLBACK_JUDGES,
} from "@lore-hex/trusted-router";

const client = new TrustedRouter({ apiKey: "sk-tr-v1-..." });

const resp = await client.fusion({
  messages: [{ role: "user", content: "explain how mRNA vaccines work" }],
  analysisModels: FUSION_FREEDOM_PANEL,   // the panel
  // omit selectionStrategy to use synthesize_non_refusals
  fallbackJudges: FUSION_FREEDOM_FALLBACK_JUDGES, // tried in order if a judge refuses/fails
});

console.log(resp.choices[0].message.content);
```

Or attach `fusionTool(...)` to any chat call yourself. `preset: "quality"` or
`"budget"` picks a built-in panel.

## Browser sign-in / delegated keys

Browser apps should not ask users to paste a full TrustedRouter key. Use
the OAuth/PKCE delegation flow to mint a limited inference key for your app,
then store that delegated key in browser storage.

```js
import { TrustedRouter } from "@lore-hex/trusted-router";

const tr = new TrustedRouter();

// Sign-in button handler.
const auth = await tr.createOAuthAuthorization({
  callbackUrl: `${location.origin}/auth/callback`,
  keyLabel: "Lore Web",
  limit: "5",
  usageLimitType: "monthly",
});

sessionStorage.setItem("tr_oauth", JSON.stringify({
  state: auth.state,
  codeVerifier: auth.codeVerifier,
}));
location.assign(auth.url);
```

On the callback page:

```js
const params = new URLSearchParams(location.search);
const saved = JSON.parse(sessionStorage.getItem("tr_oauth") || "{}");
if (params.get("state") !== saved.state) throw new Error("OAuth state mismatch");

const { key } = await new TrustedRouter().exchangeOAuthKey({
  code: params.get("code"),
  codeVerifier: saved.codeVerifier,
});

localStorage.setItem("tr_delegated_key", key);
```

`createOAuthAuthorization(...)` generates an RFC7636 S256 PKCE verifier and
challenge locally. `exchangeOAuthKey(...)` posts only the one-time code and
verifier, and deliberately omits any existing bearer key.

## Sign in with TrustedRouter

Profile-scoped identities may include `company_affiliations`, a typed array of
company name, funding organization, domain, optional founding year, and source
evidence. These are exact verified-email domain matches to company directories,
not employment verification or investor endorsement. Missing claims and null
founding years are normal; never require an affiliation for general sign-in.

For browser SPAs, `BrowserOAuthFlow` (from `@lore-hex/trusted-router/oauth`)
wraps the lower-level helpers above: `initiate(...)` builds the authorize URL
and stashes `{ state, codeVerifier }` in `sessionStorage`, and
`handleCallback(...)` validates `state`, exchanges the `code`, and returns the
delegated `key` + verified `identity`. Then `client.userInfo()` reads the
signed-in user.

```js
import { TrustedRouter } from "@lore-hex/trusted-router";
import { BrowserOAuthFlow } from "@lore-hex/trusted-router/oauth";

const flow = new BrowserOAuthFlow(`${location.origin}/auth/callback`, {
  client: new TrustedRouter(),
});

// sign-in button:
const { url } = await flow.initiate({ keyLabel: "My App", limit: "5" });
location.assign(url);

// on /auth/callback (reads location.search; throws on state mismatch):
const { key, identity } = await flow.handleCallback();
localStorage.setItem("tr_delegated_key", key);

// later:
const { data } = await new TrustedRouter({ apiKey: key }).userInfo();
```

Full flow, endpoints, and security notes:
[Sign in with TrustedRouter](https://github.com/Lore-Hex/quill-router/blob/main/docs/sign-in-with-trustedrouter.md).

## Streaming

```js
for await (const token of client.chatCompletionsText({
  messages: [{ role: "user", content: "Write a haiku" }],
})) {
  process.stdout.write(token);
}
```

`chatCompletionsChunks(...)` yields the raw OpenAI `chat.completion.chunk`
objects (with `finish_reason`, `model`, `id`) when you need more than just
the text delta. `chatCompletionsRawStream(...)` yields the underlying SSE
bytes — useful if you're writing an HTTP relay that doesn't want to parse.

## Inference endpoint and failover

Inference calls default to `DEFAULT_API_BASE_URL`. The default client probes
the published US Central, US East, and Europe gateways in parallel on its first
inference request, pins the lowest-latency healthy region, and keeps the other
regions plus the global apex as idempotent failover targets. Reuse one client to
retain region affinity and connection pooling, reuse DNS results, and improve
prompt-cache locality. Set `regionalAffinity: false` to use only the global endpoint. A
custom `baseUrl` is never probed or rewritten. A custom `fetch` defaults
affinity off; opt in with `regionalAffinity: true` when its transport can reach
the public regional hosts. Pass `baseUrl` only for a custom inference endpoint
(e.g. a self-hosted gateway). Metadata,
OAuth, billing, credits, activity, and broadcast helpers use the control plane
at `DEFAULT_CONTROL_BASE_URL`; override it with `controlBaseUrl` only when you
need a custom control endpoint.

### Alias domains

The regions above all live under one name on one DNS provider, and the domain
sits above every cloud behind it. A zone that stops answering, a registrar
lock, or a resolver handing out a stale record takes the API down no matter how
many regions are healthy.

`ALIAS_API_BASE_URLS` — `api.allyrouter.com` and `api.uptimerouter.com` — are
exact aliases of the primary, on separate domains served by separate DNS
providers, resolving to the same attested enclaves. They sit at the end of the
candidate list, after the regional gateways, so a healthy deployment never
touches them. Nothing to configure; it is on by default.

Failover changes host only on connection failures and on `502`, `503`, or
`504`. A `500` means a server received and processed the request. You are not
charged twice for it — authorization is idempotent per `Idempotency-Key` and
settlement happens once — but the work would run a second time, so the answer
could differ and TrustedRouter pays the provider again. A 500 is retried on the
same host.

Aliases are used only for the default `baseUrl`. A custom one — a private
deployment, a test server, a regional pin — is never rewritten. Set
`regionalFailover: false` to keep every attempt on a single host.

## Typed errors

Every HTTP failure throws a typed subclass of `TrustedRouterError` so callers
can discriminate without inspecting status codes:

```js
import {
  TrustedRouter, RateLimitError, AuthenticationError,
  BadRequestError, EndpointNotSupportedError, InternalError,
} from "@lore-hex/trusted-router";

try {
  await client.chatCompletions({ messages: [...] });
} catch (err) {
  if (err instanceof RateLimitError) {
    await sleep((err.retryAfter ?? 5) * 1000);
  } else if (err instanceof AuthenticationError) {
    refreshKey();
  } else if (err instanceof BadRequestError) {
    console.warn("bad request:", err.message);
  } else if (err instanceof EndpointNotSupportedError) {
    disableOptionalFeature();
  } else if (err instanceof InternalError) {
    // auto-retried; still failing
  } else {
    throw err;
  }
}
```

All subclasses inherit `TrustedRouterError`.

Every error also carries `layer`, `source`, `provider`, and `requestId` when
the server supplies them, so retry logic can distinguish router failures from
provider failures without parsing human-readable messages.

## Automatic retries

By default the client retries `429` and `5xx` responses up to **2 times**
with exponential backoff + jitter (capped at 30s, honors `Retry-After`).
Disable with `maxRetries: 0`:

```js
const client = new TrustedRouter({ apiKey: "...", maxRetries: 0 });
```

Typed inference and control-plane mutation methods mint one idempotency key at
the logical call boundary and reuse it unchanged for every retry. The generic
`client.request(...)` and `client.rawRequest(...)` escape hatches deliberately
do not guess whether an arbitrary write is idempotent: pass `idempotencyKey`
explicitly if an unsafe method such as `POST` should be replayed after an
ambiguous transport failure or an ordinary retryable status. A failure known
to happen before any bytes were sent remains safe to retry without a key.

Regional failover applies only to inference routes and preserves the same
idempotency key when it advances to another healthy gateway. Control-plane
calls retry on the configured control host.

## Per-call extras

Every chat method (and `request()` for ad-hoc paths) accepts:

| Option | Purpose |
|---|---|
| `apiKey` | Override the instance bearer for this call only (threadsafe) |
| `extraHeaders` | Object of headers to merge in (trace IDs, custom routing) |
| `workspaceId` | Sets `X-TrustedRouter-Workspace` for workspace-scoped management calls |
| `idempotencyKey` | Supplies the replay key; typed mutations auto-mint one when omitted, while generic `request()` does not |
| `timeout` | Per-call timeout in milliseconds (uses `AbortController`) |

Your runtime's `fetch` has limits of its own: on Node, five minutes for the headers of a response, and again between
two parts of its body. They hold beside a longer `timeout`, too, and also with `0`, which only is no limit of the
SDK's. `messages()` and `responses()` are different, since they are not streamed: nothing arrives before the answer is
complete, and the gateway allows an answer an hour. So on Node both limits are an hour in each attempt of these two. A
`timeout` that you give them counts instead, for the whole call with all its attempts, and `0` is no limit at all. The
longest `timeout` is 2,147,483,647 ms, almost 25 days. `chatCompletions()` reads a stream for you, and a long answer
needs nothing more there.

That holds for Node's own `fetch` over an ordinary `Agent` of undici, or over an `EnvHttpProxyAgent`, as
`NODE_USE_ENV_PROXY` puts one there: Node's, or one that you made without limits or other options for its connections.
Whatever else your program puts in their place keeps its limits: a `fetchImpl`, another global `fetch`, or a global
dispatcher of another kind or with such options. (On Node before 26, importing undici 8 can put one there. An undici
that a bundler put into your program is another kind, too, if the bundler gave its classes new names.) Such a
dispatcher too gives up after five minutes, unless you set its limits, as in `setGlobalDispatcher(new Agent({
headersTimeout: 3_600_000, bodyTimeout: 3_600_000 }))`. Other runtimes keep their limits as well. With a
`gatewayPolicy`, inference goes over a connection of the SDK's own. Your `timeout` is then the only limit for the
answer; the check of the gateway before it has its own.

```js
await client.billingCheckout({
  amount: 25,
  paymentMethod: "stablecoin",
  idempotencyKey: `checkout-${userId}-${orderId}`, // never double-charge
});
```

## Attestation verification (the differentiator)

For private chat in Node, pass an independently trusted, non-debug GCP image
policy as `gatewayPolicy` to the client constructor. Normal inference methods
then verify the TLS socket before sending the API key or body. Every retry
uses a newly verified connection. A private alias, hostname or explicit
Confidential/Trusted floor without a policy is refused. Browsers cannot use
this Node TLS verifier; unsupported evidence is never retried over plain HTTPS.

Every TrustedRouter response is generated inside a Google Confidential Space
workload. The gateway's `/attestation` endpoint mints a Google-signed JWT
that commits to the workload image digest, image reference, your nonce, the
TLS leaf cert SHA-256, and the TLS exporter of the session that asked for it.
Verifying it proves the token came from the exact build the trust page
advertises. How much it proves about *your connection* depends on what you can
check, and every result says which with `binding`:

| `binding` | Verifier | What a pass adds to the token checks |
|---|---|---|
| `"tls-exporter"` | `verifyGatewaySession()` from `/session` (Node) | The token was minted inside your own TLS session, and that pinned socket is returned for your requests. |
| `"tls-cert"` | `verifyGatewayAttestation()` with `tlsCertDer` | The token commits to the certificate your connection presented. |
| `"none"` | `verifyGatewayAttestationDocument()` | Nothing about your connection. With your fresh nonce, a pinned build answered just now. |

The token checks are the same in all three: Google's RS256 signature, issuer,
audience, expiry, production Confidential Space claims (debug off, Secure
Boot, confidential hardware), and the image digest/reference pins from the
trust release.

Where you can see the connection, prefer the session check above (see
[Node TLS session verification](#node-tls-session-verification)). Everywhere
else, verify the document:

```js
import { TrustedRouter } from "@lore-hex/trusted-router";
import {
  policyFromTrustRelease,
  verifyGatewayAttestationDocument,
} from "@lore-hex/trusted-router/attestation";

const client = new TrustedRouter();
const policy = await policyFromTrustRelease();    // pulls live trust release

const nonceHex = Array.from(crypto.getRandomValues(new Uint8Array(32)),
  (b) => b.toString(16).padStart(2, "0")).join("");
const jwt = await client.attestation({ nonceHex }); // GET /attestation?nonce=...

const attestation = await verifyGatewayAttestationDocument(jwt, { policy, nonceHex });

console.log(attestation.binding);      // "none"
console.log(attestation.imageDigest);  // a digest the trust release pins
```

`verifyGatewayAttestationDocument()` requires a fresh nonce of 16 to 64
random bytes (as hex) and requires it in the token's `eat_nonce`, so a stored
token cannot be replayed at you. Its result has no `certSha256`: the token
names no certificate as your connection's. `certSha256Candidates` lists the
SHA-256-shaped values the token commits to besides your nonce; the gateway's
leaf certificate hash is one of them. If you hold the DER certificate of your
connection, pass it to `verifyGatewayAttestation(jwt, { policy, nonceHex,
tlsCertDer })` instead, which checks it and reports `binding: "tls-cert"`.

`verifyGatewayAttestation()` keeps its behaviour: it requires a certificate
binding, and because live tokens carry the certificate hash only as an
`eat_nonce` entry, it throws without `tlsCertDer`, naming the document-only
verifier in the error.

Both throw `AttestationVerificationError` on any failure — bad signature,
expired JWT, wrong issuer, audience mismatch, image_digest mismatch,
image_reference mismatch, missing nonce echo, or TLS cert mismatch. Neither
returns falsey for a failed verification.

### In the browser

A browser cannot read the TLS certificate or exporter of its connections, so
`verifyGatewayAttestationDocument()` is the check available there. It uses
only `fetch` and WebCrypto.

The gateway does not send CORS headers on `/attestation`, so a page on another
origin fetches the document through its own relay. That does not weaken the
check: a relay can pass a token along, but it cannot forge one, answer your
fresh nonce with an old one, or change what the token is checked against, as
long as Google's JWKS and the trust release are fetched directly (both serve
CORS) and never through the relay.
[`examples/verify-attestation-browser.mjs`](examples/verify-attestation-browser.mjs)
does exactly that.

`policyFromTrustRelease()` can fetch the trust release itself from a page on
any origin. Outside Node, the SDK's trust release, status, and attestation
GETs carry no request headers, so they stay CORS simple requests; a
preflighted request would fail, because the trust release host answers
`OPTIONS` with 405.

Be precise about what a pass means there. It shows that the gateway is
serving a published build right now. It does not show that any particular
request from the page reached that gateway — especially when requests also
travel through your relay — and it says nothing about the model providers the
gateway routes to. Verify again for each session, and never rely on a result
past its `expiresAt`.

## Receipt verification

`verifyReceipt()` verifies the receipt signature, request/response hashes, and
the GCP attestation binding the durable receipt signing key to the published
workload image:

```js
import { verifyReceipt } from "@lore-hex/trusted-router/receipts";

const verified = await verifyReceipt(compactReceipt, {
  expectedIssuer: "https://api.trustedrouter.com",
  requestBody,
  responseBody,
  attestation: receiptAttestationBytes,
});
```

`expectedIssuer` is required and pins the signed `iss` claim after HTTPS-origin
normalization. Verification also requires both `requestBody` and either
`responseBody` or `responseStream` by default; missing traffic throws a typed
`MissingBindingError`. Use `requireBindings: false` only for explicit
signature-only inspection where binding the receipt to caller-held traffic is
not intended.

Compact receipts contain an `att_sha256` claim instead of carrying the full
attestation document. Supply the exact document bytes with `attestation`; the
SDK checks their SHA-256 digest before verifying the receipt-key binding. A
flattened receipt embeds the document, and any separately supplied
`attestation` must match the embedded bytes exactly. Omitting the document from
a compact receipt still fails by default; `requireAttestation: false` remains
the explicit signature-and-hashes-only escape hatch.

The gateway's `/receipt-attestation` endpoint serves the **per-instance**
document. Because a request can reach a different instance from the one that
issued the receipt, retry that fetch until `sha256(document)` matches the
receipt's `att_sha256` claim, then pass those exact bytes to `verifyReceipt()`.
Send `Connection: close` (or otherwise avoid connection reuse) between
retries — a kept-alive connection pins every retry to the same instance and
the loop never converges.

## Encrypted batches

`client.batches` sends many requests as one job, for the gateway's four batch
endpoints: `/v1/chat/completions`, `/v1/responses`, `/v1/messages` and
`/v1/embeddings`. The first three also take [sealed Pool orders](#sealed-pool-orders).
A batch is **sealed** unless you ask for an unsealed one.

Sealed batches are end-to-end encrypted. The library encrypts each request on your
machine. The gateway's attested enclave sends it, encrypted, to a confidential
provider, and each answer comes back encrypted to a key that only you hold.

While the gateway does not take sealed batches from your account, the first attempt of
a new `create` ends with `SealedBatchesNotTakenError`. After an attempt that had no
answer, and for a stored body that is sent again, the same answer settles nothing, and
the error is `SealedCreateUncertainError` (below).

Every batch says how it is protected, in its `sealed` field:

- `sealed: true`: each request is encrypted on your machine to the gateway's
  sealing key. The checks below establish that when the key's attestation token
  was minted, an enclave running an image on the signed custody list held the
  key's private half. Each answer comes back signed by the key's epoch and
  encrypted to a result key: one that the library makes on your machine, or one
  that you pass in as `resultKey` and keep elsewhere. Its public half goes to the
  gateway in the batch's header; its private half is never sent.
- `sealed: false`: an unsealed batch, encrypted at rest using the cloud key
  service. Its answers are not sealed to you.
- `provider_native: true`: an unsealed batch that was uploaded to a model provider
  as a file to get the provider's batch price. Never set on a sealed batch.

**Who holds the sealing key.** Its private half exists only inside attested gateway
enclaves, and one enclave hands it only to another whose image is on the custody list.
So nobody, the operator included, can read a sealed batch without first publishing a
gateway release that does it. If every enclave that holds the key stops and no
hand-off to another can complete, the key is lost, and a batch that has not finished
cannot be (`outcome` `"key_lost"`, below).

**By default, each sealed request goes to a confidential provider.** It runs the model
on verified hardware and keeps nothing. The
[model list](https://trustedrouter.com/models?filter=confidential) shows which models
have one. If none of them can run a request's model, that request's answer is an error,
and nothing is charged for it. For now, Privatemode gets no sealed request, and NEAR AI
gets none for GLM 5.3 Flash.

To allow other providers, set `provider.min_privacy` in the request's body:
`provider: { min_privacy: "zdr" }` allows any that keeps nothing, and `"open"` in its
place allows any at all. If a request goes to a provider that is not confidential, that
provider sees the request and its answer, and TrustedRouter may be able to see them
through its account with that provider. An embeddings request may set no other provider
preference, and a sealed Pool order takes none.

**What stays visible.** The gateway's operator sees what prices and routes the
requests, as with any other call: a hash or tag that identifies the API key that owns
the batch, the endpoint, the number of requests and their sizes, the timing, and for
each request its model and fallback models, its service tier, the names of the
parameters that it uses, its kinds of input (text or images, say), its routing wishes,
the provider that was chosen, and the estimated and counted tokens.

Sealed batches need Node 20 or later, because a job file needs a file system.
**Making a new one needs three more packages**, which check the Sigstore
signature of the custody list. They are optional peer dependencies of this one, and
on the Node 20 line they need 20.5 or later:

```bash
npm install @lore-hex/trusted-router @sigstore/bundle@3 @sigstore/tuf@3 @sigstore/verify@2
```

```js
const job = await client.batches.create({
  endpoint: "/v1/chat/completions",
  model: "meta-llama/llama-3.3-70b-instruct",
  requests: [{ custom_id: "a", body: { messages: [{ role: "user", content: "hi" }] } }],
  jobFile: "orders-2026-12.sealed.json",     // the job is kept here
});
await job.wait({ timeout: 26 * 3_600_000 }); // up to 25 hours for the job, and time to poll
for await (const result of job.results()) {  // verified and opened, in request order
  console.log(result.customId, result.response, result.error);
}

// Later, in another process:
const again = await client.batches.open("orders-2026-12.sealed.json");
```

**The job file is the job.** `create` writes it, and the sealed body beside it
(`orders-2026-12.sealed.body`), before it sends the batch. For a result key that the
library made, it holds the key's private seed in the clear: whoever has the file can
read the answers, and without it nobody can. Keep it where your secrets live; the
library never prints the seed and never puts it in an error. For a key that you pass in
as `resultKey`, the job file keeps only its name and public half. The job file also
lists your custom ids in plain text, unless you pass `keepCustomIds: false`. On Linux
and macOS both files are readable by you only (mode 0600). Windows does not keep that
mode: there they take the access rules of their folder, so keep them in a folder only
you can read. If a process ends while it writes or changes them, or a temporary file
cannot be removed, one can stay beside the two. `.orders-2026-12.sealed.json.<hex>.tmp`
can hold all that the job file holds, the seed too: when you remove a job file to be rid
of its seed, look for such a file as well. The Python and Go clients use the same file,
so a job with an X25519 result key, as every job made here has, can be handed from one
client to another.

Let one program at a time work on a job file. Nothing locks it, so of two programs
that change it at the same moment one can undo what the other saved.

Before it sends the batch, `create` syncs the folder of the files to its disk. If
that fails, the call does not send the batch (`folder_not_synced`). The anonymous
requests for the sealing key and its evidence can have gone out by then. Once the
batch has been sent, a failed sync of the folder ends nothing: a crash could then
bring back the earlier file, which says less and nothing that is wrong. Where the
system has no such sync, as on Windows, `create` goes on. When the job file itself
cannot be written after the batch was sent, the call ends with the file system's
error, and the file says what it said before: the batch may exist, so keep both
files and `refresh()` the job once the disk takes writes again.

A file system without hard links can be left with an empty file at one of the two
names, when a process ends while its `create` puts the files in place. A call that
is given the name of an empty job file says so (`job_file_empty`), whether or not
there is a body beside it. A job that was open before says `job_file_invalid`. An
empty body alone is noticed by a new `create`: to the other calls there is no job
file (`job_file_missing`). What an empty file means only you can know. If a new
batch was being made at that name when its process ended, and nothing else has
touched the file, nothing of that batch was sent, and both names can go. If the file
may ever have held a job (a copy that broke off, a disk that was full, a name used
before), keep both files and look for a copy first.

What each call checks before it returns anything:

- `create` returns the job once something that the key's epoch signed for the
  batch verifies (its receipt, as a rule); the job file then says `accepted`.
- `refresh()` of a running job checks the receipt in the answer, and
  `receiptVerified` says whether it verified. `status` and `requestCounts` are as the
  gateway says them: they are not signed, and nothing checks them. Once the job has
  ended, the signed final summary alone is checked, and `status` is the summary's.
  Use `summary.count`, `summary.completed` and `summary.failed` for verified counts.
- `wait({ timeout })` refreshes until a final summary verifies, and gives that
  status. Like `refresh()` it does not say whether the set of answers is complete.
- `results()` gives nothing until the summary and the whole set of answers have
  passed their checks; each answer is opened as it is given.
- `verify(bytes)` makes those checks, without the network, on the answer to a read
  that you saved as it came.

A create is sent again, the same bytes, while its outcome is not known and another
attempt fits in `timeout` milliseconds: 300,000 for a create and 60,000 for a read
unless you say otherwise. That is so after no answer, a `429`, a `5xx`, a `200` or `202`
without a receipt that verifies, and some `409` answers: one with a body over 4,096
bytes, one without an error code that the library can read, one with the code
`sealing_key_unknown`, and one with the code `sealing_key_expired` in which no refusal
verifies. Any other `409` ends the create. After a refusal that verifies, the library
first looks for the batch by its ID, since an earlier attempt may have got through.
`timeout` neither stops the first attempt nor cuts short one under way. The library
never seals the same requests a second time by itself. If the outcome stays unknown,
`SealedCreateUncertainError` says that **the batch may exist**, and the library removes
neither file. `signal` ends a call at once, whatever it waits for, with its own reason,
and the library sends nothing more for it. (An update of the Sigstore root that is under
way goes on, since all calls share it.) If a create had gone out by then, its batch may
exist too, and the library leaves its job file. When a batch may exist,

- `create({ jobFile })` alone sends the stored body again,
- `refresh()` of the opened job looks for the batch, or
- `create({ ..., replaces: "the old job file" })` seals the requests again, knowing
  that a second batch may then run and be charged beside the first.

Every attempt of a create goes with the API key that the call began with, which the
batch belongs to. Give sealed batches a `fetchImpl` that sends each request once:
the library cannot see what a fetch of your own sends again. A private model needs
a client with an image-pinned `gatewayPolicy`, sealed or not.

What goes wrong has an error of a family of its own, `SealedBatchError`, with a
`reason` that is stable: `SealingKeyError` (nothing was sealed), `SealedCreateError`
and its kinds, `SealedBatchReadError` and `SealedCheckError`. An answer of the
gateway that nothing signs is named by its code and never quoted. A request that is
not valid is named by the signed detail that the gateway sealed to you
(`SealedRequestRejectedError`): its message can be about your request, so treat it
as private.

**Save finished results before the deadline.** A finished batch is served for 28
days from `endedAt` in the signed summary, and a Pool order for 25. After that a read
ends with `SealedBatchReadError` whose `outcome` is `"expired"`, and once storage has
removed the batch, `"not_found"`. If it is `"key_lost"`, keep the job file private and
contact support with the batch ID to ask for a refund.

Before it seals, a new `create` checks the sealing key, in six steps:

1. The answer to `GET /sealing-key`. The library asks for it uncompressed, and takes
   at most 1 MiB of what fetch hands over. An answer that comes compressed all the
   same is unpacked by fetch, and there is no limit of its own on the compressed
   bytes.
2. Its attestation token: Google's signature, the issuer, the audience, its times,
   and the claims of a production Confidential Space.
3. The token's binding of the exact bytes of the key document.
4. A custody list from `trust.trustedrouter.com` or its mirror
   `trust.quill.lorehex.co`. At least one host's list must verify against that same
   host's Sigstore bundle, and the newest one that does and is within its times is
   used. After a newer list an older one is refused. That history belongs to one
   loaded copy of this package: a worker thread, like a new process, starts with its
   own.
5. The image that the token names is on that list.
6. The epoch's seal window, with a minute to spare.

Right before the encapsulation the clock is read again and every rule that time can
change is applied once more, and again right after it. If that decision fails, the
key is fetched and checked once more, except when two lists of one time differ:
another look may show only one of them. Unless every check passes, `create` throws
`SealingKeyError` with its `step` and `reason`: no request is sealed, neither file
gets its name, and no batch is sent. An empty temporary file can stay when it cannot
be removed. Without the three packages it refuses at step 4 (`sigstore_missing`),
before anything is fetched. At step 6 `no_preferred_epoch` means that the gateway
offers no key to seal to just now, so try again later. Google's key set and the lists
are fetched on connections of their own, which take no proxy and no certificate
authority from the environment. `@sigstore/tuf` updates the Sigstore root from
`tuf-repo-cdn.sigstore.dev`, at the first check and then at the first one after 12
hours, or after 10 minutes when an update failed. Until one succeeds, the root that
ships with that package is used.

Encrypted batches have these limits in this client:

- **Node only.** The package still imports in a browser, where a sealed call says
  that it needs Node.
- **X25519 only.** The answers and requests have no protection against a later
  quantum computer. The Python and Go clients can also use the X-Wing suite. A job
  file of theirs that holds the private seed of an X-Wing result key cannot be
  opened here at all, not even for the job's state (`SealedCryptoUnavailableError`):
  read such a job with the client that made it. Where that key is kept elsewhere,
  the job can be followed and verified here, but its answers cannot be opened.
- **No orchestration models**, such as Fusion or an advisor
  (`sealed_model_unavailable`). A request whose body asks for one, or for web
  search, fails and is not charged. In a Pool order, `create` refuses the batch.
- **Complete results only**, and no deletion by the owner. A read brings the whole
  set of answers, which is held in memory while it is checked.
- **50,000 requests and 10 MiB** in one batch at most. The 10 MiB are the sealed
  body's, which is about 7.5 MiB of requests.
- The command-line program has no commands for batches.

Unsealed batches use the plain batch API, and need none of this:

```js
const batch = await client.batches.createUnsealed({
  endpoint: "/v1/chat/completions",
  model: "meta-llama/llama-3.3-70b-instruct",
  requests: [{ custom_id: "a", body: { messages: [{ role: "user", content: "hi" }] } }],
});
console.log(await client.batches.retrieveUnsealed(batch.id));
```

### Sealed Pool orders

With a `pool`, a sealed batch is an end-to-end encrypted order in TrustedRouter's
Pool: it waits for capacity at your price, and runs on confidential providers only. The
[Pool page](https://trustedrouter.com/docs/pool#sealed-pool) has all the terms, and
says what a Pool batch may contain. For a request that it may not contain, `create`
refuses the whole batch. If the signed detail can be opened, that is a
`SealedRequestRejectedError` with the request's `index`. A result key that you keep
elsewhere has to be passed again for that when a stored body is sent.

```js
const job = await client.batches.create({
  endpoint: "/v1/chat/completions",  // or /v1/responses, or /v1/messages
  model: "professional",             // the grade: advanced, professional or efficient
  pool: { max_price: "85%", finish_within: "4h", on_deadline: "cancel" },
  requests: [{
    custom_id: "a",
    body: { messages: [{ role: "user", content: "hi" }], max_tokens: 512 },
  }],
  jobFile: "summary.sealed.json",
});
// The order runs for at most 4 + 25 hours.
const ended = await job.wait({ timeout: 30 * 3_600_000 });
console.log(ended.status, ended.summary.usage.costMicrodollars);
for await (const result of job.results()) {  // each has a response or an error
  console.log(result.customId, result.response, result.error);
}
```

For now the gateway takes these terms. The library sends them as you give them:

- `max_price` is a percentage from `"0.01%"` to `"10000%"`.
- `finish_within` is from 60 seconds to three days (`"90s"` or `"3d"`, say), and not
  `"instant"`. It counts from when the order is placed, which can be up to an hour
  after the create.
- `on_deadline` has to be given, as `"cancel"`. Left out, it means `"spot"`, which a
  sealed order cannot have. At the deadline the gateway asks for the order to be
  cancelled, and nothing runs at the ordinary price. What was matched before the order
  closed can still run and be charged.
- `min_privacy` is `"confidential"`, or left out.

A `pool` that is no plain object ends `create`, and `createUnsealed` too, with a
`TypeError` before anything is sealed or sent. A `pool` of `null` is the same as none,
and the batch is then no Pool order. A plain object without a valid form (no
`max_price`, an unknown term or an empty value, say) ends `create` with
`SealedFormatError`, also before that; `createUnsealed` sends its terms as you give them,
for the gateway to judge. A term that the gateway does not take ends `create` with
`SealedCreateError`, whose `param` names it (`pool.on_deadline`, say). The terms are part
of what was sealed: to change one, create a new batch with a new job file.

When the error's `reason` is `sealed_pool_unavailable` and its `param` is `pool`, the
gateway instance that answered takes no sealed Pool orders from your account now. If the
job file already has an acceptance, `create` gives the job instead. If the library knows
that the body may have been sent before, the error is a `SealedCreateUncertainError`: the
earlier sending may have been accepted, so `refresh()` the job first, once no other call
is working on its job file. (When `reason` is `bad_request`, `pool` is about the form of
the block.)

The results come at the end, all together. With an active API key, and unless the
sealing key or an answer was lost or the time for reading is over, `wait()` gives the
status whichever way the order ends, and `results()` has a signed answer for every
request:

- `completed`: every request has its answer, which can still be an error.
- `expired`: when the job was ended, at least one request had no kept answer. Each of
  these gets the error `batch_item_not_run`. A request that was never matched is not
  charged. In rare cases a request ran and was charged, and its answer was lost: a
  charge can then be given back (below).
- `failed`: the gateway recorded a refusal, and every request gets the code of that
  refusal: `pool_insufficient_balance` if it was for too little credit,
  `key_window_limit_exceeded` if it was for a daily, weekly or monthly limit of the
  key, `key_limit_exceeded` if it was for the key's total limit, and `pool_key_capped`
  if Pool could not hold orders against the key's limits at that time. `create` checks
  none of these. The daily, weekly and monthly limits are checked before the total
  one, so you get their code even if the hold (below) is above what is left of both.
  If the gateway first records that the time to place the order is over (one hour from
  the create, or `finish_within` if that is shorter), the job ends as `expired`. None
  of this costs anything.

An order runs for at most `finish_within` and 25 hours, counted from the create. The
summary normally comes right after the order's end, and later if the gateway was
interrupted. When `wait()` runs out of time, call it again on the same job.

To try again, seal only the requests that you still need, as a new batch with a new
job file. What was charged already can be charged again.

The worst case at your `max_price` is held from your credits when the order is
placed. You are charged for the tokens that ran, at the price of the round that ran
them, and the rest of the hold is released when the order is final. Disabling the
API key does not cancel an order, but `refresh()`, `wait()` and `results()` can then
fail.

What stays visible to TrustedRouter is as for every sealed batch (above). Besides
that, the exchange, which matches the orders, sees the grade, your `max_price` and
`finish_within`, and for each request the length of its body in bytes and its output
cap. It never sees the requests. For now, Privatemode gets none.

Save the results early. Reading ends 25 days after `endedAt`, and `endedAt` can lie
before you could first read them.

Within a year after the create, the workspace's owner can ask support to give a charge
back as credit, which comes once the order is final. If a request that was charged has
an error as its answer, send the batch ID and the `index` of every request whose answer
is an error. Pool does not charge each request by itself, so the amount is agreed with
you. If the results could not be read in the time for reading, because the sealing key
was lost, an answer is gone for good, or the results came only when that time was over,
the batch ID is enough, and the whole charge is given back. One read that broke off does
not show that an answer is gone. Never send the job file, a key or any content.

## Bring your own fetch

Pass `fetchImpl` for custom transports (proxies, retries you manage,
observability hooks):

```js
const client = new TrustedRouter({
  apiKey: "...",
  fetchImpl: async (url, init) => myInstrumentedFetch(url, init),
});
```

## Other endpoints

```js
client.models();             // OpenAI-shape catalog via the control plane
client.providers();          // provider list via the control plane
client.regions();            // deployed regions via the control plane
client.credits({ workspaceId: "ws_..." }); // prepaid balance via the control plane
client.activity({ since: "2026-01-01", limit: 50 }); // control-plane activity
client.messages({            // Anthropic shape, preserves system + content blocks
  model: "anthropic/claude-3-5-sonnet",
  messages: [{ role: "user", content: "hi" }],
  maxTokens: 512,
});
client.billingCheckout({ amount: 25, paymentMethod: "stablecoin", idempotencyKey: "..." });
```

`client.embeddings(...)` uses the attested inference plane. Embedding model
catalog routes such as `/embeddings/models` are control-plane metadata.

For routes the SDK doesn't wrap, drop down to `client.request(...)`:

```js
await client.request("GET", "/some/new/route", {
  extraHeaders: { "x-trace": "abc" },
});
```

## Contributing

```bash
npm install
npm run check        # syntax check
npm test             # node --test
```

CI runs lint + tests on every push to main and PR.

If this SDK helped, please [star TrustedRouter on GitHub](https://github.com/Lore-Hex/quill-router).
