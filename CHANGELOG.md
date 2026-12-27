# Changelog

## 0.14.4

- On Node, `messages()` and `responses()` may wait an hour for the headers of a response, and again between two parts
  of its body, in each attempt. They gave up after five minutes, the limits of Node's own `fetch`, though the gateway
  allows an answer an hour, and nothing of it arrives before it is complete. A longer `timeout` that you give these
  two now counts too, and `timeout: 0` is no limit; Node's five minutes ended the call before. This holds for Node's
  own `fetch` over an ordinary `Agent` or `EnvHttpProxyAgent` of undici, Node's or one that you made without limits
  or other options for its connections. Another `fetch`, any other dispatcher and other runtimes keep their limits
  (see "Per-call extras" in the README). So do all other calls: `chatCompletions()` and `fusion()` read a stream, so
  a long answer never needed more there. The new `DEFAULT_ANSWER_TIMEOUT_MS` is the hour.
- `responsesInputTokens()`, `billingCheckout()` and `stablecoinCheckout()` obey their `timeout`, and the two
  checkouts their `signal`. They ignored them.
- `rawRequest()`, `fusion()` and `stablecoinCheckout()` take a `timeout` and a `signal` that an object of a class
  has from its class (a getter, say). They lost them.
- A `timeout` of more than 2,147,483,647 ms (almost 25 days) counts as that. It ended a call at once.
- TypeScript now reports `minPrivacy`, `maxPrice`, `allowFallbacks`, `requireParameters` and `dataCollection` in
  a simple `provider` object for `embeddings()`, and a `ProviderPreferencesOptions` that is given there directly.
  The API refuses requests with these names, though the type allowed them. Give
  `new ProviderPreferences({ minPrivacy: "zdr" })`, or use the API's names, such as `min_privacy`. TypeScript does
  not see such a name everywhere: a generic spread or a value that is typed as a `ProviderPreferences`, say, can
  still hide one. A type of your own that is made from the type of `provider` can change with it. What is sent has
  not changed.

## 0.14.3

- The README calls sealed batches and sealed Pool orders end-to-end encrypted. In a sealed
  batch created from 2026-12-27T00:00:00Z on, a request goes to a confidential provider
  unless its body names a lower privacy level; the README says how. The gateway does this,
  so it holds for every version of this SDK.
- `new ProviderPreferences({ minPrivacy: "open" })` is accepted. It allows any provider, as
  `"any"` does.

## 0.14.2

- Encrypted (sealed) batches and sealed Pool orders are no longer a preview. The
  README and a comment say so; the code is the same as in 0.14.1.

## 0.14.1

- `npx -y trustedrouter@latest login` does the same as
  `npx -y @lore-hex/trusted-router@latest login`. The package `trustedrouter`
  only starts this package's command, and is now published with each release.

## 0.14.0

- `npx -y @lore-hex/trusted-router@latest login` prints a sign-in link and,
  after approval, appends `TRUSTEDROUTER_API_KEY` to `.env` (or `.env.local`),
  adding that file to `.gitignore` if needed. In a terminal it waits; in CI and
  for coding agents it prints the link and ends, to be run again after approval.

## 0.13.1

- `new ProviderPreferences({ minPrivacy: "trusted" })` is accepted. It asks for the providers
  on TrustedRouter's Trusted list, and uses the verified connection as `"verified"` does.

## 0.13.0

### Added

- Sealed Pool orders are part of the preview. With `pool` a sealed batch is an order in
  the Pool, on `/v1/chat/completions`, `/v1/responses` and `/v1/messages`, with a grade
  as the model. For now a sealed order takes a `finish_within` from 60 seconds to three
  days, `on_deadline: "cancel"`, which has to be given, and confidential providers only.
  Its results can be read for 25 days after `endedAt`, and those of the other sealed
  batches for 28. The README says how such an order ends, what it costs and what stays
  visible.
- When the gateway does not take the model or a term of a Pool order, the error names it
  in `SealedCreateError.param` (`pool.on_deadline`, say), and its message says what such
  an order may have there. When the gateway takes no sealed Pool orders from the account
  now (`sealed_pool_unavailable`, `param` is `pool`), the error says that the same bytes
  can go later. If the library knows that the body may have been sent before, it is a
  `SealedCreateUncertainError` instead: an order may exist, and `refresh()` looks for it.

### Fixed

- `create` and `createUnsealed` refuse a `pool` that is no plain object. An empty text,
  `false` or `0` was dropped without a word, and so was a term that the object inherits.
- The errors that report `410 batch_expired` for a Pool order say that reading ends 25
  days after `endedAt`. They said 28, which is right for the other sealed batches.

### Internal

- The shared vectors have two Pool jobs that the gateway's own code made. The tests send
  the stored create, follow the job and verify the end of both.

## 0.12.0

- Support the `verified` privacy floor with data collection denied. The existing `confidential` spelling remains available.

### Added

- `client.batches`: batches, sealed by default, as a preview, for the gateway's
  four batch endpoints. `create` checks the sealing key, seals every request on this
  machine, writes a job file and the sealed body before it sends the batch, and
  accepts the batch only on what the key's epoch signed for it. `refresh` and `wait`
  check the receipt of a running job, and the signed summary alone of one that has
  ended. `results` gives nothing until the summary and the whole set of answers have
  passed their checks, and `verify` makes those checks on a saved answer without the
  network. A create whose outcome is not known is sent again byte for byte, always
  with the API key that the call began with, and the library never seals the same
  requests twice by itself. `replaces` names a job whose requests are sealed again on
  your word. `createUnsealed` and `retrieveUnsealed` are today's unsealed batches.
- The job file is the one of the Python and Go clients: a job with an X25519 result
  key can be handed from one client to another. A job file that holds the private seed
  of an X-Wing result key cannot be opened here. The file holds the private half of
  the result key, unless you keep that elsewhere. On Linux and macOS it is created
  readable by its owner only; on Windows it takes the access rules of its folder. A
  new job never writes over a file that is there.
- A new sealed batch needs `@sigstore/bundle`, `@sigstore/tuf` and
  `@sigstore/verify`, which are optional peer dependencies. They are loaded when a
  batch is sealed and at no other time. Without them `create` refuses
  (`SealingKeyError`, step 4, `sigstore_missing`) before anything is fetched. The
  package still has no runtime dependencies of its own.
- What goes wrong with a sealed batch has a family of errors of its own,
  `SealedBatchError`, each with a stable `reason`.
- `verifyGatewaySession()` and `verifyGatewayAttestation()` take a `signal`. An abort
  of a request on a verified connection now also ends the set-up of that connection.

Limits of the first version: Node only (a bundle for a browser leaves the sealed
part out, and a sealed call there says so), the X25519 suite only, no sealed Pool
orders, and complete results only. The README has the whole list.

### Fixed

- A connection that is reset while `verifyGatewaySession()` fetches the key set now
  rejects the promise. The error went unheard before, which ended the process.
- The body of an unsuccessful answer to the fetch of the key set is cancelled at
  once where it is a web stream, as `fetch` gives it. It used to stay open, unread.

### Internal

- The gateway's shared sealed batch vectors are copied into
  `test/fixtures/sealed-batches/`, with their source noted, and every case that
  applies is run.

## 0.11.1

- Includes the verified inference SDK changes from the unpublished 0.11.0 tag.
  The release now installs and checks the packed CLI before publishing via npm OIDC.

## 0.10.1 — 2026-10-15

### Fixed

- Browsers: `policyFromTrustRelease()`, `fetchTrustRelease()`,
  `client.trustRelease()`, `client.status()`, and `client.attestation()` no
  longer send a `user-agent` header outside Node. It is not a CORS-safelisted
  request header, so browsers that honour it (Firefox, Safari) preflighted
  the GET, and trust.trustedrouter.com (GitHub Pages) answers every `OPTIONS`
  with 405, so the trust release could not be fetched cross-origin. These
  GETs now carry no headers in a browser or worker; Node and Node-compatible
  runtimes still send the SDK `user-agent`.
- Browsers: every `TrustedRouter` method failed with "Illegal invocation"
  (Chrome) or "'fetch' called on an object that does not implement interface
  Window" (Firefox) unless a bound `fetchImpl` was passed, because the
  native fetch was called as a method of the client. The client now calls
  `fetchImpl` as a plain function.

## 0.10.0 — 2026-10-15

### Added

- `verifyGatewayAttestationDocument(document, { policy, nonceHex })`:
  document-only gateway attestation for callers that cannot see their TLS
  connection, such as browsers and proxied clients. It runs every token check
  `verifyGatewayAttestation()` runs (Google signature, issuer, audience,
  expiry, production Confidential Space claims, image pins) and requires a
  fresh 16–64-byte caller nonce in `eat_nonce`, but claims no TLS binding.
  Its `GatewayAttestationDocument` result has `binding: "none"`, no
  `certSha256`, and `certSha256Candidates` for callers who later hold the
  certificate. Live gateway tokens carry the certificate hash only as an
  `eat_nonce` entry, so until now a browser could not pass any gateway check
  without misusing `verifyReceiptKeyAttestation()`.
- `binding: "none" | "tls-cert" | "tls-exporter"` on every
  `GatewayAttestation` (type `AttestationBinding`), reporting which connection
  evidence was actually compared. `verifyGatewaySession()` and
  `fetchAttestationAgain()` report `"tls-exporter"`; `tlsCertDer` gives
  `"tls-cert"`; a certificate hash that is only claimed by the token, or only
  matched against a policy pin, gives `"none"`.
- `client.attestation({ nonceHex })` sends the challenge as
  `/attestation?nonce=`. Without options it is unchanged.
- `examples/verify-attestation-browser.mjs`: fetch + WebCrypto only, with a
  pluggable relay for the attestation fetch.

### Changed

- `trustedrouter attest --verify` sends a fresh nonce and verifies the
  document with `verifyGatewayAttestationDocument()`; it failed against the
  live gateway before, for the reason above. Its JSON `data` now carries
  `binding`, `nonce`, and `certSha256Candidates` instead of `certSha256`.
- `verifyGatewayAttestation()` behaves as before. When it cannot find a
  certificate commitment without `tlsCertDer`, the error now names the
  document-only verifier.

### Internal

- Live-shaped claims fixture captured from the gateway, three document-mode
  mutations in the mutation gate, and a property test for document results.
- `examples/verify-session.mjs` imports the published subpaths instead of the
  pre-TypeScript `src/*.js` paths.

## 0.9.0 — 2026-09-20

### Added

- Offline signed inference receipt verification: `verifyReceipt()` accepts a
  compact or flattened JWS and fails closed with typed errors — structure
  (duplicate JSON members rejected at every depth), header, Ed25519 signature
  via WebCrypto (Node 20+), `rv`/`iat` (60 s future skew, optional max age),
  nonce, tee-verified claims, and both captured-stream hash domains.
  `ReceiptCapture` preserves exact wire bytes from a streaming response so the
  hash is recomputed over what the client actually received. GCP attestation
  chains verify through the existing gateway verifier with the receipt-key
  commitment checked by nonce set membership; other attestation kinds throw
  `UnsupportedAttestationError` rather than skipping. The enclave-generated
  parity fixtures are byte-identical across all six SDKs.
- Receipt-key attestation binding mode: compact receipts verify fully when the
  caller supplies the attestation document pinned by `att_sha256`; flattened
  receipts must match their embedded document. The live-gateway path and its
  TLS-channel requirements are unchanged.
- `CompanyAffiliation` declarations on `OAuthIdentity` and userinfo, preserved
  at runtime and enforced by a compiler fixture in CI.
- The package now ships TypeScript declaration maps and `src/`, so
  go-to-definition in a consumer's editor lands in readable source; a
  `./package.json` export; `sideEffects` declared so a `VERSION`-only import
  tree-shakes to a few hundred bytes.

### Changed

- **Receipt verification fails closed by default**: request and response
  bindings are required unless `requireBindings: false` is passed explicitly,
  the issuer must be pinned to a canonical HTTPS origin, and the receipt's
  `iss` is never followed. `VerifyReceiptOptions` is a discriminated union
  that makes the binding requirement a type error to omit.
- The SDK is now authored in TypeScript and published from `dist/` with
  generated declarations. Runtime behaviour, the ESM-only exports map, the
  CLI, and the zero-dependency policy are unchanged; the hand-written
  declarations are gone.
- Boundary audit: every value that enters from the wire, storage, argv, or
  env is validated before use and prototype keys behave as unknown. Public
  types were corrected where they contradicted the producer:
  `OAuthKeyExchangeResponse.data` is optional (minimal exchange responses omit
  it) and `UserInfoData.sub` is `string | null` (legacy ownerless keys). The
  key exchange requires only `key`; unknown fields pass through.
- Fixed four latent defects the port surfaced: telemetry OS classification
  matched prototype keys; CLI command lookup honoured inherited properties;
  `defaultHeaders` given as a `Headers` instance or tuple array were dropped
  or mis-merged; attestation image pins from trust material were accepted
  without shape validation (now fail-closed, validated against production
  trust records).
- `ReceiptCapture` validates the embedded receipt envelope before exposing
  it, and restored browser OAuth state is validated before use.

### Internal

- Type-aware ESLint gate, a 50-mutation fails-without-fix gate, CLI coverage
  of every command and option, and a packed-consumer test run in CI.

## 0.8.0 — 2026-08-24

- Added the official `trustedrouter` CLI to the npm package. It delegates to
  the SDK for chat, catalog, trust-release, and attestation operations instead
  of maintaining a second HTTP transport. The CLI supports stdin prompts,
  plain streaming, deterministic JSON/JSONL output, machine-stable exit-code
  families, raw and verified attestation, and G6 TLS-session verification.

## 0.7.0 — 2026-08-22

- Added the `/v1/client-events` beacon channel (client telemetry contract v1
  §4, §5, §6.2–§6.4), completing the telemetry work begun in 0.6.0. A
  `TelemetryReporter` batches sampled request events and exact per-minute
  counters and posts them with its **own** `fetch` — never the engine's and
  never a caller-supplied `fetchImpl` — using `credentials: "omit"` and
  `redirect: "manual"`. Buffers are bounded and drop the oldest success
  first; counter keys fold (error class, then endpoint, then an existing key)
  rather than growing without limit; batches are trimmed to the byte cap.
  The server's response governs the client: a volume-reducing policy is
  honoured, 400/401/403/404/410 disables the reporter for the process, 413
  drops the batch, and backoff runs 60 s to 10 min honouring `Retry-After`.
  New client option `telemetrySampleRate` (default 0.01) and `close()` for a
  bounded final flush; `TRUSTEDROUTER_TELEMETRY_DEBUG=1` echoes each batch.
- The opt-out precedence from 0.6.0 governs both channels unchanged, prompt
  and completion content is never recorded, and telemetry can never fail a
  request. Still zero dependencies and zero devDependencies.

## 0.6.0 — 2026-08-21

- Added the `x-tr-client` header channel (client telemetry contract v1). On
  every inference attempt against a TrustedRouter host, the single engine
  loop sends a content-free reliability header carrying the attempt index
  and stream flag and, on retries, the outcome, error class and host of the
  immediately preceding attempt — closed enums and clamped integers only,
  never free text. Control-plane calls and custom base URLs never carry it,
  a caller-supplied `x-tr-client` is stripped rather than forwarded, an
  out-of-grammar value sends nothing, and telemetry can never fail a
  request. Opt-out precedence: the new `telemetry` client option, then
  `TRUSTEDROUTER_TELEMETRY`, then `DO_NOT_TRACK`, then on only for known
  TrustedRouter base and control hosts. New exports:
  `TELEMETRY_SCHEMA_VERSION`, `DEFAULT_TELEMETRY_PATH`, the `TELEMETRY_*`
  vocabulary constants, and `resolveTelemetryEnabled()`. The beacon channel
  is deliberately not implemented yet.
- Visible User-Agent change: the header is now `trusted-router-js/<version>`,
  followed by ` node/<node-version>` on Node (other runtimes send no runtime
  token) — the grammar the enclave parses (contract §3.1). 0.5.0 on Node sent
  `trusted-router-js/0.4.0 node/<version> <platform>`: a stale `VERSION`
  constant plus a trailing platform word that made the whole value
  unparseable server-side. `VERSION` now tracks `package.json`, enforced by
  `test/parity-contract.test.js`.
- Failover now actually reaches the alias domains: for the default base URL,
  connection failures and 502/503/504 move on to `api.allyrouter.com` and
  `api.uptimerouter.com` (exported as `ALIAS_API_BASE_URLS`). A custom
  `baseUrl` is never rewritten, and a 500 is still retried in place.
- Honors the gateway's `x-should-retry` verdict in both directions, splits
  `regionalFailover` (which now guards only host advancement) from whether a
  status or transport failure is retried at all, and parses `retry-after-ms`
  ahead of `retry-after`.
- `Retry-After` is bounded to 60 seconds so one header can neither park a
  caller for hours nor overflow into a hot retry loop.
- `timeout` is now one deadline for the whole logical call — the regional
  probes, every attempt and its backoff, and reading the response body —
  instead of a per-attempt bound on reaching the response headers.
- Every SDK request now refuses to follow redirects (`redirect: "manual"`);
  a caller-supplied `redirect` option is ignored, and `RequestOptions` no
  longer types `method` / `redirect` overrides.
- Attestation: `policyFromTrustRelease()` and verification fail closed on a
  policy that pins no image identity — the check is the new
  `pinsImageIdentity()` export of `@lore-hex/trusted-router/attestation` —
  and accept the published `accepted_image_digests` /
  `accepted_image_references` rollout lists (`imageDigests` /
  `imageReferences` on the policy).
- `collectCompletion()` now merges every choice by index, concatenates
  `reasoning` / `reasoning_content` / `refusal` deltas, merges
  `function_call` deltas, preserves unknown envelope and choice fields, and
  reports the stream's own `finish_reason` (`null` if none was sent) instead
  of inventing `"stop"`; an empty stream, or one with no choices, raises
  `InternalError` (502) instead of yielding a synthetic empty completion.
- Cross-SDK hardening from the review round: a caller's own cancellation
  (`signal`, including `AbortSignal.timeout()` and `abort(reason)`, alone or
  combined with `timeout`) is terminal — never retried, never recorded as a
  host failure, honored while the response body is still streaming, and
  surfaced as the caller's own reason; the status, attestation,
  trust-release, OAuth key-exchange and regional health-probe fetches omit
  ambient credentials; `fetchAttestationAgain()` re-verifies against the
  session's pinned policy, TLS exporter and leaf certificate (and the
  caller-supplied JWKS, if one was given; otherwise the JWKS is fetched
  again); SSE streams must terminate with `data: [DONE]` — a stream that
  ends without it, or emits data after it, raises `InternalError` (502)
  instead of completing silently; typed chunk and message shapes gained
  `reasoning`, `reasoning_content`, `refusal`, `function_call` and
  `logprobs` fields.
- Repository: added `SECURITY.md` (private vulnerability reporting, 72-hour
  acknowledgement), `CODEOWNERS`, and the cross-SDK conformance workflow as a
  pull-request gate.
- Typed inference and control-plane mutation methods now mint one stable
  `Idempotency-Key` per logical call and reuse it for every attempt. Generic
  `request()` / `rawRequest()` calls remain deliberately unkeyed; callers must
  provide `idempotencyKey` to authorize ordinary status retries or replay after
  an ambiguous write.
- Fixed buffered Synth completions to merge non-Synth `trustedrouter` envelope
  fields, preserve every ordered observability event, and derive panel,
  judge-attempt, selected-judge, final-attempt, and summary metadata instead of
  overwriting `trustedrouter` on each chunk.
- API behavior change: `fetchAttestationAgain()` now verifies the follow-up
  document and returns `GatewayAttestation`; it no longer returns an unverified
  raw `Uint8Array`.
- Internal restructure onto the harmonized cross-SDK architecture: policy
  kernel, candidate set, transport engine, attempt assembly, stream codec,
  error taxonomy, orchestration builders, and client facade now live in
  `src/internal/*` behind the unchanged `src/index.js` barrel. Public API and
  import paths are byte-identical.
- INTENDED behavior change: the streaming-open path (`rawRequest`,
  `chatCompletionsChunks`, `chatCompletionsRawStream`, `responsesEvents`,
  `responsesRawStream`) now shares the buffered path's full retry semantics.
  Previously it retried only 502/503/504, ignored `x-should-retry: true`,
  skipped 429 backoff, and `regionalFailover: false` disabled ALL streaming
  retries. Now: the `x-should-retry` verdict wins in both directions, 429 and
  5xx are retried with jittered backoff honoring `retry-after(-ms)`, and a
  pinned client retries in place. Retries still happen only before any body
  bytes are surfaced; a broken open stream propagates and never reconnects.

## 0.4.0

- Changed the default inference base URL to `https://api.trustedrouter.com/v1`.
- Added `DEFAULT_CONTROL_BASE_URL` and the `controlBaseUrl` client option for metadata, OAuth, billing, credits, activity, and broadcast routes.
- Routed inference methods and control methods to their respective planes while keeping regional failover inference-only.
- Regional failover now re-requests `api.trustedrouter.com` (global LB); per-region hostnames and region pinning options were removed.
