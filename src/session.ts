import { unlessAborted } from "./internal/abort.js";
import { errorText } from "./internal/records.js";
import {
  AttestationVerificationError,
  EXPORTER_LABEL,
  EXPORTER_LENGTH,
  GCP_JWKS_URI,
  verifyGatewayAttestation,
} from "./attestation.js";

import type { TLSSocket } from "node:tls";
import type { AttestationPolicy, GatewayAttestation } from "./attestation.js";

export interface GatewaySession {
  attestation: import("./attestation.js").GatewayAttestation;
  socket: import("node:tls").TLSSocket;
  exporter: Uint8Array;
  leafDer: Uint8Array;
}

export interface VerifyGatewaySessionOptions {
  baseUrl: string;
  policy: import("./attestation.js").AttestationPolicy;
  jwks?: { keys: Array<Record<string, unknown>> } | null;
  jwksUrl?: string;
  connectIp?: string | null;
  timeoutMs?: number;
  /** Optional trust roots, useful for verified loopback tests. */
  ca?: import("node:tls").ConnectionOptions["ca"] | null;
  /** Ends the set-up at any step: the connection is closed, and the promise is rejected with the signal's reason. */
  signal?: AbortSignal | null;
}

interface GatewayUrl {
  host: string;
  port: number;
  hostHeader: string;
  attestationPath: string;
}

type Jwks = NonNullable<VerifyGatewaySessionOptions["jwks"]>;
// Node accepts an omitted context; the installed TLS declarations require one.
type ExportKeyingMaterial = (length: number, label: string, context?: Buffer) => Buffer;
// snapshotPolicy explicitly preserves absent array properties as undefined.
type PolicySnapshot = Omit<AttestationPolicy, "imageDigests" | "imageReferences"> & {
  imageDigests: string[] | undefined;
  imageReferences: string[] | undefined;
};

interface SessionMeta extends GatewayUrl {
  timeoutMs: number;
  policy: PolicySnapshot;
  jwks: Jwks | null;
  jwksUrl: string;
  exporter: Uint8Array;
  leafDer: Uint8Array;
}

interface HttpResponse {
  statusCode: number;
  headers: Map<string, string>;
  body: Buffer;
}

const sessionMeta = new WeakMap<GatewaySession, SessionMeta>();
let nodeRuntime: {
  randomBytes: typeof import("node:crypto").randomBytes;
  tlsConnect: typeof import("node:tls").connect;
} | null = null;

/**
 * Open a TLS 1.3 session, bind `/attestation` to that same session's RFC 9266
 * exporter, verify the fresh nonce + exporter closure, and return the live
 * pinned socket. The caller owns the returned socket and must destroy it.
 */
export function verifyGatewaySession(options: VerifyGatewaySessionOptions): Promise<GatewaySession>;
export async function verifyGatewaySession({
  baseUrl,
  policy,
  jwks = null,
  jwksUrl = GCP_JWKS_URI,
  connectIp = null,
  timeoutMs = 15_000,
  ca = null,
  signal = null,
}: Partial<VerifyGatewaySessionOptions> = {}): Promise<GatewaySession> {
  if (!policy) {
    throw new AttestationVerificationError("policy is required");
  }
  const { randomBytes, tlsConnect } = await loadNodeRuntime();
  const meta = parseGatewayUrl(baseUrl);
  signal?.throwIfAborted();
  const socket = tlsConnect({
    host: connectIp || meta.host,
    port: meta.port,
    servername: meta.host,
    minVersion: "TLSv1.3",
    ALPNProtocols: ["http/1.1"],
    rejectUnauthorized: true,
    ...(ca === null ? {} : { ca }),
  });
  const socketState = watchSocketState(socket);

  let keepSocket = false;
  try {
    await unlessAborted(waitForSecureConnect(socket, timeoutMs), signal);
    assertTlsAuthorized(socket);
    // Node TLS accepts an omitted context; older @types/node requires a third argument.
    const exporter = (socket.exportKeyingMaterial as ExportKeyingMaterial)(EXPORTER_LENGTH, EXPORTER_LABEL);
    const peer = socket.getPeerCertificate(true);
    if (!peer?.raw) {
      throw new AttestationVerificationError("TLS peer certificate missing raw DER");
    }
    const leafDer = new Uint8Array(peer.raw);
    const nonceHex = randomBytes(EXPORTER_LENGTH).toString("hex");
    const document = await unlessAborted(fetchAttestationDocument(socket, {
      ...meta,
      nonceHex,
      timeoutMs,
    }), signal);
    const checking = verifyGatewayAttestation(document, {
      policy,
      nonceHex,
      tlsCertDer: leafDer,
      tlsExporter: exporter,
      jwks,
      jwksUrl,
      signal,
    });
    // The signal ends its fetch of the key set. Its cryptography takes no signal, so the wait for that ends here.
    const attestation = await unlessAborted(checking, signal);
    await unlessAborted(assertSocketPinnable(socket, socketState), signal);
    const session = { attestation, socket, exporter, leafDer };
    sessionMeta.set(session, {
      ...meta,
      timeoutMs,
      policy: snapshotPolicy(policy),
      jwks: snapshotJwks(jwks),
      jwksUrl,
      exporter: new Uint8Array(exporter),
      leafDer: new Uint8Array(leafDer),
    });
    keepSocket = true;
    return session;
  } finally {
    socketState.cleanup();
    if (!keepSocket) socket.destroy();
  }
}

/**
 * Fetch and verify `/attestation` again over the same pinned TLS socket.
 * Returning raw bytes here would let a caller mistake HTTP 200 for a verified
 * follow-up, so this mirrors verifyGatewaySession and returns trusted claims.
 */
export function fetchAttestationAgain(
  session: GatewaySession,
  options?: { nonceHex?: string },
): Promise<GatewayAttestation>;
export async function fetchAttestationAgain(session: GatewaySession, {
  nonceHex = null,
}: { nonceHex?: string | null } = {}): Promise<GatewayAttestation> {
  const { randomBytes } = await loadNodeRuntime();
  if (nonceHex === null) nonceHex = randomBytes(EXPORTER_LENGTH).toString("hex");
  const meta = sessionMeta.get(session);
  if (!meta) {
    throw new AttestationVerificationError(
      "session was not created by verifyGatewaySession",
    );
  }
  const document = await fetchAttestationDocument(session.socket, {
    ...meta,
    nonceHex,
  });
  // Node TLS accepts an omitted context; older @types/node requires a third argument.
  const followupExporter = (session.socket.exportKeyingMaterial as ExportKeyingMaterial)(
    EXPORTER_LENGTH,
    EXPORTER_LABEL,
  );
  if (!Buffer.from(followupExporter).equals(Buffer.from(meta.exporter))) {
    throw new AttestationVerificationError(
      "TLS exporter changed on a reused socket",
    );
  }
  return verifyGatewayAttestation(document, {
    // Explicit undefined snapshot fields behave like omitted optional fields.
    policy: meta.policy as AttestationPolicy,
    nonceHex,
    tlsCertDer: meta.leafDer,
    tlsExporter: meta.exporter,
    jwks: meta.jwks,
    jwksUrl: meta.jwksUrl,
  });
}

function snapshotPolicy(policy: AttestationPolicy): PolicySnapshot {
  return {
    ...policy,
    imageDigests: Array.isArray(policy.imageDigests)
      ? [...policy.imageDigests]
      : policy.imageDigests,
    imageReferences: Array.isArray(policy.imageReferences)
      ? [...policy.imageReferences]
      : policy.imageReferences,
  };
}

function snapshotJwks(jwks: Jwks | null): Jwks | null {
  if (jwks === null) return null;
  return {
    ...jwks,
    keys: Array.isArray(jwks.keys)
      ? jwks.keys.map((key) => ({ ...key }))
      : jwks.keys,
  };
}

async function loadNodeRuntime() {
  if (nodeRuntime === null) {
    const [{ randomBytes }, { connect }] = await Promise.all([
      import("node:crypto"),
      import("node:tls"),
    ]);
    nodeRuntime = { randomBytes, tlsConnect: connect };
  }
  return nodeRuntime;
}

function parseGatewayUrl(baseUrl: string | undefined): GatewayUrl {
  if (!baseUrl) {
    throw new AttestationVerificationError("baseUrl is required");
  }
  let url;
  try {
    url = new URL(baseUrl);
  } catch (err) {
    throw new AttestationVerificationError(`invalid baseUrl: ${errorText(err)}`);
  }
  if (url.protocol !== "https:") {
    throw new AttestationVerificationError("baseUrl must use https");
  }
  const host = url.hostname;
  const port = url.port ? Number(url.port) : 443;
  if (!Number.isSafeInteger(port) || port <= 0 || port > 65_535) {
    throw new AttestationVerificationError(`invalid TLS port ${JSON.stringify(url.port)}`);
  }
  let rootPath = url.pathname.replace(/\/+$/, "");
  if (rootPath.endsWith("/v1")) rootPath = rootPath.slice(0, -3);
  const attestationPath = `${rootPath || ""}/attestation`;
  return {
    host,
    port,
    hostHeader: url.port ? `${host}:${port}` : host,
    attestationPath,
  };
}

function assertTlsAuthorized(socket: TLSSocket) {
  if (socket.authorized === true) return;
  const reason = socket.authorizationError
    ? `: ${socket.authorizationError}`
    : "";
  throw new AttestationVerificationError(
    `TLS certificate verification failed${reason}`,
  );
}

function watchSocketState(socket: TLSSocket) {
  const state = { ended: false, closed: false };
  const onEnd = () => {
    state.ended = true;
  };
  const onClose = () => {
    state.closed = true;
  };
  // Until the session is given out nobody else can listen to its socket. Between
  // the steps of the set-up an error would go unheard, which ends the process. It
  // destroys the socket, and that is what assertSocketPinnable refuses.
  const onError = () => {};
  socket.once("end", onEnd);
  socket.once("close", onClose);
  socket.on("error", onError);
  return {
    get ended() {
      return state.ended;
    },
    get closed() {
      return state.closed;
    },
    cleanup() {
      socket.off("end", onEnd);
      socket.off("close", onClose);
      socket.off("error", onError);
    },
  };
}

async function assertSocketPinnable(socket: TLSSocket, state: ReturnType<typeof watchSocketState>) {
  await new Promise<void>((resolve) => setImmediate(resolve));
  if (
    state.ended ||
    state.closed ||
    socket.destroyed ||
    socket.closed === true ||
    socket.readableEnded === true ||
    socket.writable === false ||
    socket.writableEnded === true ||
    // Native Node socket; older runtime typings omit this optional compatibility flag.
    (socket as TLSSocket & { writableDestroyed?: boolean }).writableDestroyed === true
  ) {
    throw new AttestationVerificationError(
      "attestation response unpinnable: TLS socket ended or closed",
    );
  }
}

function waitForSecureConnect(socket: TLSSocket, timeoutMs: number) {
  return new Promise<void>((resolve, reject) => {
    const cleanup = () => {
      socket.off("secureConnect", onSecureConnect);
      socket.off("error", onError);
      socket.off("timeout", onTimeout);
      socket.setTimeout(0);
    };
    const finish = (err: Error | null) => {
      cleanup();
      if (err) reject(err);
      else resolve();
    };
    const onSecureConnect = () => finish(null);
    const onError = (err: Error) => finish(err);
    const onTimeout = () => {
      finish(new AttestationVerificationError("TLS connection timed out"));
    };
    socket.once("secureConnect", onSecureConnect);
    socket.once("error", onError);
    socket.once("timeout", onTimeout);
    socket.setTimeout(timeoutMs);
  });
}

async function fetchAttestationDocument(socket: TLSSocket, {
  hostHeader,
  attestationPath,
  nonceHex,
  timeoutMs,
}: Pick<GatewayUrl, "hostHeader" | "attestationPath"> & { nonceHex: string; timeoutMs: number }) {
  const path = `${attestationPath}?nonce=${encodeURIComponent(nonceHex)}`;
  const request = [
    `GET ${path} HTTP/1.1`,
    `Host: ${hostHeader}`,
    "Connection: keep-alive",
    "",
    "",
  ].join("\r\n");
  await writeRequest(socket, request, timeoutMs);
  const response = await readHttpResponse(socket, timeoutMs);
  if (response.statusCode !== 200) {
    throw new AttestationVerificationError(
      `attestation endpoint returned HTTP ${response.statusCode}`,
    );
  }
  return response.body;
}

function writeRequest(socket: TLSSocket, request: string, timeoutMs: number) {
  return new Promise<void>((resolve, reject) => {
    const cleanup = () => {
      socket.off("error", onError);
      socket.off("timeout", onTimeout);
      socket.setTimeout(0);
    };
    const finish = (err: Error | null) => {
      cleanup();
      if (err) reject(err);
      else resolve();
    };
    const onError = (err: Error) => finish(err);
    const onTimeout = () => {
      finish(new AttestationVerificationError("attestation request timed out"));
    };
    socket.once("error", onError);
    socket.once("timeout", onTimeout);
    socket.setTimeout(timeoutMs);
    socket.write(request, "ascii", () => finish(null));
  });
}

function readHttpResponse(socket: TLSSocket, timeoutMs: number) {
  let buffer = Buffer.alloc(0);

  return new Promise<HttpResponse>((resolve, reject) => {
    const cleanup = () => {
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("end", onEnd);
      socket.off("timeout", onTimeout);
      socket.setTimeout(0);
    };
    const finish = (err: unknown, response: HttpResponse | null = null, rest: Buffer | null = null) => {
      cleanup();
      if (err) {
        reject(err);
      } else {
        socket.pause();
        // Successful callers always provide the parsed response and remainder.
        if (rest!.length > 0) socket.unshift(rest!);
        resolve(response!);
      }
    };
    const tryParse = () => {
      let result;
      try {
        result = parseHttpResponse(buffer);
      } catch (err) {
        finish(err);
        return;
      }
      if (result) finish(null, result.response, result.rest);
    };
    const onData = (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      tryParse();
    };
    const onError = (err: Error) => finish(err);
    const onEnd = () => {
      finish(new AttestationVerificationError("TLS socket ended before HTTP response"));
    };
    const onTimeout = () => {
      finish(new AttestationVerificationError("attestation response timed out"));
    };
    socket.on("data", onData);
    socket.once("error", onError);
    socket.once("end", onEnd);
    socket.once("timeout", onTimeout);
    socket.setTimeout(timeoutMs);
    socket.resume();
  });
}

function parseHttpResponse(buffer: Buffer) {
  const headerEnd = buffer.indexOf("\r\n\r\n");
  if (headerEnd === -1) return null;
  const head = buffer.subarray(0, headerEnd).toString("latin1");
  const lines = head.split("\r\n");
  const statusMatch = /^HTTP\/1\.([01]) ([0-9]{3})(?: .*)?$/.exec(lines[0] || "");
  if (!statusMatch) {
    throw new AttestationVerificationError("invalid HTTP status line from attestation endpoint");
  }
  const httpMinor = statusMatch[1];
  const statusCode = Number(statusMatch[2]);
  const headers = new Map<string, string>();
  for (const line of lines.slice(1)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const name = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    headers.set(name, headers.has(name) ? `${headers.get(name)}, ${value}` : value);
  }
  const connectionTokens = new Set(
    (headers.get("connection") || "")
      .split(",")
      .map((token) => token.trim().toLowerCase())
      .filter(Boolean),
  );
  if (
    connectionTokens.has("close") ||
    (httpMinor === "0" && !connectionTokens.has("keep-alive"))
  ) {
    throw new AttestationVerificationError(
      "attestation response unpinnable: server sent Connection: close",
    );
  }
  if (headers.has("transfer-encoding")) {
    throw new AttestationVerificationError(
      "attestation endpoint must return Content-Length, not transfer-encoding",
    );
  }
  const lengthRaw = headers.get("content-length");
  if (lengthRaw === undefined) {
    throw new AttestationVerificationError(
      "attestation endpoint response missing Content-Length",
    );
  }
  const contentLength = Number(lengthRaw);
  if (!Number.isSafeInteger(contentLength) || contentLength < 0) {
    throw new AttestationVerificationError("invalid attestation Content-Length");
  }
  const bodyStart = headerEnd + 4;
  const bodyEnd = bodyStart + contentLength;
  if (buffer.length < bodyEnd) return null;
  return {
    response: {
      statusCode,
      headers,
      body: buffer.subarray(bodyStart, bodyEnd),
    },
    rest: buffer.subarray(bodyEnd),
  };
}
