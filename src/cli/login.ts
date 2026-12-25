import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { DEFAULT_API_BASE_URL, DEFAULT_CONTROL_BASE_URL } from "../index.js";
import { TrustedRouterError, classifyError } from "../internal/errors.js";
import { errorText, isRecord } from "../internal/records.js";
import {
  DEFAULT_USER_AGENT,
  parseRetryAfter,
  readHeader,
  sleep as defaultSleep,
} from "../internal/transport.js";
import {
  CONTROL_CHAR_RE,
  checkDestination,
  checkHomeOrRoot,
  deletePendingLogin,
  pendingLoginPath,
  readNonEmptyString,
  readPendingLogin,
  resolveConfigDir,
  savePendingLogin,
  writeKeyToDestination,
} from "./login-files.js";
import type { StorageEnv } from "./login-files.js";

export { checkHomeOrRoot, pendingLoginPath, resolveConfigDir };
export type { StorageEnv };
export const POLL_INTERVAL_MS = 5_000;
export const WAIT_TIMEOUT_MS = 10 * 60 * 1000;
export const REQUEST_TIMEOUT_MS = 15_000;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const MAX_RETRY_AFTER_MS = 60_000;
const STARTER_MODEL = "anthropic/claude-haiku-5.5";
const KEY_RE = /^[A-Za-z0-9._-]+$/;
const INVALID_LOGIN_MESSAGE =
  "The saved login could not be used. Run the same command again for a new link.";

export interface LoginOutput {
  write(chunk: string): unknown;
  isTTY?: boolean;
}
export interface LoginDependencies {
  fetch: typeof globalThis.fetch;
  now: () => number;
  sleep: (ms: number, signal?: AbortSignal | null) => Promise<void>;
  openBrowser: (url: string, platform: NodeJS.Platform) => void | Promise<void>;
  homedir?: (() => string) | undefined;
  requestTimeoutMs?: number | undefined;
}
export interface LoginCommandOptions {
  env: NodeJS.ProcessEnv;
  cwd: string;
  platform: NodeJS.Platform;
  stdin: { isTTY?: boolean };
  stdout: LoginOutput;
  signal: AbortSignal | null;
  dependencies: LoginDependencies;
  json: boolean;
  name: string | null;
  wait: boolean | null;
  stableJson: (value: unknown) => string;
}
type CollectOutcome =
  | { kind: "approved"; key: string }
  | { kind: "pending"; retryAfterMs: number | null }
  | { kind: "transient"; error: Error; retryAfterMs: number | null }
  | { kind: "fatal"; error: Error; invalidLink?: boolean }
  | { kind: "aborted"; error: Error };

const isCi = (env: NodeJS.ProcessEnv) =>
  !["", "0", "false"].includes((env.CI ?? "").trim().toLowerCase());
const recognizedAgent = (env: NodeJS.ProcessEnv): string | null =>
  env.CLAUDECODE === "1"
    ? "Claude Code"
    : env.CURSOR_AGENT === "1"
      ? "Cursor"
      : env.GEMINI_CLI === "1"
        ? "Gemini CLI"
        : env.CODEX_CI === "1" || env.CODEX_SANDBOX || env.CODEX_THREAD_ID
          ? "Codex"
          : env.OPENCODE === "1"
            ? "OpenCode"
            : null;
export const detectAgentName = (env: NodeJS.ProcessEnv): string =>
  recognizedAgent(env) ?? "Your coding agent";

/** At most 60 characters, all of which the approval page can show. */
const cleanName = (name: string): string => {
  const printable = [...name.replace(/[\p{C}\p{Z}]+/gu, " ").trim()];
  return printable.slice(0, 60).join("").trim() || "Your coding agent";
};

function parseAddress(raw: string, label: string): URL {
  if (CONTROL_CHAR_RE.test(raw)) throw new Error(`invalid ${label}`);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`malformed ${label}`);
  }
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    raw.includes("?") ||
    raw.includes("#")
  )
    throw new Error(`${label} must not contain credentials, query, or hash`);
  return url;
}

export function resolveControlAddress(env: NodeJS.ProcessEnv): string {
  const raw = (env.TRUSTEDROUTER_CONTROL_BASE_URL || DEFAULT_CONTROL_BASE_URL).trim();
  const url = parseAddress(raw, "control base URL");
  const isLocal = ["localhost", "127.0.0.1", "[::1]", "::1"].includes(url.hostname.toLowerCase());
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLocal))
    throw new Error("control base URL must use https (http only for localhost)");
  return `${url.origin}${url.pathname.replace(/\/+$/, "").replace(/\/v1$/, "")}`;
}

export function defaultLoginDependencies(): LoginDependencies {
  return {
    fetch: (input, init) => globalThis.fetch(input, init),
    now: () => Date.now(),
    sleep: (ms, signal = null) => defaultSleep(ms, signal),
    openBrowser: (url, platform) => {
      if (CONTROL_CHAR_RE.test(url)) return;
      const cmd = platform === "darwin" ? "open" : platform === "win32" ? "rundll32" : "xdg-open";
      try {
        const c = spawn(cmd, platform === "win32" ? ["url.dll,FileProtocolHandler", url] : [url], {
          stdio: "ignore",
          detached: true,
          shell: false,
        });
        c.on("error", () => {});
        c.unref();
      } catch {
        /* best-effort */
      }
    },
  };
}

function parseRetryAfterMs(headers: Headers, nowMs: number): number | null {
  const seconds = parseRetryAfter(headers);
  if (seconds !== null)
    return seconds > 0 ? Math.min(Math.ceil(seconds * 1000), MAX_RETRY_AFTER_MS) : null;
  const dateMs = Date.parse(String(readHeader(headers, "retry-after") ?? "").trim());
  return Number.isFinite(dateMs) && dateMs > nowMs
    ? Math.min(dateMs - nowMs, MAX_RETRY_AFTER_MS)
    : null;
}

async function collectKey(
  control: string,
  verifier: string,
  dependencies: LoginDependencies,
  signal: AbortSignal | null,
): Promise<CollectOutcome> {
  const controller = new AbortController();
  const timeoutMs = dependencies.requestTimeoutMs ?? REQUEST_TIMEOUT_MS;
  let timedOut = false;
  const relayAbort = () => controller.abort(signal?.reason);
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  if (signal?.aborted) relayAbort();
  else signal?.addEventListener("abort", relayAbort, { once: true });
  try {
    const res = await dependencies.fetch(`${control}/v1/auth/keys`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        "user-agent": DEFAULT_USER_AGENT,
      },
      body: JSON.stringify({ code_verifier: verifier }),
      credentials: "omit",
      redirect: "manual",
      signal: controller.signal,
    });
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      if (res.status === 202)
        return {
          kind: "pending",
          retryAfterMs: parseRetryAfterMs(res.headers, dependencies.now()),
        };
      if (res.type === "opaqueredirect")
        return {
          kind: "fatal",
          error: classifyError(res.status || 302, "login request failed", null),
        };
      if (res.status === 400)
        return {
          kind: "fatal",
          error: classifyError(400, INVALID_LOGIN_MESSAGE, null),
          invalidLink: true,
        };
      if (res.status === 408 || res.status === 429 || res.status >= 500) {
        const retryAfterMs = parseRetryAfterMs(res.headers, dependencies.now());
        const msg =
          res.status >= 500
            ? "control plane error"
            : res.status === 429
              ? "rate limited"
              : "login request timed out";
        return {
          kind: "transient",
          error: classifyError(
            res.status,
            msg,
            null,
            retryAfterMs === null ? null : retryAfterMs / 1000,
          ),
          retryAfterMs,
        };
      }
      return { kind: "fatal", error: classifyError(res.status, "login request failed", null) };
    }
    const text = await res.text();
    if (text.length > MAX_RESPONSE_BYTES)
      return { kind: "fatal", error: new Error("control plane response too large") };
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return { kind: "fatal", error: new Error("malformed login response") };
    }
    const key = isRecord(parsed) ? readNonEmptyString(parsed, "key") : null;
    if (!key || !KEY_RE.test(key))
      return {
        kind: "fatal",
        error: new Error(`malformed login response: ${key ? "invalid" : "missing"} key`),
      };
    return { kind: "approved", key };
  } catch (error) {
    if (timedOut)
      return {
        kind: "transient",
        error: new Error(`login request timed out after ${Math.round(timeoutMs / 1000)}s`),
        retryAfterMs: null,
      };
    const safe = new Error(errorText(error).replaceAll(verifier, "[redacted]"));
    return signal?.aborted
      ? { kind: "aborted", error: safe }
      : { kind: "transient", error: safe, retryAfterMs: null };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", relayAbort);
  }
}

export async function runLogin(options: LoginCommandOptions): Promise<number> {
  const { env, cwd, platform, stdin, stdout, signal, dependencies, json, wait, stableJson } =
    options;
  const storage: StorageEnv = { env, platform, homedir: dependencies.homedir };
  const baseUrl = env.TRUSTEDROUTER_BASE_URL || env.TR_BASE_URL || DEFAULT_API_BASE_URL;
  parseAddress(baseUrl, "API base URL"); // it is shown to the agent
  const emitReady = (base: string, filePath: string, already: boolean): number => {
    stdout.write(
      json
        ? `${stableJson({ status: "ready", env_file: filePath, base_url: baseUrl, model: STARTER_MODEL })}\n`
        : `${already ? `TRUSTEDROUTER_API_KEY is already in ${base}.` : `Approved. TRUSTEDROUTER_API_KEY is in ${base}.`}\nUse it with the OpenAI-compatible API at ${baseUrl}. Start with the model ${STARTER_MODEL}.\n`,
    );
    return 0;
  };
  const initial = checkDestination(storage, cwd);
  if (initial.status === "exists") return emitReady(initial.base, initial.filePath, true);
  if (initial.status === "unusable") throw new Error(initial.reason);

  const control = resolveControlAddress(env);
  const inTerminal = stdin.isTTY === true && stdout.isTTY === true && !isCi(env);
  const shouldWait = wait ?? (inTerminal && recognizedAgent(env) === null);
  let pending = readPendingLogin(storage, cwd, control);
  let savedLogin = pending !== null;
  let delayMs = POLL_INTERVAL_MS;
  let lastProblem: string | null = null;
  const saveFailed = (reason: string) =>
    new Error(
      `The key could not be saved: ${reason}. ${savedLogin ? "Fix that, run the same command again, and approve the same link once more." : "Fix that and run login again for a new link."}`,
    );
  const handleOutcome = (
    outcome: CollectOutcome,
    verifier: string,
    inWaitLoop: boolean,
  ): number | "continue" | "aborted" => {
    if (outcome.kind === "approved" || outcome.kind === "pending") {
      // Another copy of the program may have saved a key in the meantime.
      const dest = checkDestination(storage, cwd);
      if (dest.status === "exists") {
        if (savedLogin) deletePendingLogin(storage, cwd, verifier);
        return emitReady(dest.base, dest.filePath, true);
      }
      if (outcome.kind === "pending") {
        if (dest.status === "unusable") throw new Error(dest.reason);
        delayMs = outcome.retryAfterMs ?? POLL_INTERVAL_MS;
        return "continue";
      }
      if (dest.status === "unusable") throw saveFailed(dest.reason);
      try {
        writeKeyToDestination(dest, outcome.key, platform);
      } catch (e) {
        throw saveFailed(errorText(e));
      }
      if (savedLogin) deletePendingLogin(storage, cwd, verifier);
      return emitReady(dest.base, dest.filePath, false);
    }
    if (outcome.kind === "aborted") {
      if (!inWaitLoop) throw outcome.error;
      return "aborted";
    }
    if (outcome.kind === "fatal") {
      if (outcome.invalidLink && savedLogin) deletePendingLogin(storage, cwd, verifier);
      throw outcome.error;
    }
    if (outcome.kind === "transient") {
      if (!inWaitLoop && !shouldWait) {
        const msg = `${outcome.error.message}. Run the same command again to continue.`;
        throw outcome.error instanceof TrustedRouterError
          ? classifyError(outcome.error.statusCode, msg, outcome.error.payload)
          : new Error(msg);
      }
      lastProblem =
        outcome.error instanceof TrustedRouterError
          ? `HTTP ${outcome.error.statusCode}: ${outcome.error.message}`
          : outcome.error.message;
    }
    delayMs = outcome.retryAfterMs ?? POLL_INTERVAL_MS;
    return "continue";
  };

  if (pending) {
    const res = handleOutcome(
      await collectKey(control, pending.verifier, dependencies, signal),
      pending.verifier,
      false,
    );
    if (typeof res === "number") return res;
  } else {
    const stored = savePendingLogin(storage, cwd, {
      verifier: randomBytes(32).toString("base64url"),
      name: cleanName(options.name ?? detectAgentName(env)),
      control,
    });
    pending = stored.pending;
    savedLogin = stored.saved;
    if (!savedLogin && !shouldWait) {
      throw new Error(
        `${stored.dir ? `Config folder ${stored.dir}` : "Config folder"} is not writable${stored.error ? ` (${stored.error})` : ""}. Make it writable or set ${platform === "win32" ? "APPDATA" : "XDG_CONFIG_HOME"} to a private folder outside the project.`,
      );
    }
  }
  const name = options.name ? cleanName(options.name) : pending.name;
  const link = `${pending.control}/auth/agent?code_challenge=${encodeURIComponent(createHash("sha256").update(pending.verifier).digest("base64url"))}&name=${encodeURIComponent(name)}`;
  const prompt = `Show this link to your user. They sign in and approve:\n\n  ${link}\n\n`;
  if (!shouldWait) {
    const next = `After they approve, run the same command again. It puts the key into ${initial.base}.`;
    stdout.write(
      json ? `${stableJson({ status: "waiting", link, next })}\n` : `${prompt}${next}\n`,
    );
    return 0;
  }
  stdout.write(
    json ? `${stableJson({ status: "waiting", link })}\n` : `${prompt}Waiting for approval...\n`,
  );
  if (inTerminal && !env.SSH_CONNECTION?.trim()) {
    try {
      await dependencies.openBrowser(link, platform);
    } catch {
      /* best-effort */
    }
  }
  const deadline = dependencies.now() + WAIT_TIMEOUT_MS;
  const sigint = signal ? null : new AbortController();
  const onSigint = () => sigint?.abort(new Error("interrupted"));
  if (sigint) process.once("SIGINT", onSigint);
  const waitSignal = signal ?? sigint!.signal;
  const resumeNote = savedLogin
    ? "run login again to continue"
    : "the login could not be saved, so run login again for a new link";
  try {
    while (!waitSignal.aborted) {
      const remaining = deadline - dependencies.now();
      if (remaining <= 0)
        throw new Error(
          `timed out after 10 minutes waiting for approval${lastProblem ? ` (last error: ${lastProblem})` : ""}; ${resumeNote}`,
        );
      try {
        await dependencies.sleep(Math.min(delayMs, remaining), waitSignal);
      } catch (e) {
        if (waitSignal.aborted) break;
        throw e;
      }
      if (waitSignal.aborted) break;
      const res = handleOutcome(
        await collectKey(control, pending.verifier, dependencies, waitSignal),
        pending.verifier,
        true,
      );
      if (typeof res === "number") return res;
      if (res === "aborted") break;
    }
    throw new Error(`stopped waiting for approval; ${resumeNote}`);
  } finally {
    if (sigint) process.removeListener("SIGINT", onSigint);
  }
}
