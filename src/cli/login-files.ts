import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { errorText, isRecord, ownProperty } from "../internal/records.js";

export const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const VERIFIER_RE = /^[A-Za-z0-9_-]{43}$/;
const MAX_CONFIG_BYTES = 64 * 1024;
const MAX_TEXT_BYTES = 1024 * 1024;
const ENV_ASSIGN_RE = /^[ \t]*(?:export[ \t]+)?TRUSTEDROUTER_API_KEY[ \t]*=[ \t]*(.*)$/;
const EMPTY_ENV_VALUE_RE = /^(?:""|''|``)?[ \t]*(?:#.*)?$/;

export interface StorageEnv {
  env: NodeJS.ProcessEnv;
  platform: NodeJS.Platform;
  homedir?: (() => string) | undefined;
}
export interface PendingLogin {
  verifier: string;
  name: string;
  control: string;
}
export type DestinationOk = {
  status: "ok";
  base: ".env" | ".env.local";
  filePath: string;
  existing: string | null;
  addToGitignore: boolean;
  gitignore: string | null;
};
export type DestinationCheck =
  | { status: "exists"; base: ".env" | ".env.local"; filePath: string }
  | { status: "unusable"; reason: string }
  | DestinationOk;

const pathFor = (p: NodeJS.Platform) => (p === "win32" ? path.win32 : path.posix);
const errCode = (e: unknown) => (isRecord(e) && typeof e.code === "string" ? e.code : undefined);
const isUtf16 = (s: string) =>
  s.startsWith("\xff\xfe") || s.startsWith("\xfe\xff") || s.includes("\x00");

export function readNonEmptyString(record: Record<string, unknown>, key: string): string | null {
  const value = ownProperty(record, key);
  return typeof value === "string" && value.length > 0 && !CONTROL_CHAR_RE.test(value)
    ? value
    : null;
}

function resolveHomeDir({ env, platform, homedir }: StorageEnv): string | null {
  if (homedir) {
    try {
      return homedir() || null;
    } catch {
      return null;
    }
  }
  const raw =
    platform === "win32"
      ? env.USERPROFILE || (env.HOMEDRIVE && env.HOMEPATH ? `${env.HOMEDRIVE}${env.HOMEPATH}` : "")
      : env.HOME;
  if (raw) return raw;
  try {
    return env === process.env ? os.homedir() || null : null;
  } catch {
    return null;
  }
}

export function resolveConfigDir(storage: StorageEnv): string | null {
  const mod = pathFor(storage.platform);
  const override =
    storage.platform === "win32"
      ? storage.env.APPDATA?.trim()
      : storage.env.XDG_CONFIG_HOME?.trim();
  if (override) return mod.join(override, "trustedrouter");
  const home = resolveHomeDir(storage);
  return !home
    ? null
    : storage.platform === "win32"
      ? mod.join(home, "AppData", "Roaming", "trustedrouter")
      : mod.join(home, ".config", "trustedrouter");
}

export function pendingLoginPath(
  storage: StorageEnv,
  cwd: string,
): { dir: string; filePath: string } | null {
  const dir = resolveConfigDir(storage);
  if (!dir) return null;
  const mod = pathFor(storage.platform);
  let realCwd = mod.resolve(cwd);
  try {
    realCwd = fs.realpathSync.native(cwd);
  } catch {
    /* synthetic path */
  }
  return {
    dir,
    filePath: mod.join(
      dir,
      `login-${createHash("sha256").update(realCwd).digest("hex").slice(0, 16)}.json`,
    ),
  };
}

export function checkHomeOrRoot(
  cwd: string,
  homeDir: string | null,
  platform: NodeJS.Platform,
): "root" | "home" | null {
  const mod = platform === "win32" ? path.win32 : path;
  const resolved = mod.resolve(cwd);
  if (mod.parse(resolved).root === resolved) return "root";
  if (!homeDir) return null;
  const norm = (d: string) =>
    platform === "win32" ? d.replace(/[\\/]+$/, "").toLowerCase() : d.replace(/\/+$/, "");
  const resolvedHome = mod.resolve(homeDir);
  if (norm(resolved) === norm(resolvedHome)) return "home";
  const real = (d: string) => {
    try {
      return fs.realpathSync.native(d);
    } catch {
      return d;
    }
  };
  return platform !== "win32" && norm(real(resolved)) === norm(real(resolvedHome)) ? "home" : null;
}

function lstatSafe(target: string, label: string, kind: "file" | "dir"): fs.Stats | null {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(target);
  } catch (e) {
    if (errCode(e) === "ENOENT") return null;
    throw e;
  }
  if (stat.isSymbolicLink()) throw new Error(`${label} is a symlink`);
  if (kind === "file" ? !stat.isFile() : !stat.isDirectory())
    throw new Error(`${label} is not a ${kind === "file" ? "regular file" : "directory"}`);
  if (kind === "file" && stat.nlink !== 1) throw new Error(`${label} has multiple hard links`);
  return stat;
}

function withSingleLinkFd<T>(
  target: string,
  flags: number,
  label: string,
  fn: (fd: number, stat: fs.Stats) => T,
): T {
  let fd: number;
  try {
    fd = fs.openSync(target, flags | (fs.constants.O_NOFOLLOW ?? 0));
  } catch (e) {
    throw errCode(e) === "ELOOP" ? new Error(`${label} is a symlink`) : e;
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1)
      throw new Error(`${label} is not a single-link regular file`);
    return fn(fd, stat);
  } finally {
    fs.closeSync(fd);
  }
}

function readSafeFile(
  filePath: string,
  limit: number,
  label: string,
  encoding: "utf8" | "latin1",
): string | null {
  if (lstatSafe(filePath, label, "file") === null) return null;
  try {
    return withSingleLinkFd(filePath, fs.constants.O_RDONLY, label, (fd, stat) => {
      if (stat.size > limit) throw new Error(`${label} exceeds ${limit} bytes`);
      const buf = fs.readFileSync(fd);
      if (buf.length > limit) throw new Error(`${label} exceeds ${limit} bytes`);
      return buf.toString(encoding);
    });
  } catch (e) {
    if (errCode(e) === "ENOENT") return null;
    throw e;
  }
}

function writeExclusive(
  target: string,
  content: string,
  mode: number,
  platform: NodeJS.Platform,
): void {
  const fd = fs.openSync(
    target,
    fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      (fs.constants.O_NOFOLLOW ?? 0),
    mode,
  );
  try {
    fs.writeFileSync(fd, content, "utf8");
    if (platform !== "win32") fs.fchmodSync(fd, mode);
  } catch (e) {
    fs.rmSync(target, { force: true }); // half a key would look like a key
    throw e;
  } finally {
    fs.closeSync(fd);
  }
}

function appendOrCreateLine(
  target: string,
  line: string,
  createMode: number,
  existing: string | null,
  platform: NodeJS.Platform,
  label: string,
): void {
  if (existing === null) {
    writeExclusive(target, `${line}\n`, createMode, platform);
    return;
  }
  const eol = existing.includes("\r\n") ? "\r\n" : "\n";
  // Always on a line of its own, whatever the file ends with by now.
  const added = Buffer.from(`${eol}${line}${eol}`);
  withSingleLinkFd(target, fs.constants.O_WRONLY | fs.constants.O_APPEND, label, (fd) => {
    if (fs.writeSync(fd, added) < added.length)
      throw new Error(
        `the disk is full; look at the last line of ${label} and remove it if it is unfinished`,
      );
  });
}

function parsePendingFile(filePath: string, expectedControl?: string): PendingLogin | null {
  try {
    const raw = readSafeFile(filePath, MAX_CONFIG_BYTES, "pending login", "utf8");
    const parsed: unknown = raw === null ? null : JSON.parse(raw);
    if (!isRecord(parsed)) return null;
    const verifier = readNonEmptyString(parsed, "verifier");
    const name = readNonEmptyString(parsed, "name");
    const control = readNonEmptyString(parsed, "control");
    if (!verifier || !VERIFIER_RE.test(verifier) || !name || [...name].length > 60 || !control)
      return null;
    return expectedControl === undefined || control === expectedControl
      ? { verifier, name, control }
      : null;
  } catch {
    return null;
  }
}

export function readPendingLogin(
  storage: StorageEnv,
  cwd: string,
  control: string,
): PendingLogin | null {
  const loc = pendingLoginPath(storage, cwd);
  try {
    return loc && lstatSafe(loc.dir, "config directory", "dir")
      ? parsePendingFile(loc.filePath, control)
      : null;
  } catch {
    return null;
  }
}

export function savePendingLogin(storage: StorageEnv, cwd: string, created: PendingLogin) {
  const loc = pendingLoginPath(storage, cwd);
  if (!loc)
    return {
      pending: created,
      saved: false,
      dir: null,
      error: "could not determine the config folder",
    };
  const ok = (pending: PendingLogin) => ({ pending, saved: true, dir: loc.dir, error: null });
  try {
    if (lstatSafe(loc.dir, "config directory", "dir") === null) {
      fs.mkdirSync(loc.dir, { recursive: true, mode: 0o700 });
      lstatSafe(loc.dir, "config directory", "dir");
    } else fs.accessSync(loc.dir, fs.constants.W_OK);
    if (storage.platform !== "win32") fs.chmodSync(loc.dir, 0o700);
    try {
      // For people who keep their config folder in git.
      const ignoreFile = pathFor(storage.platform).join(loc.dir, ".gitignore");
      writeExclusive(ignoreFile, "*\n", 0o600, storage.platform);
    } catch (e) {
      if (errCode(e) !== "EEXIST") throw e;
    }
    const body = `${JSON.stringify(created, null, 2)}\n`;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        writeExclusive(loc.filePath, body, 0o600, storage.platform);
        return ok(created);
      } catch (e) {
        if (errCode(e) !== "EEXIST") throw e;
      }
      const existing = parsePendingFile(loc.filePath, created.control);
      if (existing) return ok(existing);
      if (attempt === 1) throw new Error("pending login file could not be read after replacement");
      try {
        fs.unlinkSync(loc.filePath);
      } catch (e) {
        if (errCode(e) !== "ENOENT") throw e;
      }
    }
    return ok(created);
  } catch (e) {
    return { pending: created, saved: false, dir: loc.dir, error: errorText(e) };
  }
}

export function deletePendingLogin(storage: StorageEnv, cwd: string, verifier: string): void {
  try {
    const loc = pendingLoginPath(storage, cwd);
    if (
      loc &&
      lstatSafe(loc.dir, "config directory", "dir") &&
      parsePendingFile(loc.filePath)?.verifier === verifier
    )
      fs.unlinkSync(loc.filePath);
  } catch {
    /* best-effort */
  }
}

function inspectFile(cwd: string, base: string) {
  try {
    const existing = readSafeFile(path.join(cwd, base), MAX_TEXT_BYTES, base, "latin1");
    if (existing !== null && isUtf16(existing))
      return { error: `${base} is UTF-16 or binary. Convert it to UTF-8 first.` };
    let writable = true;
    try {
      fs.accessSync(existing !== null ? path.join(cwd, base) : cwd, fs.constants.W_OK);
    } catch {
      writable = false;
    }
    return { error: null, existing, writable };
  } catch (e) {
    const msg = errorText(e);
    return { error: msg.startsWith(base) ? msg : `${base} cannot be used: ${msg}` };
  }
}

/** Asks git a yes/no question; null when it cannot answer. */
function askGit(cwd: string, env: NodeJS.ProcessEnv, args: string[]): boolean | null {
  // Ask about this folder, not about the repository that GIT_DIR and the like may name.
  const plain = Object.entries(env).filter(([name]) => !name.startsWith("GIT_"));
  try {
    execFileSync("git", args, { cwd, env: Object.fromEntries(plain), stdio: "ignore" });
    return true;
  } catch (e) {
    return isRecord(e) && e.status === 1 ? false : null;
  }
}

function insideRepository(cwd: string): boolean {
  for (let dir = path.resolve(cwd); ; dir = path.dirname(dir)) {
    if (fs.existsSync(path.join(dir, ".git"))) return true;
    if (path.dirname(dir) === dir) return false;
  }
}

export function checkDestination(storage: StorageEnv, cwd: string): DestinationCheck {
  const special = checkHomeOrRoot(cwd, resolveHomeDir(storage), storage.platform);
  if (special)
    return {
      status: "unusable",
      reason: `Cannot write .env in ${special === "home" ? "your home folder" : "the root folder"}. Run this in your project's folder.`,
    };
  let base: ".env" | ".env.local" = ".env";
  try {
    fs.lstatSync(path.join(cwd, ".env.local"));
    base = ".env.local";
  } catch {
    /* default */
  }
  const filePath = path.join(cwd, base);
  const file = inspectFile(cwd, base);
  if (file.error !== null) return { status: "unusable", reason: file.error };
  const body = file.existing?.startsWith("\xef\xbb\xbf") ? file.existing.slice(3) : file.existing;
  // The last assignment is the one that counts.
  const value = body
    ?.split(/\r\n|\r|\n/)
    .map((line) => ENV_ASSIGN_RE.exec(line)?.[1])
    .filter((v) => v !== undefined)
    .at(-1);
  if (value !== undefined && !EMPTY_ENV_VALUE_RE.test(value))
    return { status: "exists", base, filePath };
  if (!file.writable) return { status: "unusable", reason: `${base} is not writable.` };
  const tracked = askGit(cwd, storage.env, ["ls-files", "--error-unmatch", "--", base]);
  if (tracked === null && file.existing !== null && insideRepository(cwd))
    return {
      status: "unusable",
      reason: `Could not ask git whether it tracks ${base}. Check that git works here.`,
    };
  if (tracked)
    return {
      status: "unusable",
      reason: `${base} is tracked by git. Untrack it ('git rm --cached ${base}')${base === ".env" ? " or create .env.local" : ""} first.`,
    };
  const ok = { status: "ok" as const, base, filePath, existing: file.existing };
  if (askGit(cwd, storage.env, ["check-ignore", "-q", "--", base]))
    return { ...ok, addToGitignore: false, gitignore: null };
  // Also without a repository: the usual next steps are "git init" and "git add .".
  const ignore = inspectFile(cwd, ".gitignore");
  const lastRule = ignore.existing?.split(/\r?\n/).filter(Boolean).at(-1);
  if (ignore.error === null && lastRule === base)
    return { ...ok, addToGitignore: false, gitignore: null };
  if (ignore.error !== null || !ignore.writable)
    return {
      status: "unusable",
      reason: `Cannot add ${base} to .gitignore: ${ignore.error ?? "it is not writable."}`,
    };
  return { ...ok, addToGitignore: true, gitignore: ignore.existing };
}

export function writeKeyToDestination(
  dest: DestinationOk,
  key: string,
  platform: NodeJS.Platform,
): void {
  if (dest.addToGitignore) {
    const target = path.join(path.dirname(dest.filePath), ".gitignore");
    appendOrCreateLine(target, dest.base, 0o644, dest.gitignore, platform, ".gitignore");
  }
  appendOrCreateLine(
    dest.filePath,
    `TRUSTEDROUTER_API_KEY=${key}`,
    0o600,
    dest.existing,
    platform,
    dest.base,
  );
}
