import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { EXIT_AUTH, EXIT_ERROR, EXIT_SUCCESS, EXIT_USAGE, runCli } from "../dist/cli/main.js";
import {
  POLL_INTERVAL_MS,
  WAIT_TIMEOUT_MS,
  checkHomeOrRoot,
  pendingLoginPath,
  resolveConfigDir,
} from "../dist/cli/login.js";
import { checkDestination, writeKeyToDestination } from "../dist/cli/login-files.js";
import { DEFAULT_API_BASE_URL } from "../dist/index.js";

const isWin = process.platform === "win32";
const skipChmod = isWin ? "chmod permissions are not enforced on Windows" : false;
const USAGE_LINE = `Use it with the OpenAI-compatible API at ${DEFAULT_API_BASE_URL}. Start with the model anthropic/claude-haiku-5.5.`;

function makeTempEnv() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tr-login-"));
  const [home, xdg, project, project2] = ["home", "xdg", "project", "project2"].map((d) => {
    const p = path.join(root, d);
    fs.mkdirSync(p, { recursive: true });
    return p;
  });
  const configDir = path.join(xdg, "trustedrouter");
  const pendingFor = (dir) =>
    path.join(
      configDir,
      `login-${createHash("sha256").update(fs.realpathSync.native(dir)).digest("hex").slice(0, 16)}.json`,
    );
  return {
    root,
    home,
    xdg,
    env: {
      HOME: home,
      USERPROFILE: home,
      XDG_CONFIG_HOME: xdg,
      APPDATA: xdg,
      PATH: process.env.PATH,
    },
    project,
    project2,
    configDir,
    pendingFor,
    pendingFile: pendingFor(project),
    cleanup() {
      for (const p of [
        xdg,
        configDir,
        project,
        project2,
        path.join(project, ".env"),
        path.join(project, ".gitignore"),
      ]) {
        try {
          fs.chmodSync(p, 0o700);
        } catch {
          /* ignore */
        }
      }
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

function makeClock(start = Date.parse("2026-12-25T08:00:00Z")) {
  let current = start;
  const sleeps = [];
  return {
    now: () => current,
    sleeps,
    async sleep(ms, signal) {
      if (signal?.aborted) throw new Error("aborted");
      sleeps.push(ms);
      current += ms;
    },
  };
}

function makeStream(isTTY = false) {
  const chunks = [];
  return {
    isTTY,
    write(c) {
      chunks.push(String(c));
      return true;
    },
    text: () => chunks.join(""),
  };
}

function makeFakeServer(handler, origin = "https://control.test") {
  const requests = [];
  const fetch = (input, init = {}) =>
    new Promise((resolve, reject) => {
      const signal = init.signal;
      const onAbort = () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
      if (signal?.aborted) {
        onAbort();
        return;
      }
      signal?.addEventListener("abort", onAbort, { once: true });
      const parsed = new URL(String(input));
      assert.equal(parsed.origin, origin, `unexpected origin: ${parsed.origin}`);
      let body = null;
      try {
        body = typeof init.body === "string" && init.body ? JSON.parse(init.body) : null;
      } catch {
        body = init.body;
      }
      const entry = {
        method: init.method ?? "GET",
        url: parsed.pathname,
        headers: init.headers ?? {},
        body,
      };
      requests.push(entry);
      let statusCode = 200;
      let headers = {};
      let settled = false;
      const res = {
        writeHead(code, hdrs = {}) {
          statusCode = code;
          headers = hdrs;
          return res;
        },
        end(chunk = "") {
          if (settled) return;
          settled = true;
          signal?.removeEventListener("abort", onAbort);
          resolve(
            new Response(statusCode >= 300 && statusCode < 400 && !chunk ? null : String(chunk), {
              status: statusCode,
              headers,
            }),
          );
        },
      };
      Promise.resolve(handler(entry, res)).catch((err) => {
        if (!settled) {
          settled = true;
          signal?.removeEventListener("abort", onAbort);
          reject(err);
        }
      });
    });
  return { origin, controlBaseUrl: `${origin}/v1`, requests, fetch };
}

function extractLink(text) {
  const match = text.match(/https?:\/\/\S+/);
  assert.ok(match, `expected link in output:\n${text}`);
  return match[0];
}

function initGitRepo(dir) {
  execFileSync("git", ["init", "-q"], { cwd: dir });
  execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: dir });
  execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });
}

async function run(
  argv,
  {
    cwd,
    env = {},
    isTTY = false,
    stdinTTY = isTTY,
    platform = process.platform,
    signal = null,
    clock = makeClock(),
    opened = [],
    server = null,
    dependencies = {},
  } = {},
) {
  const stdout = makeStream(isTTY);
  const stderr = makeStream(false);
  const code = await runCli(argv, {
    cwd,
    env,
    platform,
    stdout,
    stderr,
    signal,
    stdin: { isTTY: stdinTTY, async *[Symbol.asyncIterator]() {} },
    dependencies: {
      ...(server ? { fetch: server.fetch } : {}),
      now: clock.now,
      sleep: clock.sleep,
      openBrowser(url, plat) {
        opened.push({ url, platform: plat });
      },
      ...dependencies,
    },
  });
  return { code, stdout: stdout.text(), stderr: stderr.text(), opened, clock };
}

test("two-step PKCE login writes per-project pending file, creates .env, never prints key, and isolates projects", async () => {
  const tmp = makeTempEnv();
  const approved = new Map();
  const server = makeFakeServer((req, res) => {
    assert.equal(req.method, "POST");
    assert.equal(req.url, "/v1/auth/keys");
    const challenge = createHash("sha256").update(req.body.code_verifier).digest("base64url");
    const key = approved.get(challenge);
    if (!key) {
      res.writeHead(202).end();
      return;
    }
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ key }));
  });
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
      CLAUDECODE: "1",
    };

    const first = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(first.code, EXIT_SUCCESS);
    assert.equal(first.stderr, "");
    assert.equal(server.requests.length, 0);
    assert.match(
      first.stdout,
      /After they approve, run the same command again\. It puts the key into \.env\./,
    );

    const link = extractLink(first.stdout);
    const saved = JSON.parse(fs.readFileSync(tmp.pendingFile, "utf8"));
    assert.deepEqual(Object.keys(saved).sort(), ["control", "name", "verifier"]);
    assert.equal(saved.name, "Claude Code");
    assert.equal(saved.control, server.origin);
    const challenge = createHash("sha256").update(saved.verifier).digest("base64url");
    assert.equal(new URL(link).searchParams.get("code_challenge"), challenge);
    assert.equal(fs.readFileSync(path.join(tmp.configDir, ".gitignore"), "utf8"), "*\n");
    if (!isWin) {
      assert.equal(fs.statSync(tmp.configDir).mode & 0o777, 0o700);
      assert.equal(fs.statSync(tmp.pendingFile).mode & 0o777, 0o600);
    }

    // Pending 202 via symlink to the same project shows the exact same link.
    const symlinkProj = path.join(tmp.root, "project-link");
    fs.symlinkSync(tmp.project, symlinkProj);
    const stillPending = await run(["login"], { cwd: symlinkProj, env, server });
    assert.equal(stillPending.code, EXIT_SUCCESS);
    assert.equal(extractLink(stillPending.stdout), link);
    assert.equal(server.requests.length, 1);

    // A second project gets its own pending file and its own link.
    const proj2First = await run(["login"], { cwd: tmp.project2, env, server });
    assert.equal(proj2First.code, EXIT_SUCCESS);
    assert.notEqual(extractLink(proj2First.stdout), link);
    assert.ok(fs.existsSync(tmp.pendingFor(tmp.project2)));

    // Approval writes .env (0600), deletes pending file, creates no credentials.json, and never prints key.
    const exampleKey = "sk-tr-example";
    approved.set(challenge, exampleKey);
    const second = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(second.code, EXIT_SUCCESS);
    assert.equal(second.stdout, `Approved. TRUSTEDROUTER_API_KEY is in .env.\n${USAGE_LINE}\n`);
    assert.equal(second.stdout.includes("sk-tr"), false);
    assert.equal(second.stderr.includes("sk-tr"), false);
    assert.equal(fs.existsSync(tmp.pendingFile), false);
    assert.equal(fs.existsSync(path.join(tmp.configDir, "credentials.json")), false);
    assert.equal(
      fs.readFileSync(path.join(tmp.project, ".env"), "utf8"),
      `TRUSTEDROUTER_API_KEY=${exampleKey}\n`,
    );
    if (!isWin) assert.equal(fs.statSync(path.join(tmp.project, ".env")).mode & 0o777, 0o600);
  } finally {
    tmp.cleanup();
  }
});

test("existing key in .env or .env.local exits 0 immediately without calling server; empty assignments proceed", async () => {
  const tmp = makeTempEnv();
  const server = makeFakeServer((_req, res) =>
    res
      .writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ key: "sk-tr-new-key" })),
  );
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };
    const envFile = path.join(tmp.project, ".env");

    for (const content of [
      "TRUSTEDROUTER_API_KEY=sk-existing\n",
      'export TRUSTEDROUTER_API_KEY="sk-existing" # comment\n',
      "  TRUSTEDROUTER_API_KEY = 'sk-existing'\n",
      "\ufeffTRUSTEDROUTER_API_KEY=sk-existing\n",
      "TRUSTEDROUTER_API_KEY=\nTRUSTEDROUTER_API_KEY=sk-second\n",
      'TRUSTEDROUTER_API_KEY=" "\n',
    ]) {
      fs.writeFileSync(envFile, content, "utf8");
      const res = await run(["login"], { cwd: tmp.project, env, server });
      assert.equal(res.code, EXIT_SUCCESS, content);
      assert.equal(res.stdout, `TRUSTEDROUTER_API_KEY is already in .env.\n${USAGE_LINE}\n`);
      assert.equal(server.requests.length, 0);
      assert.equal(fs.readFileSync(envFile, "utf8"), content);
    }

    // The address is shown to the agent, so it may not carry a password.
    const secret = { ...env, TRUSTEDROUTER_BASE_URL: "https://proxy:hunter2@127.0.0.1/v1" };
    const refused = await run(["login"], { cwd: tmp.project, env: secret, server });
    assert.equal(refused.code, EXIT_ERROR);
    assert.match(refused.stderr, /API base URL must not contain credentials/);
    assert.doesNotMatch(refused.stdout + refused.stderr, /hunter2/);

    for (const content of [
      "TRUSTEDROUTER_API_KEY=\n",
      "TRUSTEDROUTER_API_KEY=sk-first\nTRUSTEDROUTER_API_KEY=\n",
      'TRUSTEDROUTER_API_KEY="" # placeholder\n',
      "TRUSTEDROUTER_API_KEY=``\n",
      "export TRUSTEDROUTER_API_KEY=''  # placeholder\n",
      "# TRUSTEDROUTER_API_KEY=sk-commented\n",
      "OTHER_TRUSTEDROUTER_API_KEY=sk-other\n",
    ]) {
      fs.writeFileSync(envFile, content, "utf8");
      fs.rmSync(tmp.pendingFile, { force: true });
      const res = await run(["login"], { cwd: tmp.project, env, server });
      assert.equal(res.code, EXIT_SUCCESS, content);
      assert.match(res.stdout, /Show this link to your user/);
    }

    const envLocal = path.join(tmp.project2, ".env.local");
    fs.writeFileSync(envLocal, "OTHER=1\n");
    const localWait = await run(["login"], { cwd: tmp.project2, env, server });
    assert.equal(localWait.code, EXIT_SUCCESS);
    assert.match(localWait.stdout, /puts the key into \.env\.local\./);
    const localDone = await run(["login"], { cwd: tmp.project2, env, server });
    assert.equal(localDone.code, EXIT_SUCCESS);
    assert.equal(
      localDone.stdout,
      `Approved. TRUSTEDROUTER_API_KEY is in .env.local.\n${USAGE_LINE}\n`,
    );
    assert.equal(
      fs.readFileSync(envLocal, "utf8"),
      "OTHER=1\n\nTRUSTEDROUTER_API_KEY=sk-tr-new-key\n",
    );
    assert.equal(fs.existsSync(path.join(tmp.project2, ".env")), false);
    const localAgain = await run(["login"], { cwd: tmp.project2, env, server });
    assert.equal(localAgain.code, EXIT_SUCCESS);
    assert.equal(
      localAgain.stdout,
      `TRUSTEDROUTER_API_KEY is already in .env.local.\n${USAGE_LINE}\n`,
    );
  } finally {
    tmp.cleanup();
  }
});

test("destination checks refuse home, root, symlink, hardlink (nlink), oversized, UTF-16, and check before collecting", async () => {
  const tmp = makeTempEnv();
  const server = makeFakeServer((_req, res) =>
    res
      .writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ key: "sk-tr-never-collected" })),
  );
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };

    for (const dir of [tmp.home, path.parse(tmp.root).root]) {
      const res = await run(["login"], { cwd: dir, env, server });
      assert.equal(res.code, EXIT_ERROR);
      assert.match(res.stderr, /Run this in your project's folder\./);
      assert.equal(res.stdout, "");
    }

    const victim = path.join(tmp.root, "victim.txt");
    fs.writeFileSync(victim, "KEEP\n");
    fs.symlinkSync(victim, path.join(tmp.project, ".env"));
    const sym = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(sym.code, EXIT_ERROR);
    assert.match(sym.stderr, /symlink/);
    assert.equal(fs.readFileSync(victim, "utf8"), "KEEP\n");
    fs.unlinkSync(path.join(tmp.project, ".env"));

    const other = path.join(tmp.root, "hardlink-src");
    fs.writeFileSync(other, "FOO=1\n");
    fs.linkSync(other, path.join(tmp.project, ".env"));
    const hard = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(hard.code, EXIT_ERROR);
    assert.match(hard.stderr, /hard links|single-link/);
    fs.unlinkSync(path.join(tmp.project, ".env"));

    fs.writeFileSync(path.join(tmp.project, ".env"), "A".repeat(1024 * 1024 + 1));
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_ERROR);
    fs.writeFileSync(path.join(tmp.project, ".env"), Buffer.from([0xff, 0xfe, 0x41, 0x00]));
    const utf16 = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(utf16.code, EXIT_ERROR);
    assert.match(utf16.stderr, /UTF-16/);

    // Check runs BEFORE collecting from the server when a pending login already exists.
    fs.mkdirSync(tmp.configDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      tmp.pendingFile,
      JSON.stringify({ verifier: "v".repeat(43), name: "Test", control: server.origin }),
      { mode: 0o600 },
    );
    const blocked = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(blocked.code, EXIT_ERROR);
    assert.equal(server.requests.length, 0);
    assert.ok(fs.existsSync(tmp.pendingFile));
  } finally {
    tmp.cleanup();
  }
});

test(
  "read-only .env or directory is refused before asking (when no key exists)",
  { skip: skipChmod },
  async () => {
    const tmp = makeTempEnv();
    const server = makeFakeServer((_req, res) =>
      res
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify({ key: "sk-tr-never" })),
    );
    try {
      const env = {
        ...tmp.env,
        TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
      };
      const envFile = path.join(tmp.project, ".env");
      fs.writeFileSync(envFile, "FOO=1\n", { mode: 0o444 });
      const roFile = await run(["login"], { cwd: tmp.project, env, server });
      assert.equal(roFile.code, EXIT_ERROR);
      assert.equal(roFile.stdout, "");
      assert.equal(server.requests.length, 0);

      fs.chmodSync(envFile, 0o600);
      fs.writeFileSync(envFile, "TRUSTEDROUTER_API_KEY=sk-existing\n");
      fs.chmodSync(envFile, 0o444);
      assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);

      fs.chmodSync(tmp.project2, 0o555);
      const roDir = await run(["login"], { cwd: tmp.project2, env, server });
      assert.equal(roDir.code, EXIT_ERROR);
      assert.equal(server.requests.length, 0);
    } finally {
      tmp.cleanup();
    }
  },
);

test("outside a repository the env file is added to .gitignore once, before a later git init", async () => {
  const tmp = makeTempEnv();
  const umask = process.umask();
  const server = makeFakeServer((_req, res) =>
    res
      .writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ key: "sk-tr-early-key" })),
  );
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };
    // The config folder may be part of someone's own repository, and older than this program.
    fs.mkdirSync(tmp.configDir);
    process.umask(0o077); // git must be able to read .gitignore under any
    await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(fs.readFileSync(path.join(tmp.configDir, ".gitignore"), "utf8"), "*\n");
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    assert.equal(fs.readFileSync(path.join(tmp.project, ".gitignore"), "utf8"), ".env\n");
    if (!isWin) assert.equal(fs.statSync(path.join(tmp.project, ".gitignore")).mode & 0o777, 0o644);
    initGitRepo(tmp.project);
    const added = execFileSync("git", ["add", "--dry-run", "."], {
      cwd: tmp.project,
      encoding: "utf8",
    });
    assert.equal(added, "add '.gitignore'\n");

    fs.writeFileSync(path.join(tmp.project2, ".gitignore"), "dist/\n.env\n");
    await run(["login"], { cwd: tmp.project2, env, server });
    assert.equal((await run(["login"], { cwd: tmp.project2, env, server })).code, EXIT_SUCCESS);
    assert.equal(fs.readFileSync(path.join(tmp.project2, ".gitignore"), "utf8"), "dist/\n.env\n");
  } finally {
    process.umask(umask);
    tmp.cleanup();
  }
});

test("a key saved by another copy ends the login, and an edit during the check keeps its value", async () => {
  const tmp = makeTempEnv();
  const envFile = path.join(tmp.project, ".env");
  let answer = null;
  const server = makeFakeServer((_req, res) => answer(res));
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };
    await run(["login"], { cwd: tmp.project, env, server });
    answer = (res) => {
      fs.writeFileSync(envFile, "TRUSTEDROUTER_API_KEY=sk-other-copy\n");
      res.writeHead(202).end();
    };
    const second = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(second.stdout, `TRUSTEDROUTER_API_KEY is already in .env.\n${USAGE_LINE}\n`);

    // A file that can no longer be written is reported at once, not after the approval.
    fs.rmSync(envFile);
    await run(["login"], { cwd: tmp.project, env, server });
    answer = (res) => {
      fs.mkdirSync(envFile);
      res.writeHead(202).end();
    };
    const blocked = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(blocked.code, EXIT_ERROR);
    assert.match(blocked.stderr, /\.env is not a regular file/);

    fs.writeFileSync(path.join(tmp.project2, ".env"), "OLD=value\n");
    const checked = checkDestination({ env, platform: process.platform }, tmp.project2);
    fs.writeFileSync(path.join(tmp.project2, ".env"), "SETTING=new");
    writeKeyToDestination(checked, "sk-tr-k", process.platform);
    assert.equal(
      fs.readFileSync(path.join(tmp.project2, ".env"), "utf8"),
      "SETTING=new\nTRUSTEDROUTER_API_KEY=sk-tr-k\n",
    );
  } finally {
    tmp.cleanup();
  }
});

test("a full disk leaves no new file, and names the unfinished line in an existing one", async () => {
  const tmp = makeTempEnv();
  const envFile = path.join(tmp.project, ".env");
  const { writeFileSync, writeSync } = fs;
  const save = () => {
    const dest = checkDestination({ env: tmp.env, platform: process.platform }, tmp.project);
    writeKeyToDestination({ ...dest, addToGitignore: false }, "sk-tr-long-key", process.platform);
  };
  try {
    fs.writeFileSync = (target, content, ...rest) => {
      if (!String(content).includes("sk-tr")) return writeFileSync(target, content, ...rest);
      writeFileSync(target, String(content).slice(0, -8));
      throw new Error("no space left");
    };
    assert.throws(save, /no space left/);
    assert.equal(fs.existsSync(envFile), false);

    writeFileSync(envFile, "OLD=value\n");
    fs.writeSync = (fd, data) => writeSync(fd, data.subarray(0, -8));
    assert.throws(save, /look at the last line of \.env and remove it if it is unfinished/);
    assert.match(fs.readFileSync(envFile, "utf8"), /^OLD=value\n\nTRUSTEDROUTER_API_KEY=/);
  } finally {
    Object.assign(fs, { writeFileSync, writeSync });
    tmp.cleanup();
  }
});

test("git repo checks refuse tracked files with matching advice, update .gitignore, and do without git", async () => {
  const tmp = makeTempEnv();
  const server = makeFakeServer((_req, res) =>
    res
      .writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ key: "sk-tr-git-key" })),
  );
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };
    initGitRepo(tmp.project);
    initGitRepo(tmp.project2);

    // Tracked .env refused with advice for .env, also while GIT_DIR names another repository.
    fs.writeFileSync(path.join(tmp.project, ".env"), "FOO=1\n");
    execFileSync("git", ["add", ".env"], { cwd: tmp.project });
    const trackedEnv = await run(["login"], {
      cwd: tmp.project,
      env: { ...env, GIT_DIR: path.join(tmp.project2, ".git") },
      server,
    });
    assert.equal(trackedEnv.code, EXIT_ERROR);
    assert.match(trackedEnv.stderr, /git rm --cached \.env/);
    assert.match(trackedEnv.stderr, /\.env\.local/);
    assert.equal(server.requests.length, 0);

    // Tracked .env.local refused without suggesting to create .env.local.
    fs.writeFileSync(path.join(tmp.project, ".env.local"), "FOO=1\n");
    execFileSync("git", ["add", ".env.local"], { cwd: tmp.project });
    const trackedLocal = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(trackedLocal.code, EXIT_ERROR);
    assert.match(trackedLocal.stderr, /git rm --cached \.env\.local/);
    assert.equal(trackedLocal.stderr.includes("create .env.local"), false);

    // Untracked repo with usable .gitignore: appends .env preserving no-trailing-newline and Latin-1 bytes.
    const giPath = path.join(tmp.project2, ".gitignore");
    const rawGi = Buffer.from([0x64, 0x69, 0x73, 0x74, 0x2f, 0x20, 0x23, 0x20, 0xe9]);
    fs.writeFileSync(giPath, rawGi);
    assert.equal((await run(["login"], { cwd: tmp.project2, env, server })).code, EXIT_SUCCESS);
    assert.equal((await run(["login"], { cwd: tmp.project2, env, server })).code, EXIT_SUCCESS);
    assert.deepEqual(fs.readFileSync(giPath), Buffer.concat([rawGi, Buffer.from("\n.env\n")]));
    assert.equal(
      fs.readFileSync(path.join(tmp.project2, ".env"), "utf8"),
      "TRUSTEDROUTER_API_KEY=sk-tr-git-key\n",
    );

    // Without a git to ask, a file that it might track is left alone, and a new one is fine.
    fs.writeFileSync(path.join(tmp.project2, ".env"), "FOO=1\n");
    const noGit = { ...env, PATH: tmp.root };
    const unsure = await run(["login"], { cwd: tmp.project2, env: noGit, server });
    assert.equal(unsure.code, EXIT_ERROR);
    assert.match(unsure.stderr, /Could not ask git/);
    fs.unlinkSync(path.join(tmp.project2, ".env"));
    await run(["login"], { cwd: tmp.project2, env: noGit, server });
    const fresh = await run(["login"], { cwd: tmp.project2, env: noGit, server });
    assert.equal(fresh.code, EXIT_SUCCESS);
    assert.deepEqual(fs.readFileSync(giPath), Buffer.concat([rawGi, Buffer.from("\n.env\n")]));

    // A rule that takes .env back is followed by a new line, also before git init.
    const early = path.join(tmp.root, "early");
    fs.mkdirSync(early);
    fs.writeFileSync(path.join(early, ".gitignore"), ".env\n!.env\n.env\t\n");
    await run(["login"], { cwd: early, env, server });
    assert.equal((await run(["login"], { cwd: early, env, server })).code, EXIT_SUCCESS);
    assert.equal(
      fs.readFileSync(path.join(early, ".gitignore"), "utf8"),
      ".env\n!.env\n.env\t\n\n.env\n",
    );

    // Hardlinked .gitignore when .env is not ignored is refused.
    const repo3 = path.join(tmp.root, "repo3");
    fs.mkdirSync(repo3);
    initGitRepo(repo3);
    const giSrc = path.join(tmp.root, "gi-src");
    fs.writeFileSync(giSrc, "dist/\n");
    fs.linkSync(giSrc, path.join(repo3, ".gitignore"));
    const giHard = await run(["login"], { cwd: repo3, env, server });
    assert.equal(giHard.code, EXIT_ERROR);
    assert.match(giHard.stderr, /\.gitignore/);
  } finally {
    tmp.cleanup();
  }
});

test("pending login replacement uses wx: damaged, oversized, wrong-control, symlink, and hardlinked files are replaced safely", async () => {
  const tmp = makeTempEnv();
  const server = makeFakeServer((_req, res) => res.writeHead(202).end());
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };
    fs.mkdirSync(tmp.configDir, { recursive: true, mode: 0o700 });

    for (const bad of [
      "{not json",
      "x".repeat(70 * 1024),
      JSON.stringify({ verifier: "v".repeat(43), name: "Old", control: "https://other.test" }),
    ]) {
      fs.writeFileSync(tmp.pendingFile, bad, { mode: 0o600 });
      const res = await run(["login"], { cwd: tmp.project, env, server });
      assert.equal(res.code, EXIT_SUCCESS);
      assert.equal(server.requests.length, 0);
      assert.equal(JSON.parse(fs.readFileSync(tmp.pendingFile, "utf8")).control, server.origin);
    }

    const victim = path.join(tmp.root, "victim-hard");
    fs.writeFileSync(victim, "precious-hard");
    fs.unlinkSync(tmp.pendingFile);
    fs.linkSync(victim, tmp.pendingFile);
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    assert.equal(fs.readFileSync(victim, "utf8"), "precious-hard");
    assert.equal(fs.statSync(tmp.pendingFile).nlink, 1);

    const victimSym = path.join(tmp.root, "victim-sym");
    fs.writeFileSync(victimSym, "precious-sym");
    fs.unlinkSync(tmp.pendingFile);
    fs.symlinkSync(victimSym, tmp.pendingFile);
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    assert.equal(fs.readFileSync(victimSym, "utf8"), "precious-sym");
    assert.equal(fs.lstatSync(tmp.pendingFile).isSymbolicLink(), false);
  } finally {
    tmp.cleanup();
  }
});

test("unreadable pending login file is replaced", { skip: skipChmod }, async () => {
  const tmp = makeTempEnv();
  const server = makeFakeServer((_req, res) => res.writeHead(202).end());
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };
    fs.mkdirSync(tmp.configDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      tmp.pendingFile,
      JSON.stringify({ verifier: "v".repeat(43), name: "Test", control: server.origin }),
      { mode: 0o000 },
    );
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    assert.equal(server.requests.length, 0);
    assert.equal(fs.statSync(tmp.pendingFile).mode & 0o777, 0o600);
  } finally {
    tmp.cleanup();
  }
});

test("pending login handles 400, transient errors with continue hint, verifier redaction, and invalid keys", async () => {
  const tmp = makeTempEnv();
  let mode = "400";
  const server = makeFakeServer((req, res) => {
    if (mode === "400") {
      res.writeHead(400).end("bad");
      return;
    }
    if (mode === "503") {
      res.writeHead(503).end("down");
      return;
    }
    if (mode === "429") {
      res.writeHead(429, { "retry-after": "5" }).end("slow");
      return;
    }
    if (mode === "408") {
      res.writeHead(408).end("timeout");
      return;
    }
    if (mode === "neterr") throw new Error(`socket failed for ${req.body.code_verifier}`);
    if (mode === "badkey") {
      res
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify({ key: "sk-bad key\ninjected" }));
      return;
    }
    res.writeHead(200, { "content-type": "application/json" }).end("not-json");
  });
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };

    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    const bad400 = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(bad400.code, EXIT_ERROR);
    assert.match(
      bad400.stderr,
      /The saved login could not be used\. Run the same command again for a new link\./,
    );
    assert.equal(fs.existsSync(tmp.pendingFile), false);

    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    const savedVerifier = JSON.parse(fs.readFileSync(tmp.pendingFile, "utf8")).verifier;
    for (const nextMode of ["408", "429", "503", "neterr"]) {
      mode = nextMode;
      const res = await run(["login"], { cwd: tmp.project, env, server });
      assert.equal(res.code, EXIT_ERROR, nextMode);
      assert.match(res.stderr, /Run the same command again to continue\./);
      assert.equal(res.stderr.includes(savedVerifier), false);
      assert.ok(fs.existsSync(tmp.pendingFile));
    }

    for (const nextMode of ["badkey", "notjson"]) {
      mode = nextMode;
      const res = await run(["login"], { cwd: tmp.project, env, server });
      assert.equal(res.code, EXIT_ERROR, nextMode);
      assert.match(res.stderr, /malformed login response/);
      assert.equal(res.stderr.includes("sk-bad"), false);
      assert.equal(fs.existsSync(path.join(tmp.project, ".env")), false);
    }
  } finally {
    tmp.cleanup();
  }
});

test("waiting defaults only on interactive non-CI non-agent TTY, honours --wait/--no-wait, Retry-After, Ctrl-C, and timeout", async () => {
  const tmp = makeTempEnv();
  let calls = 0;
  let script = [];
  const server = makeFakeServer((_req, res) => {
    const step = script[Math.min(calls, script.length - 1)] ?? { status: 202 };
    calls += 1;
    res.writeHead(step.status, step.headers ?? {}).end(step.body ?? "");
  });
  try {
    const baseEnv = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };

    for (const extra of [
      { CI: "true" },
      { CLAUDECODE: "1" },
      { CURSOR_AGENT: "1" },
      { GEMINI_CLI: "1" },
      { CODEX_CI: "1" },
    ]) {
      const res = await run(["login"], {
        cwd: tmp.project,
        env: { ...baseEnv, ...extra },
        isTTY: true,
        server,
      });
      assert.equal(res.code, EXIT_SUCCESS);
      assert.match(res.stdout, /After they approve, run the same command again/);
      assert.equal(res.opened.length, 0);
      fs.rmSync(tmp.pendingFile, { force: true });
    }

    // A program that captures the output through a terminal of its own has no one to type.
    const captured = await run(["login"], {
      cwd: tmp.project,
      env: baseEnv,
      isTTY: true,
      stdinTTY: false,
      server,
    });
    assert.match(captured.stdout, /After they approve, run the same command again/);
    assert.equal(captured.opened.length, 0);
    fs.rmSync(tmp.pendingFile, { force: true });

    const noWait = await run(["login", "--no-wait"], {
      cwd: tmp.project,
      env: baseEnv,
      isTTY: true,
      server,
    });
    assert.equal(noWait.code, EXIT_SUCCESS);
    assert.match(noWait.stdout, /After they approve/);
    assert.equal(
      (await run(["login", "--wait", "--no-wait"], { cwd: tmp.project, env: baseEnv, server }))
        .code,
      EXIT_USAGE,
    );
    fs.rmSync(tmp.pendingFile, { force: true });

    calls = 0;
    script = [
      { status: 202 },
      { status: 429, headers: { "retry-after": "3" } },
      { status: 503, headers: { "retry-after": "999" } },
      {
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ key: "sk-tr-waited-key" }),
      },
    ];
    const waited = await run(["login"], {
      cwd: tmp.project,
      env: { ...baseEnv, CI: "false" },
      isTTY: true,
      server,
    });
    assert.equal(waited.code, EXIT_SUCCESS);
    assert.equal(waited.opened.length, 1);
    assert.deepEqual(waited.clock.sleeps, [POLL_INTERVAL_MS, POLL_INTERVAL_MS, 3_000, 60_000]);
    assert.equal(
      fs.readFileSync(path.join(tmp.project, ".env"), "utf8"),
      "TRUSTEDROUTER_API_KEY=sk-tr-waited-key\n",
    );

    fs.unlinkSync(path.join(tmp.project, ".env"));
    const ac = new AbortController();
    calls = 0;
    script = [{ status: 202 }];
    const aborted = await run(["login", "--wait"], {
      cwd: tmp.project,
      env: baseEnv,
      server,
      signal: ac.signal,
      dependencies: {
        sleep: async () => {
          ac.abort(new Error("interrupted"));
        },
      },
    });
    assert.equal(aborted.code, EXIT_ERROR);
    assert.match(aborted.stderr, /stopped waiting for approval; run login again to continue/);

    calls = 0;
    script = [{ status: 503 }];
    const clock = makeClock();
    const timedOut = await run(["login", "--wait"], {
      cwd: tmp.project,
      env: baseEnv,
      server,
      clock,
    });
    assert.equal(timedOut.code, EXIT_ERROR);
    assert.match(
      timedOut.stderr,
      /timed out after 10 minutes.*HTTP 503.*run login again to continue/,
    );
    assert.ok(clock.sleeps.reduce((a, b) => a + b, 0) >= WAIT_TIMEOUT_MS);

    calls = 0;
    script = [{ status: 403 }];
    fs.rmSync(tmp.pendingFile, { force: true });
    const authFail = await run(["login", "--wait"], { cwd: tmp.project, env: baseEnv, server });
    assert.equal(authFail.code, EXIT_AUTH);
    assert.equal(calls, 1);
  } finally {
    tmp.cleanup();
  }
});

test("unusable config folder exits 1 naming XDG_CONFIG_HOME/APPDATA, or keeps verifier in memory with --wait", async () => {
  const tmp = makeTempEnv();
  const server = makeFakeServer((_req, res) =>
    res
      .writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ key: "sk-tr-mem-key" })),
  );
  try {
    const blocker = path.join(tmp.root, "not-a-dir");
    fs.writeFileSync(blocker, "block");
    const envPosix = {
      HOME: tmp.home,
      XDG_CONFIG_HOME: blocker,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };

    const failPosix = await run(["login"], {
      cwd: tmp.project,
      env: envPosix,
      platform: "linux",
      server,
    });
    assert.equal(failPosix.code, EXIT_ERROR);
    assert.match(failPosix.stderr, /XDG_CONFIG_HOME/);

    const failWin = await run(["login"], {
      cwd: tmp.project,
      env: { TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl },
      platform: "win32",
      server,
    });
    assert.equal(failWin.code, EXIT_ERROR);
    assert.match(failWin.stderr, /APPDATA/);

    const okWait = await run(["login", "--wait"], { cwd: tmp.project, env: envPosix, server });
    assert.equal(okWait.code, EXIT_SUCCESS);
    assert.equal(
      fs.readFileSync(path.join(tmp.project, ".env"), "utf8"),
      "TRUSTEDROUTER_API_KEY=sk-tr-mem-key\n",
    );
  } finally {
    tmp.cleanup();
  }
});

test("writing preserves formatting/mode and keeps pending login when the write or re-check fails", async () => {
  const tmp = makeTempEnv();
  let hook = null;
  const server = makeFakeServer((_req, res) => {
    hook?.();
    res
      .writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ key: "sk-tr-write-key" }));
  });
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };
    const envFile = path.join(tmp.project, ".env");

    fs.writeFileSync(envFile, "A=1\r\nB=2", { mode: 0o640 });
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    assert.equal(
      fs.readFileSync(envFile, "utf8"),
      "A=1\r\nB=2\r\nTRUSTEDROUTER_API_KEY=sk-tr-write-key\r\n",
    );
    if (!isWin) assert.equal(fs.statSync(envFile).mode & 0o777, 0o640);

    fs.writeFileSync(envFile, "");
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    assert.equal(fs.readFileSync(envFile, "utf8"), "\nTRUSTEDROUTER_API_KEY=sk-tr-write-key\n");

    // Failed write during collection keeps pending login so fixing and re-running succeeds.
    fs.unlinkSync(envFile);
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    const src = path.join(tmp.root, "race-src");
    fs.writeFileSync(src, "FOO=1\n");
    hook = () => {
      fs.linkSync(src, envFile);
    };
    const failed = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(failed.code, EXIT_ERROR);
    assert.match(
      failed.stderr,
      /The key could not be saved: .*Fix that, run the same command again, and approve the same link once more\./,
    );
    assert.ok(fs.existsSync(tmp.pendingFile));

    hook = null;
    fs.unlinkSync(envFile);
    const recovered = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(recovered.code, EXIT_SUCCESS);
    assert.equal(fs.existsSync(tmp.pendingFile), false);
    assert.equal(fs.readFileSync(envFile, "utf8"), "TRUSTEDROUTER_API_KEY=sk-tr-write-key\n");

    // Another process writing a key during collection is detected without duplicating lines.
    fs.unlinkSync(envFile);
    assert.equal((await run(["login"], { cwd: tmp.project, env, server })).code, EXIT_SUCCESS);
    hook = () => {
      fs.writeFileSync(envFile, "TRUSTEDROUTER_API_KEY=sk-other-winner\n");
    };
    const raced = await run(["login"], { cwd: tmp.project, env, server });
    assert.equal(raced.code, EXIT_SUCCESS);
    assert.match(raced.stdout, /TRUSTEDROUTER_API_KEY is already in \.env\./);
    assert.equal(fs.readFileSync(envFile, "utf8"), "TRUSTEDROUTER_API_KEY=sk-other-winner\n");
    assert.equal(fs.existsSync(tmp.pendingFile), false);
  } finally {
    tmp.cleanup();
  }
});

test("JSON output, --name validation and 60-char limit, URL rules, removed features, and untouched existing commands", async () => {
  const tmp = makeTempEnv();
  let approve = false;
  const server = makeFakeServer((_req, res) => {
    if (!approve) {
      res.writeHead(202).end();
      return;
    }
    res
      .writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ key: "sk-tr-json-key" }));
  });
  try {
    const env = {
      ...tmp.env,
      TRUSTEDROUTER_CONTROL_BASE_URL: server.controlBaseUrl,
    };

    assert.equal(
      (await run(["login", "--name", "   "], { cwd: tmp.project, env, server })).code,
      EXIT_USAGE,
    );
    assert.equal(
      (await run(["login", "--name", "bad\nname"], { cwd: tmp.project, env, server })).code,
      EXIT_USAGE,
    );
    const waitJson = await run(["login", "--json", "--name", "A".repeat(80)], {
      cwd: tmp.project,
      env,
      server,
    });
    assert.equal(waitJson.code, EXIT_SUCCESS);
    const wObj = JSON.parse(waitJson.stdout);
    assert.deepEqual(Object.keys(wObj).sort(), ["link", "next", "status"]);
    assert.equal(new URL(wObj.link).searchParams.get("name"), "A".repeat(60));

    // A new name counts at once. It is cut between characters, and what the page refuses becomes a space.
    const renamed = await run(
      ["login", "--json", "--name", `Zo\u00a0\u200dX${"A".repeat(55)}\u{1f600}\u{1f600}`],
      {
        cwd: tmp.project,
        env,
        server,
      },
    );
    assert.equal(
      new URL(JSON.parse(renamed.stdout).link).searchParams.get("name"),
      `Zo X${"A".repeat(55)}\u{1f600}`,
    );
    assert.match(wObj.next, /\.env\./);

    approve = true;
    const readyJson = await run(["login", "--json"], {
      cwd: tmp.project,
      env: { ...env, TRUSTEDROUTER_BASE_URL: "https://own.example/v1" },
      server,
    });
    assert.equal(readyJson.code, EXIT_SUCCESS);
    assert.deepEqual(JSON.parse(readyJson.stdout), {
      status: "ready",
      env_file: path.join(tmp.project, ".env"),
      base_url: "https://own.example/v1",
      model: "anthropic/claude-haiku-5.5",
    });

    fs.unlinkSync(path.join(tmp.project, ".env"));
    const twoLine = await run(["login", "--json", "--wait"], { cwd: tmp.project, env, server });
    assert.equal(twoLine.code, EXIT_SUCCESS);
    const lines = twoLine.stdout
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    assert.deepEqual(
      lines.map((l) => l.status),
      ["waiting", "ready"],
    );

    const errJson = await run(["login", "--json"], { cwd: tmp.home, env, server });
    assert.equal(errJson.code, EXIT_ERROR);
    assert.equal(errJson.stdout, "");
    assert.equal(JSON.parse(errJson.stderr).ok, false);

    fs.unlinkSync(path.join(tmp.project, ".env"));
    assert.equal(
      (
        await run(["login"], {
          cwd: tmp.project,
          env: { ...env, TRUSTEDROUTER_CONTROL_BASE_URL: "http://remote.example/v1" },
          server,
        })
      ).code,
      EXIT_ERROR,
    );

    assert.equal((await run(["logout"], { cwd: tmp.project, env, server })).code, EXIT_USAGE);
    fs.mkdirSync(tmp.configDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      path.join(tmp.configDir, "credentials.json"),
      JSON.stringify({
        key: "sk-ignored",
        control: server.origin,
        saved_at: "2026-01-01T00:00:00Z",
      }),
    );
    assert.equal(
      (
        await run(["chat", "hi"], {
          cwd: tmp.project,
          env,
          dependencies: { clientFactory: (o) => ({ apiKey: o.apiKey }) },
        })
      ).code,
      EXIT_AUTH,
    );

    const origCwd = process.cwd;
    let cwdCalled = false;
    process.cwd = () => {
      cwdCalled = true;
      return origCwd();
    };
    try {
      const code = await runCli(["models", "--json"], {
        env: { TRUSTEDROUTER_API_KEY: "sk-env" },
        stdout: makeStream(false),
        stderr: makeStream(false),
        dependencies: { clientFactory: () => ({ models: async () => ({ data: [] }) }) },
      });
      assert.equal(code, EXIT_SUCCESS);
      assert.equal(cwdCalled, false);
    } finally {
      process.cwd = origCwd;
    }

    const withEnvKey = await run([], {
      cwd: tmp.project,
      env: { ...env, TRUSTEDROUTER_API_KEY: "sk-env" },
      server,
    });
    assert.equal(withEnvKey.code, EXIT_SUCCESS);
    assert.match(withEnvKey.stdout, /Usage:\n  trustedrouter/);
    const withoutKey = await run([], { cwd: tmp.project, env, server });
    assert.equal(withoutKey.code, EXIT_SUCCESS);
    assert.match(withoutKey.stdout, /Show this link to your user/);

    assert.equal(
      resolveConfigDir({ env: { APPDATA: "C:\\Users\\Dev\\AppData\\Roaming" }, platform: "win32" }),
      "C:\\Users\\Dev\\AppData\\Roaming\\trustedrouter",
    );
    assert.match(
      pendingLoginPath(
        { env: { USERPROFILE: "C:\\Users\\Dev" }, platform: "win32" },
        "C:\\work\\app",
      ).filePath,
      /^C:\\Users\\Dev\\AppData\\Roaming\\trustedrouter\\login-[0-9a-f]{16}\.json$/,
    );
    assert.equal(checkHomeOrRoot("C:\\", "C:\\Users\\Dev", "win32"), "root");
    assert.equal(checkHomeOrRoot("c:\\users\\dev\\", "C:\\Users\\Dev", "win32"), "home");
  } finally {
    tmp.cleanup();
  }
});
