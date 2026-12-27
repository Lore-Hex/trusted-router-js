// Run after npm run build. Each mutation is restored even when its check throws.
// These are runtime regression checks: esbuild permits the old unsafe TS assertions.
// With arguments, only the mutations whose names hold one of them are run. It is
// an error when none is run.
// --shard=I/N runs the chosen mutations whose index is I-1 modulo N, so the shards
// 1/N to N/N run each of them once. --jobs=J splits a shard among J processes, each
// in a copy of the tree, so that no two mutations ever share files.
import { cpSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { buildSync } from "esbuild";
import { sealedMutations } from "./sealed-mutations.mjs";

const cases = [];
function mutation(name, file, before, after, test, pattern = "Boundary audit") {
  cases.push({ name, file: `src/${file}`, before, after, test: `test/${test}.test.js`, pattern });
}
const deep = "deep-hardening";
mutation("header own lookup and HeadersInit", "internal/transport.ts",
  /export function readHeader\(headers: HeaderSource, name: string\): unknown \{[\s\S]*?\n\}/,
  'export function readHeader(headers: HeaderSource, name: string): unknown { return (headers as { get?: (name: string) => unknown } | null | undefined)?.get?.(name) ?? (headers as Record<string, unknown> | null | undefined)?.[name] ?? null; }',
  "headers");
mutation("telemetry tuple headers", "internal/telemetry.ts", "    return readHeader(headers, name);",
  '    if (typeof (headers as { get?: unknown }).get === "function") return (headers as Headers).get(name);\n    for (const [key, value] of Object.entries(headers)) if (key.toLowerCase() === name.toLowerCase()) return value;', "telemetry-record");
mutation("error attribution records", "internal/errors.ts",
  '    const record = isRecord(payload) ? payload : {};\n    const detail = isRecord(record.error) ? record.error : record;',
  '    const record = payload && typeof payload === "object" ? payload as Record<string, unknown> : {};\n    const detail = record.error && typeof record.error === "object" ? record.error as Record<string, unknown> : record;', deep);
mutation("error message records", "internal/errors.ts", 'if (isRecord(payload)) {\n    if (isRecord(payload.error))',
  'if (payload && typeof payload === "object") {\n    if ((payload as Record<string, unknown>).error && typeof (payload as Record<string, unknown>).error === "object")', deep);
mutation("trust release record", "internal/trust.ts", "return requireRecord(await jsonOrThrow(", "return (await jsonOrThrow(", deep);
mutation("request record", "client.ts", "return requireRecord(await requestJson(this, method, path, init));", "return await requestJson(this, method, path, init) as Record<string, unknown>;", deep);
mutation("status record", "client.ts", "return requireRecord(await jsonOrThrow(", "return (await jsonOrThrow(", deep);
for (const [name, fn] of [["responses shape", "responseObject"], ["token shape", "responseTokens"], ["userinfo shape", "userInfo"], ["OAuth shape", "keyExchange"]]) {
  mutation(name, "client.ts", `return ${fn}(await this.`, "return (await this.", deep);
}
mutation("chat chunk shape", "client.ts", "yield chatChunk(chunk);", "yield chunk;", deep);
mutation("SSE event array shape", "internal/sse.ts",
  '  if (Array.isArray(payload)) throw protocolError("TrustedRouter SSE event must not be an array", payload);', "", deep);
mutation("SSE usage record", "internal/sse.ts", "if (isRecord(c?.usage))", 'if (c?.usage && typeof c.usage === "object")', deep);
mutation("SSE choice record", "internal/sse.ts", "if (!isRecord(choice)) continue;", 'if (!choice || typeof choice !== "object") continue;', deep);
mutation("SSE tool record", "internal/sse.ts", "if (!isRecord(call)) return;", 'if (!call || typeof call !== "object") return;', deep);
mutation("SSE tool function record", "internal/sse.ts", "if (isRecord(call.function))", 'if (call.function && typeof call.function === "object")', deep);
for (const [name, before, after] of [
  ["envelope", "setOwn(envelope, key, value);", "envelope[key] = value;"],
  ["choice", "setOwn(state.choiceExtras, key, value);", "state.choiceExtras[key] = value;"],
  ["message", "setOwn(state.messageExtras, key, value);", "state.messageExtras[key] = value;"],
  ["tool", "setOwn(slot, key, item);", "slot[key] = item;"],
  ["tool function", "setOwn(slot.function, key, item);", "slot.function[key] = item;"],
  ["function call", "setOwn(state.functionCall, key, item);", "state.functionCall[key] = item;"],
  ["synth", "else for (const [key, value] of Object.entries(synthChunk)) setOwn(synthDetails, key, value);", "else Object.assign(synthDetails, synthChunk);"],
]) mutation(`SSE ${name} prototype key`, "internal/sse.ts", before, after, deep, `Boundary audit: completion ${name} copies`);
mutation("JWT record boundary", "attestation.ts",
  '  if (!isRecord(header) || !isRecord(payload)) {\n    throw new AttestationVerificationError("JWT header and claims must be objects");\n  }', "", "attestation");
mutation("fetched JWKS keys", "attestation.ts", "!isRecord(data) || !Array.isArray(data.keys) || !data.keys.every(isRecord)", '!data || !Array.isArray((data as { keys?: unknown }).keys)', "attestation");
mutation("supplied JWKS keys", "attestation.ts",
  '  if (!isRecord(jwks) || !Array.isArray(jwks.keys) || !jwks.keys.every(isRecord)) {\n    throw new AttestationVerificationError("JWKS keys must be objects");\n  }', "", "attestation");
mutation("RSA JWK fields", "attestation.ts",
  '  if (typeof jwk.n !== "string" || typeof jwk.e !== "string") {\n    throw new AttestationVerificationError("RSA JWK n and e must be strings");\n  }', "", "attestation");
mutation("JWT nested container", "attestation.ts",
  '  if (!isRecord(claims.submods) || !isRecord(claims.submods.container)) {\n    throw new AttestationVerificationError("JWT submods.container must be an object");\n  }\n  const submods = claims.submods.container;',
  '  const submods = ((claims.submods || {}) as Record<string, unknown>).container || {};', "attestation");
mutation("JWT nonce array", "attestation.ts", '  if (!Array.isArray(nonces)) throw new AttestationVerificationError("JWT nonces must be a string or array");', "", "attestation");
// Document-only attestation: each guard below is all that stands between a
// relayed or replayed token and a passing result, so each must be load-bearing.
mutation("document nonce floor", "attestation.ts",
  '  if (typeof nonceHex !== "string" || !FRESH_NONCE_HEX.test(nonceHex)) {', '  if (typeof nonceHex !== "string") {',
  "attestation-document", "document: a missing or weak nonce");
mutation("document nonce in eat_nonce only", "attestation.ts",
  '    if (bindingMode === "live-channel") {\n      noncePresent = hasNonce(nonces, nonceHex);',
  '    if (bindingMode === "live-channel" || bindingMode === "document") {\n      noncePresent = hasNonce(nonces, nonceHex);',
  "attestation-document", "document: the nonce must be in eat_nonce");
mutation("claimed cert is not a binding", "attestation.ts",
  '    else if (tlsCertDer) binding = "tls-cert";', '    else binding = "tls-cert";',
  "attestation-document", "binding: a claimed certificate");
// Browser metadata GETs: a non-safelisted header makes the browser preflight,
// and trust.trustedrouter.com answers every OPTIONS with 405.
mutation("metadata GETs stay CORS-simple outside Node", "internal/transport.ts",
  '  return nodeVersion() === null ? {} : { "user-agent": DEFAULT_USER_AGENT };',
  '  return { "user-agent": DEFAULT_USER_AGENT };',
  "metadata-cors", "browser: trust release");
mutation("client fetch has no receiver", "internal/transport.ts",
  "  const call: typeof fetch = (input, init) => fetchImpl(input, init);", "  const call = fetchImpl;",
  "metadata-cors", "browser: the client calls fetchImpl");
for (const [name, before, after] of [
  ["identity", "isRecord(identity) ? identity : {}", 'identity && typeof identity === "object" ? identity : {}'],
  ["attempt", "isRecord(attempt) ? attempt : {}", 'attempt && typeof attempt === "object" ? attempt : {}'],
  ["event", "isRecord(event) ? event : {}", 'event && typeof event === "object" ? event : {}'],
  ["event attempts", ".filter(isRecord)", '.filter((item) => item && typeof item === "object")'],
  ["increment", "isRecord(increment) ? increment : {}", 'increment && typeof increment === "object" ? increment : {}'],
  ["histogram", "if (!isRecord(source)) return;", 'if (!source || typeof source !== "object") return;'],
  ["counter row", "isRecord(counts) ? counts : {}", 'counts && typeof counts === "object" ? counts : {}'],
  ["counter input", "!isRecord(increment)", '!increment || typeof increment !== "object"'],
  ["request", "isRecord(event) ? event : {}", 'event && typeof event === "object" ? event : {}'],
  ["policy envelope", "isRecord(payload) ? payload.policy : null", 'payload && typeof payload === "object" ? payload.policy : null'],
  ["policy", "if (!isRecord(policy)) return;", 'if (!policy || typeof policy !== "object") return;'],
]) mutation(`beacon ${name} record`, "internal/beacon.ts", before, after, "telemetry-beacon", `Boundary audit: beacon ${name} rejects`);
mutation("CLI attestation record", "cli/main.ts", 'isRecord(value) && Object.hasOwn(value, "rawClaims")', 'value && typeof value === "object" && "rawClaims" in value', "cli");

mutation("transport pre-send error record", "internal/transport.ts", '(isRecord(link) ? link.code : undefined)', '(link as { code?: unknown } | null | undefined)?.code', deep);
mutation("transport cancellation error record", "internal/transport.ts", '(isRecord(link) ? link.name : undefined)', '(link as { name?: unknown } | null | undefined)?.name', deep);
mutation("transport message record", "internal/transport.ts", '    errorText(error);', '    error && typeof (error as { message?: unknown }).message === "string" ? (error as { message: string }).message : String(error);', deep);
mutation("telemetry cause record", "internal/telemetry.ts", 'isRecord(current) ? current.cause : undefined', '(current as { cause?: unknown }).cause', "telemetry-record");
mutation("telemetry classifier records", "internal/telemetry.ts", 'isRecord(item) && typeof item.', 'item && typeof item.', "telemetry-record");
mutation("telemetry timeout record", "internal/telemetry.ts", '(isRecord(error) ? error.name : undefined)', '(error as { name?: unknown } | null | undefined)?.name', "telemetry-record");

// The checks of sealed batches have a table of their own. Some of its rows need
// the optional Sigstore packages, found where their tests find them.
const notRun = new Set();
function sigstoreIsHere() {
  const { SIGSTORE_PACKAGES: folder } = process.env;
  try {
    createRequire(folder ? join(folder, "resolve.js") : import.meta.url).resolve("@sigstore/verify");
    return true;
  } catch {
    return false;
  }
}
const withSigstore = sigstoreIsHere();
for (const { name, file, before, after, test, pattern, needs } of sealedMutations) {
  // It keeps its place in the list: shards on machines with and without the packages divide it alike.
  if (needs === "sigstore" && !withSigstore) notRun.add(name);
  mutation(name, file, before, after, test, pattern);
}

function compile(file) {
  buildSync({ entryPoints: [file], outfile: file.replace(/^src\//, "dist/").replace(/\.ts$/, ".js"), format: "esm", platform: "node", target: "node20", logLevel: "silent" });
}
// A mutation can leave a test waiting for a promise that never settles. Node 22.23.2 failed such a test when nothing
// else was left to do, and Node 24.22.1 kept waiting. So each test has a time limit, and one that reaches it has failed.
// What it leaves open, a timer for example, does not keep the test program running.
export function checkSourceMutation(c, limitMs = 20_000) {
  const original = readFileSync(c.file, "utf8");
  // Mutate every occurrence of the same boundary (message paths and event entry points).
  const mutant = typeof c.before === "string" ? original.split(c.before).join(c.after) : original.replace(c.before, c.after);
  if (mutant === original) throw new Error(`Mutation target missing: ${c.name}`);
  const output = c.file.replace(/^src\//, "dist/").replace(/\.ts$/, ".js");
  const originalOutput = readFileSync(output);
  try {
    writeFileSync(c.file, mutant);
    compile(c.file);
    // Parse a stable format instead of Node's version/terminal-dependent default.
    const run = spawnSync(process.execPath, ["--test", "--test-reporter=tap", `--test-timeout=${limitMs}`, "--test-force-exit", `--test-name-pattern=${c.pattern}`, c.test], { encoding: "utf8" });
    // Only a test that failed shows the mutation was noticed; one that did still counts if the program died later. A
    // test program that dies before any test fails (a signal, an early exit) is reported as "not ok" too, under its
    // file's name. Node 22 also reports a test that never ended that way, with a failure type of its own.
    const failures = [...run.stdout.matchAll(/^not ok \d+ - (.+)\n((?:  .*\n)*)/gm)]
      .filter(([, name, detail]) => resolve(name) !== resolve(c.test) || /^  failureType: 'testTimeoutFailure'$/m.test(detail))
      .map((m) => m[1]);
    const killed = run.status !== 0 && run.signal === null && failures.length > 0;
    const result = { name: c.name, file: c.file, killed, failures };
    console.log(`${killed ? "KILLED" : "SURVIVED"}: ${c.name}`);
    if (!killed) throw new Error(`SURVIVED: ${c.name}\n${run.stdout.slice(-1200)}\n${run.stderr}`);
    return result;
  } finally {
    writeFileSync(c.file, original);
    writeFileSync(output, originalOutput);
  }
}

const lintCases = [
  ["lint prototype literal", 'export function regression(key: string) { return ({ linux: "linux" })[key as "linux"]; }\n', "no-restricted-syntax"],
  ["lint JSON.parse assertion", 'interface SomeType { value: string }\nexport function regression(text: string) { return JSON.parse(text) as SomeType; }\n', "boundaries/no-assert-any"],
];

export function parseArguments(args) {
  const options = { only: [], shard: [1, 1], jobs: 1 };
  const seen = new Set();
  for (const arg of args) {
    const name = arg.startsWith("--") ? arg.split("=", 1)[0] : undefined;
    if (name && seen.has(name)) throw new Error(`Given twice: ${name}`);
    seen.add(name);
    const shard = /^--shard=([1-9]\d*)\/([1-9]\d*)$/.exec(arg);
    const jobs = /^--jobs=([1-9]\d?)$/.exec(arg);
    const among = /^--among=([1-9]\d*)$/.exec(arg);
    if (shard && Number(shard[1]) <= Number(shard[2])) options.shard = [Number(shard[1]), Number(shard[2])];
    else if (jobs) options.jobs = Number(jobs[1]);
    else if (among) options.among = Number(among[1]);
    else if (arg === "--list") options.list = true;
    else if (arg.startsWith("--")) throw new Error(`Not an option of this runner: ${arg}`);
    else options.only.push(arg);
  }
  // What a parallel run tells its own processes, each of which is one.
  if (options.among !== undefined && options.jobs !== 1) throw new Error("--among is not for a parallel run");
  return options;
}

export function select(items, [index, total]) {
  return items.filter((_, at) => at % total === index - 1);
}

// The shard each process runs, so that together they run this one. No process without a mutation: it would fail.
export function processShards([index, total], jobs, mutations) {
  const count = Math.min(jobs, mutations);
  return Array.from({ length: count }, (_, job) => [index + job * total, total * count]);
}

export function allSucceeded(codes) {
  return codes.length > 0 && codes.every((code) => code === 0);
}

function runLintCase([name, source, rule]) {
  const mutantDir = mkdtempSync("src/mutation-");
  try {
    writeFileSync(`${mutantDir}/lint.ts`, source);
    const run = spawnSync("npm", ["run", "lint"], { encoding: "utf8" });
    // ESLint ends with 1 when it found something wrong, and otherwise when it did not finish.
    const killed = run.status === 1 && run.stdout.includes(rule);
    console.log(`${killed ? "KILLED" : "SURVIVED"}: ${name}`);
    return { name, killed };
  } finally { rmSync(mutantDir, { recursive: true, force: true }); }
}

function chosen({ only, shard }) {
  const named = ({ name }) => only.length === 0 || only.some((text) => name.includes(text));
  const here = ({ name }) => !notRun.has(name);
  const all = [
    ...cases.map((c) => ({ name: c.name, run: () => checkSourceMutation(c) })),
    ...lintCases.map((c) => ({ name: c[0], run: () => runLintCase(c) })),
  ].filter(named);
  const own = select(all, shard);
  return { own, among: all.filter(here).length, mutations: own.filter(here), absent: own.filter((item) => !here(item)) };
}

function main(options) {
  const { among, mutations, absent } = chosen(options);
  // A process of a parallel run finds the mutations again, in its copy. One that finds fewer than the run that started
  // it would leave some out: a copy does not see @sigstore packages that are in a folder above the checkout.
  if (options.among !== undefined && options.among !== among) {
    throw new Error(`This copy has ${among} of the ${options.among} mutations. Use --jobs=1, or install the packages in the checkout.`);
  }
  const report = mutations.map(({ run }) => run());
  for (const { name } of absent) console.log(`NOT RUN, the @sigstore packages are not here: ${name}`);
  console.log(`${report.filter((r) => r.killed).length}/${report.length} mutations killed`);
  // A process of a parallel run may have only mutations that do not run here. The whole run may not.
  const nothing = options.among === undefined ? report.length === 0 : mutations.length + absent.length === 0;
  if (nothing || report.some((r) => !r.killed)) process.exitCode = 1;
}

export function isWithin(directory, inside) {
  const path = relative(directory, inside);
  return path !== ".." && !path.startsWith(`..${sep}`) && !isAbsolute(path);
}

// A copied symbolic link names the original, which a mutation would then write to. cpSync's `dereference` leaves the
// links inside a folder as they are, and this repository has none.
export function copyTree(entry, to) {
  cpSync(entry, to, { recursive: true, filter(source) {
    if (lstatSync(source).isSymbolicLink()) throw new Error(`A symbolic link, which a copy would share: ${source}`);
    return true;
  } });
}

// Each process gets a copy of everything but the packages, which it only reads.
async function inParallel(options) {
  const { only, shard, jobs } = options;
  const { among, mutations } = chosen(options);
  // No process to start. This one says which mutations do not run here, and fails.
  if (mutations.length === 0) return main(options);
  const directory = realpathSync(mkdtempSync(join(tmpdir(), "tr-mutations-")));
  try {
    if (isWithin(realpathSync("."), directory)) throw new Error(`The temporary directory is in the tree to copy: ${directory}`);
    const codes = await Promise.all(processShards(shard, jobs, mutations.length).map(([index, total]) => {
      const copy = join(directory, String(index));
      for (const entry of readdirSync(".")) {
        if (entry !== "node_modules" && entry !== ".git") copyTree(entry, join(copy, entry));
      }
      symlinkSync(resolve("node_modules"), join(copy, "node_modules"));
      const child = spawn(process.execPath, ["scripts/mutation-check.mjs", `--shard=${index}/${total}`, `--among=${among}`, ...only], { cwd: copy, stdio: "inherit" });
      return new Promise((done, failed) => { child.on("error", failed); child.on("close", done); });
    }));
    console.log(`${codes.filter((code) => code === 0).length}/${codes.length} processes killed all their mutations`);
    if (!allSucceeded(codes)) process.exitCode = 1;
  } finally { rmSync(directory, { recursive: true, force: true }); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const options = parseArguments(process.argv.slice(2));
  if (options.list) for (const { name } of chosen(options).own) console.log(name);
  else if (options.jobs === 1) main(options);
  else await inParallel(options);
}
