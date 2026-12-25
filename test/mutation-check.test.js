import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const runner = new URL("../scripts/mutation-check.mjs", import.meta.url).href;
for (const scenario of ["stale", "surviving", "killed", "endless", "compile error", "crash", "early exit"]) {
  test(`mutation gate: ${scenario} mutation has the correct exit and restores files`, () => {
    const directory = mkdtempSync(join(tmpdir(), "tr-mutation-gate-"));
    try {
      for (const name of ["src", "dist", "test"]) mkdirSync(join(directory, name));
      const source = "export const guarded = true;\n";
      const output = "export const guarded = true; // original output\n//# sourceMappingURL=guard.js.map\n";
      writeFileSync(join(directory, "src/guard.ts"), source);
      writeFileSync(join(directory, "dist/guard.js"), output);
      writeFileSync(join(directory, "package.json"), '{"type":"module"}');
      const uses = 'import assert from "node:assert/strict"; import test from "node:test"; import { guarded } from "../dist/guard.js"; ';
      const programs = new Map([
        ["killed", `${uses}test("guard", () => assert.equal(guarded, true));`],
        // The timer stays, so no version of Node ends this by itself.
        // The test program dies: no test noticed the mutation.
        ["crash", `${uses}test("guard", async () => { if (!guarded) { process.kill(process.pid, "SIGKILL"); await new Promise(() => { setInterval(() => {}, 1_000); }); } });`],
        ["early exit", `${uses}test("guard", () => { if (!guarded) process.exit(3); });`],
        ["endless", `${uses}test("guard", async () => { if (!guarded) await new Promise(() => { setInterval(() => {}, 1_000); }); });`],
      ]);
      writeFileSync(join(directory, "test/guard.test.js"), programs.get(scenario) ?? 'import test from "node:test"; test("guard", () => {});');
      const mutation = { name: scenario, file: "src/guard.ts", before: scenario === "stale" ? "absent pattern" : "true", after: scenario === "compile error" ? "!!!" : "false", test: "test/guard.test.js", pattern: "guard" };
      const env = { ...process.env };
      delete env.NODE_TEST_CONTEXT;
      const result = spawnSync(process.execPath, ["--input-type=module", "-e", `import { checkSourceMutation } from ${JSON.stringify(runner)}; checkSourceMutation(${JSON.stringify(mutation)}, 1_000);`], { cwd: directory, encoding: "utf8", env, timeout: 30_000 });
      assert.equal(result.status, ["killed", "endless"].includes(scenario) ? 0 : 1, result.stderr);
      if (scenario === "stale") assert.match(result.stderr, /Mutation target missing/);
      if (["surviving", "crash", "early exit"].includes(scenario)) assert.match(result.stderr, /SURVIVED/);
      assert.equal(readFileSync(join(directory, "src/guard.ts"), "utf8"), source);
      assert.equal(readFileSync(join(directory, "dist/guard.js"), "utf8"), output);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
}

test("mutation gate: a name that no mutation has is an error", () => {
  const directory = mkdtempSync(join(tmpdir(), "tr-mutation-gate-"));
  try {
    mkdirSync(join(directory, "src"));
    const result = spawnSync(process.execPath, [fileURLToPath(runner), "no such mutation"], { cwd: directory, encoding: "utf8" });
    assert.match(result.stdout, /^0\/0 /);
    assert.equal(result.status, 1, result.stderr);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

const { allSucceeded, parseArguments, processShards, select } = await import(runner);

test("mutation gate: the shards run every mutation once, split among processes or not", () => {
  const items = Array.from({ length: 101 }, (_, at) => at);
  for (const [total, jobs] of [[1, 1], [3, 1], [3, 4], [1, 4]]) {
    const run = [];
    for (let index = 1; index <= total; index += 1) {
      const shard = select(items, [index, total]);
      const shards = processShards([index, total], jobs, shard.length);
      assert.equal(shards.length, jobs);
      const parts = shards.map((part) => select(items, part)).flat();
      assert.deepEqual(parts.sort((a, b) => a - b), shard);
      run.push(...shard);
    }
    assert.deepEqual(run.sort((a, b) => a - b), items);
  }
});

test("mutation gate: an option that is not understood is an error", () => {
  assert.deepEqual(parseArguments(["--shard=2/3", "--jobs=4", "a name"]), { only: ["a name"], shard: [2, 3], jobs: 4 });
  assert.throws(() => parseArguments(["--shard=1/2", "--shard=2/2"]), /Given twice: --shard/);
  assert.throws(() => parseArguments(["--jobs=2", "--jobs=2"]), /Given twice: --jobs/);
  for (const arg of ["--shard=0/3", "--shard=4/3", "--shard=1", "--shard=1/0", "--jobs=0", "--jobs=x", "--other"]) {
    assert.throws(() => parseArguments([arg]), /Not an option/);
  }
});

test("mutation gate: the CI matrix holds every shard", () => {
  const workflow = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8");
  const total = /test:mutations -- --jobs=4 --shard=\$\{\{ matrix\.shard \}\}\/(\d+)$/m.exec(workflow);
  const matrix = /shard: \[([\d, ]+)\]/.exec(workflow);
  assert.deepEqual(matrix[1].split(",").map(Number), Array.from({ length: Number(total[1]) }, (_, at) => at + 1));
});

test("mutation gate: one process that fails fails them all", () => {
  assert.equal(allSucceeded([0, 0]), true);
  for (const codes of [[0, 1], [1, 0], [0, null], []]) assert.equal(allSucceeded(codes), false);
});

const root = fileURLToPath(new URL("..", import.meta.url));
function runAll(args, env = {}) {
  const inherited = { ...process.env, ...env };
  delete inherited.NODE_TEST_CONTEXT;
  return spawnSync(process.execPath, [fileURLToPath(runner), ...args], { cwd: root, encoding: "utf8", env: inherited });
}

test("mutation gate: the processes of a run share out its mutations", () => {
  const killed = (stdout) => [...stdout.matchAll(/^KILLED: (.+)$/gm)].map((match) => match[1]).sort();
  const alone = runAll(["telemetry c"]);
  assert.equal(alone.status, 0, alone.stderr);
  const names = killed(alone.stdout);
  assert.ok(names.length > 1 && names.length < 8, String(names));
  // More processes than mutations: none is left with nothing to do, which would fail the run.
  const together = runAll(["--jobs=8", "telemetry c"]);
  assert.equal(together.status, 0, together.stdout + together.stderr);
  assert.deepEqual(killed(together.stdout), names);
  assert.match(together.stdout, new RegExp(`^${names.length}/${names.length} processes killed`, "m"));
});

test("mutation gate: a run that has no mutation, or would copy itself, fails", () => {
  const nothing = runAll(["--jobs=2", "no such mutation"]);
  assert.match(nothing.stdout, /^0\/0 processes killed all their mutations/m, nothing.stderr);
  assert.equal(nothing.status, 1);
  const inside = mkdtempSync(join(root, "tmp-mutation-gate-"));
  try {
    const result = runAll(["--jobs=2", "telemetry c"], { TMPDIR: inside, TMP: inside, TEMP: inside });
    assert.match(result.stderr, /The temporary directory is in the tree to copy/);
    assert.equal(result.status, 1);
    assert.deepEqual(readdirSync(inside), []);
  } finally {
    rmSync(inside, { recursive: true, force: true });
  }
});
