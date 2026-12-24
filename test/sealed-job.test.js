import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { inspect } from "node:util";
import { SealedCryptoUnavailableError, SealedJobFileError } from "../dist/internal/sealed-errors.js";
import { answerInfo, computeBatchId } from "../dist/internal/sealed-formats.js";
import {
  bodyFileName, bodyPath, decodeJobFile, encodeJobFile, jobFileBytes, NewFile, readJobFile, readRegularFile,
  removeCheckedFile, replaceJobFile, writeNewFile,
} from "../dist/internal/sealed-job.js";
import { openWithSeed } from "../dist/internal/sealed-recipient.js";
import { b64, hex, opensWith, vectors, X25519 } from "./support/sealed-vectors.js";

const { cases } = vectors("job-file.json");
const textOf = (variant) => cases.find((entry) => entry.variant === variant).job_file_json;
const parsedHash = (job) => createHash("sha256").update(job.header).digest("hex");
const sealed = () => decodeJobFile(Buffer.from(textOf("x25519_sealed")));
const reasonOf = {
  json: "job_file_invalid", members: "job_file_invalid", forms: "job_file_invalid", state: "job_file_invalid",
  receipt: "job_file_invalid", refusal: "job_file_invalid", custom_ids: "job_file_invalid",
  seed: "job_file_seed_mismatch", version: "job_file_version", batch_id: "job_file_mismatch",
  header_fields: "job_file_mismatch", result_key: "job_file_mismatch", epoch: "job_file_mismatch",
  replaces: "job_file_mismatch",
};
const refuses = (raw, reason, message = /./) => assert.throws(() => decodeJobFile(Buffer.from(raw)), (error) => {
  assert.ok(error instanceof SealedJobFileError, String(error));
  assert.equal(error.reason, reason, error.message);
  assert.match(error.message, message);
  assert.equal(error.cause, undefined);
  return true;
});

for (const { variant, job_file_json: text, expect, result_key: key, answer } of cases) {
  test(`shared job file: ${variant}`, async () => {
    if (/"result_key":\{"suite":"xwing[^}]*"private_seed"/.test(text)) {
      // The seed's key pair needs ML-KEM-768, so even a wrong one is not noticed here.
      assert.throws(() => decodeJobFile(Buffer.from(text)), (error) =>
        error instanceof SealedCryptoUnavailableError && error.reason === "xwing_unavailable");
      return;
    }
    if (!expect.accepted) {
      refuses(text, reasonOf[expect.rule]);
      return;
    }
    const job = decodeJobFile(Buffer.from(text));
    assert.equal(encodeJobFile(job).toString(), expect.written_as_read ? text : expect.writer_json);
    assert.deepEqual(jobFileBytes(job), encodeJobFile(job));
    if (!answer || job.resultKey.suite !== X25519) return;
    const { index, run, enc, ciphertext } = JSON.parse(answer.returned_json);
    const info = answerInfo({ batchId: job.batchId, headerHash: parsedHash(job), index, count: job.count, run });
    const { suite, privateSeed, external } = job.resultKey;
    assert.equal(privateSeed === null, external !== null);
    const open = privateSeed ? openWithSeed(suite, privateSeed) : opensWith(hex(key.private_hex));
    assert.equal(String(await open(b64(enc), info, b64(ciphertext))), answer.plaintext);
  });
}
test("every rule of the vectors has a reason here", () => {
  const rules = new Set(cases.flatMap(({ expect }) => expect.rule ?? []));
  assert.deepEqual([...rules].sort(), Object.keys(reasonOf).sort());
});

// One member changed in a file that is otherwise whole.
const changed = (variant, edit) => {
  const document = JSON.parse(textOf(variant));
  edit(document);
  return JSON.stringify(document);
};
for (const [name, variant, edit, reason, message] of [
  ["a fraction for the count", "x25519_sealed", null, "job_file_invalid", /whole number/],
  ["an unknown member of result_key", "x25519_sealed", (d) => { d.result_key.note = "x"; }, "job_file_invalid", /result_key must hold/],
  ["neither a seed nor an external name", "x25519_sealed", (d) => { delete d.result_key.private_seed; }, "job_file_invalid", /exactly one/],
  ["an empty external name", "x25519_external", (d) => { d.result_key.external = ""; }, "job_file_invalid", /external/],
  ["a short seed", "x25519_sealed", (d) => { d.result_key.private_seed = "AAAA"; }, "job_file_invalid", /32 bytes/],
  ["another suite of the result key", "x25519_sealed", (d) => { d.result_key.suite = "other"; }, "job_file_invalid", /suite/],
  ["an unknown state", "x25519_sealed", (d) => { d.state = "Accepted"; }, "job_file_invalid", /state must be/],
  ["a sealed job without its body", "x25519_sealed", (d) => { delete d.body; }, "job_file_invalid", /sealed job file/],
  ["a refused job without its body", "x25519_refused", (d) => { delete d.body; }, "job_file_invalid", /refused job file/],
  ["a refused job with a receipt", "x25519_refused", (d) => { d.receipt = JSON.parse(textOf("x25519_accepted")).receipt; }, "job_file_invalid", /refused job file/],
  ["a refusal of another epoch", "x25519_refused", (d) => {
    d.refusal = Buffer.from(b64(d.refusal).toString().replace(/"epoch":"./, '"epoch":"f')).toString("base64");
  }, "job_file_mismatch", /another epoch/],
  ["a refusal in another spelling", "x25519_refused", (d) => {
    d.refusal = Buffer.from(b64(d.refusal).toString().replace(",", ", ")).toString("base64");
  }, "job_file_invalid", /one spelling/],
  ["a body outside the folder", "x25519_sealed", (d) => { d.body = "../orders.sealed.body"; }, "job_file_invalid", /bare file name/],
  ["a body that names a folder", "x25519_sealed", (d) => { d.body = ".."; }, "job_file_invalid", /bare file name/],
  ["an epoch time as text", "x25519_sealed", (d) => { d.epoch.seal_not_after = "1"; }, "job_file_invalid", /whole number/],
  ["an epoch that the document does not name", "x25519_sealed", (d) => { d.epoch.id = "0".repeat(32); }, "job_file_mismatch", /not named/],
  ["a sealing key that its id does not name", "x25519_sealed", (d) => {
    const document = JSON.parse(b64(d.key_evidence.document));
    for (const { keys } of document.epochs) for (const key of keys) key.public_key = Buffer.alloc(32, 9).toString("base64");
    d.key_evidence.document = Buffer.from(JSON.stringify(document)).toString("base64");
  }, "job_file_mismatch", /does not match its key_id/],
  ["an epoch that is no id", "x25519_sealed", (d) => { d.epoch.id = d.epoch.id.toUpperCase(); }, "job_file_invalid", /hex digits/],
  ["an empty token", "x25519_sealed", (d) => { d.key_evidence.att = ""; }, "job_file_invalid", /att/],
  ["a key document that is none", "x25519_sealed", (d) => { d.key_evidence.document = "e30="; }, "job_file_invalid", /not a sealing-key document/],
  ["base64 without its padding", "x25519_sealed", (d) => { d.enc = d.enc.replace(/=+$/, ""); }, "job_file_invalid", /standard base64/],
  ["a custom id that is no string", "x25519_sealed", (d) => { d.custom_ids = ["a", 1, "c"]; }, "job_file_invalid", /custom_ids/],
  ["an unnamed replaced file", "x25519_replaces", (d) => { d.replaces.job_file = ""; }, "job_file_invalid", /job_file/],
  ["a replaced batch without a header", "x25519_replaces", (d) => { d.replaces.header = "AAAA"; }, "job_file_invalid", /header and enc/],
]) {
  test(`job file refused: ${name}`, () => {
    const raw = edit ? changed(variant, edit) : textOf(variant).replace('"count":3', '"count":3.0');
    assert.notEqual(raw, textOf(variant));
    refuses(raw, reason, message);
  });
}

test("a job file that does not parse carries nothing of itself", () => {
  const raw = Buffer.from(textOf("x25519_sealed"));
  const { private_seed: seed } = JSON.parse(raw).result_key;
  for (const damaged of [raw.subarray(0, -1), Buffer.concat([raw.subarray(0, 40), Buffer.of(0xff), raw.subarray(40)]),
    Buffer.concat([Buffer.from("\ufeff"), raw])]) {
    assert.throws(() => decodeJobFile(damaged), (error) => {
      assert.match(error.message, /not JSON/);
      return !inspect(error, { depth: 9, showHidden: true }).includes(seed);
    });
  }
  refuses("[]", "job_file_invalid", /an object/);
  refuses(Buffer.alloc(64 * 1024 * 1024 + 1, 32), "job_file_invalid", /too large/);
  refuses('{"v":1e0}', "job_file_version");
});

test("a job that would not open again as itself is not written", () => {
  const job = sealed();
  assert.throws(() => jobFileBytes({ ...job, resultKey: { ...job.resultKey, privateSeed: null, external: "" } }),
    { reason: "job_file_invalid", message: /would not reopen .*external/ });
  assert.throws(() => jobFileBytes({ ...job, state: "Accepted" }), { reason: "job_file_invalid" });
  assert.throws(() => jobFileBytes({ ...job, count: job.count + 1 }), { reason: "job_file_mismatch" });
  assert.throws(() => jobFileBytes({ ...job, epoch: { ...job.epoch, sealNotAfter: -0 } }), { reason: "job_file_mismatch" });
});

test("a job that would open again as another value is not written", () => {
  const job = sealed();
  const evidence = { ...job.keyEvidence, more: "what the file has no member for" };
  assert.throws(() => jobFileBytes({ ...job, keyEvidence: evidence }),
    { reason: "job_file_invalid", message: /would not reopen as it was written/ });
});

const folder = (t) => {
  const directory = fs.mkdtempSync(join(tmpdir(), "sealed-job-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
};
const modeOf = (file) => fs.statSync(file).mode & 0o777;
const fails = (code) => () => { throw Object.assign(new Error("not here"), { code }); };

test("the body file sits beside the job file", () => {
  assert.equal(bodyFileName("/x/orders.sealed.json"), "orders.sealed.body");
  assert.equal(bodyFileName("orders"), "orders.body");
  assert.equal(bodyPath("/x/orders.sealed.json"), join("/x", "orders.sealed.body"));
});

test("files are for their owner only, and a new one never replaces another", (t) => {
  const directory = folder(t);
  const file = join(directory, "orders.sealed.json");
  writeNewFile(file, Buffer.from("first"));
  assert.equal(modeOf(file), 0o600);
  assert.throws(() => writeNewFile(file, Buffer.from("second")), { reason: "job_file_exists", path: file });
  assert.equal(fs.readFileSync(file, "utf8"), "first");
  assert.deepEqual(fs.readdirSync(directory), ["orders.sealed.json"]);
});

test("a dangling link at the name is something that is there", (t) => {
  const directory = folder(t);
  const file = join(directory, "orders.sealed.json");
  fs.symlinkSync(join(directory, "elsewhere"), file);
  assert.throws(() => writeNewFile(file, Buffer.from("first")), { reason: "job_file_exists" });
  assert.deepEqual(fs.readdirSync(directory), ["orders.sealed.json"]);
});

test("without hard links the name is taken first, and nothing is replaced", (t) => {
  const directory = folder(t);
  const file = join(directory, "orders.sealed.json");
  t.mock.method(fs, "linkSync", fails("ENOTSUP"));
  writeNewFile(file, Buffer.from("first"));
  assert.equal(modeOf(file), 0o600);
  assert.throws(() => writeNewFile(file, Buffer.from("second")), { reason: "job_file_exists" });
  assert.equal(fs.readFileSync(file, "utf8"), "first");
  assert.deepEqual(fs.readdirSync(directory), ["orders.sealed.json"]);
});

test("a file that cannot be put in place leaves nothing", (t) => {
  const directory = folder(t);
  t.mock.method(fs, "linkSync", fails("ENOTSUP"));
  t.mock.method(fs, "renameSync", fails("EIO"));
  assert.throws(() => writeNewFile(join(directory, "orders"), Buffer.from("first")), { code: "EIO" });
  assert.deepEqual(fs.readdirSync(directory), []);
});

test("a new file has only a private name until it is whole and synced", (t) => {
  const directory = folder(t);
  const steps = [];
  const { fsyncSync, linkSync } = fs;
  t.mock.method(fs, "fsyncSync", (descriptor) => { steps.push("sync"); fsyncSync(descriptor); });
  t.mock.method(fs, "linkSync", (from, to) => { steps.push("name"); linkSync(from, to); });
  const created = new NewFile(join(directory, "orders"));
  created.write(Buffer.from("whole"));
  assert.equal(fs.readdirSync(directory).length, 1);
  assert.match(fs.readdirSync(directory)[0], /^\.orders\.[0-9a-f]{16}\.tmp$/);
  created.publish();
  assert.deepEqual(steps.slice(0, 2), ["sync", "name"]);
  assert.deepEqual(fs.readdirSync(directory), ["orders"]);
  assert.throws(() => created.write(Buffer.from("more")), /closed/);
  const dropped = new NewFile(join(directory, "other"));
  dropped.write(Buffer.from("part"));
  dropped.discard();
  dropped.discard();
  assert.deepEqual(fs.readdirSync(directory), ["orders"]);
});

test("a job file is replaced whole, and only by its own job", (t) => {
  const directory = folder(t);
  const file = join(directory, "orders.sealed.json");
  const job = sealed();
  writeNewFile(file, jobFileBytes(job));
  assert.deepEqual(readJobFile(file, job.batchId), job);
  const accepted = { ...job, state: "accepted", body: null };
  replaceJobFile(file, accepted);
  assert.deepEqual(readJobFile(file), accepted);
  assert.equal(modeOf(file), 0o600);

  const enc = Buffer.alloc(32, 9);
  const other = { ...job, enc, batchId: computeBatchId(job.header, enc) };
  assert.throws(() => replaceJobFile(file, other), { reason: "job_file_changed", path: file });
  assert.throws(() => readJobFile(file, other.batchId), { reason: "job_file_changed" });
  assert.deepEqual(readJobFile(file), accepted);
  assert.throws(() => replaceJobFile(file, { ...job, state: "refused" }), { reason: "job_file_invalid" });
  assert.deepEqual(fs.readdirSync(directory), ["orders.sealed.json"]);

  const elsewhere = join(directory, "renamed.json");
  fs.writeFileSync(elsewhere, jobFileBytes(job));
  assert.throws(() => readJobFile(elsewhere), { reason: "job_file_invalid", message: /companion name/, path: elsewhere });
});

test("only a regular file that stays in place is read", (t) => {
  const directory = folder(t);
  const file = join(directory, "orders");
  const kind = (limit = 100) => readRegularFile(file, limit).kind;
  assert.equal(kind(), "missing");
  assert.throws(() => readJobFile(file), { reason: "job_file_missing", path: file });
  fs.writeFileSync(file, "12345");
  assert.deepEqual(String(readRegularFile(file, 5).data), "12345");
  assert.equal(kind(4), "too_large");
  fs.mkdirSync(join(directory, "folder"));
  assert.equal(readRegularFile(join(directory, "folder"), 100).kind, "unfit");
  fs.symlinkSync(file, join(directory, "link"));
  assert.equal(readRegularFile(join(directory, "link"), 100).kind, "unfit");
  assert.throws(() => readJobFile(join(directory, "link")), { reason: "job_file_invalid", message: /regular file/ });

  if (process.platform !== "win32") {
    execFileSync("mkfifo", [join(directory, "pipe")]);
    assert.equal(readRegularFile(join(directory, "pipe"), 100).kind, "unfit");
  }

  const { openSync, readSync } = fs;
  const other = join(directory, "other");
  fs.writeFileSync(other, "67890");
  // Another file takes the name between the look at it and the open, and stays.
  t.mock.method(fs, "openSync", (...args) => { fs.renameSync(other, file); return openSync(...args); }, { times: 1 });
  assert.equal(kind(), "unfit");
  assert.equal(kind(), "read");
  // The file changes while it is read.
  t.mock.method(fs, "readSync", (...args) => { fs.writeFileSync(file, "123456"); return readSync(...args); }, { times: 1 });
  assert.equal(kind(), "unfit");
  assert.equal(kind(), "read");
});

test("cleanup removes the checked file, and only that one", (t) => {
  const directory = folder(t);
  const file = join(directory, "orders.body");
  const checked = () => {
    fs.writeFileSync(file, "checked");
    return fs.lstatSync(file, { bigint: true });
  };
  removeCheckedFile(file, checked());
  assert.deepEqual(fs.readdirSync(directory), []);

  const before = checked();
  fs.writeFileSync(file, "changed since");
  const { ino } = fs.lstatSync(file);
  const moves = t.mock.method(fs, "renameSync");
  removeCheckedFile(file, before);
  assert.deepEqual([fs.readFileSync(file, "utf8"), fs.lstatSync(file).ino, moves.mock.callCount()], ["changed since", ino, 0]);
  moves.mock.restore();

  // Another file takes the name just before the move: it is put back.
  const { renameSync } = fs;
  for (const [arrive, held] of [
    [() => fs.writeFileSync(file, "arrived"), () => fs.readFileSync(file, "utf8") === "arrived"],
    [() => fs.symlinkSync("elsewhere", file), () => fs.readlinkSync(file) === "elsewhere"],
  ]) {
    fs.rmSync(file, { force: true });
    const info = checked();
    t.mock.method(fs, "renameSync", (from, to) => { fs.unlinkSync(file); arrive(); renameSync(from, to); }, { times: 1 });
    removeCheckedFile(file, info);
    assert.ok(held());
    assert.deepEqual(fs.readdirSync(directory), ["orders.body"]);
  }

  // Where it cannot be put back, it stays under its private name, which the error gives.
  fs.rmSync(file);
  const info = checked();
  t.mock.method(fs, "renameSync", (from, to) => {
    fs.unlinkSync(file); fs.writeFileSync(file, "arrived"); renameSync(from, to); fs.writeFileSync(file, "later");
  }, { times: 1 });
  assert.throws(() => removeCheckedFile(file, info), (error) =>
    error.reason === "body_changed" && fs.readFileSync(error.path, "utf8") === "arrived"
    && error.message.includes(".orders.body."));
  assert.equal(fs.readFileSync(file, "utf8"), "later");
});
