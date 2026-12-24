// Waiting for work no longer than a signal allows.
import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import test from "node:test";
import { unlessAborted } from "../dist/internal/abort.js";

const pending = () => new Promise(() => {});
const rejectsWith = (work, reason) => assert.rejects(work, (error) => error === reason);
const listeners = (signal) => getEventListeners(signal, "abort").length;

test("work is waited for, with a signal and without one, and no listener stays", async () => {
  const { signal } = new AbortController();
  const failure = new Error("unit");
  for (const given of [undefined, null, signal]) {
    assert.equal(await unlessAborted(7, given), 7);
    assert.equal(await unlessAborted(Promise.resolve(7), given), 7);
    await rejectsWith(unlessAborted(Promise.reject(failure), given), failure);
  }
  assert.equal(listeners(signal), 0);
});

test("an abort ends the wait with the signal's own reason, whatever that is", async () => {
  for (const reason of [new Error("unit"), "unit words", { unit: true }, null]) {
    const stop = new AbortController();
    const waiting = unlessAborted(pending(), stop.signal);
    stop.abort(reason);
    await rejectsWith(waiting, reason);
    assert.equal(listeners(stop.signal), 0);
    await rejectsWith(unlessAborted(pending(), stop.signal), reason); // aborted before the wait began
    await rejectsWith(unlessAborted(7, stop.signal), reason);
  }
});

test("an abort counts also when the work ends at the same moment", async () => {
  const stop = new AbortController();
  const reason = new Error("unit");
  const work = Promise.resolve().then(() => {
    stop.abort(reason);
    return 7;
  });
  await rejectsWith(unlessAborted(work, stop.signal), reason);
});

test("what comes after an abort goes to `drop` alone, and a late failure to nobody", async () => {
  const dropped = [];
  for (const late of [(end) => { end.resolve("late"); }, (end) => { end.reject(new Error("late")); }]) {
    const end = {};
    const work = new Promise((resolve, reject) => { Object.assign(end, { resolve, reject }); });
    const stop = new AbortController();
    const waiting = unlessAborted(work, stop.signal, (value) => {
      dropped.push(value);
      throw new Error("unit: nobody listens");
    });
    stop.abort();
    await assert.rejects(waiting, { name: "AbortError" });
    assert.equal(dropped.length, dropped.filter((value) => value === "late").length);
    late(end);
    await new Promise(setImmediate); // a rejection that nobody handles would end the test file
  }
  assert.deepEqual(dropped, ["late"]);
  assert.equal(await unlessAborted(7, new AbortController().signal, () => assert.fail("nothing is dropped")), 7);
});
