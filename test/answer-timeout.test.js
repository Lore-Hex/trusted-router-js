// How long Node's own fetch may wait for each call. Its dispatcher is replaced by one that
// notes what it is asked and sends nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { setImmediate as turn } from "node:timers/promises";

import { DEFAULT_ANSWER_TIMEOUT_MS, TrustedRouter } from "../dist/index.js";

const HOUR = 3_600_000;
const MESSAGES = [{ role: "user", content: "hi" }];
const drain = async (events) => { for await (const event of events) assert.fail(JSON.stringify(event)); };
const ANSWERS = {
  messages: (client, options) => client.messages({ model: "m", messages: MESSAGES, ...options }),
  responses: (client, options) => client.responses({ model: "m", input: "hi", ...options }),
};
const OTHERS = {
  chatCompletions: (client) => client.chatCompletions({ model: "m", messages: MESSAGES }),
  chatCompletionsChunks: (client) => drain(client.chatCompletionsChunks({ model: "m", messages: MESSAGES })),
  chatCompletionsRawStream: (client) => drain(client.chatCompletionsRawStream({ model: "m", messages: MESSAGES })),
  responsesEvents: (client) => drain(client.responsesEvents({ model: "m", input: "hi" })),
  responsesRawStream: (client) => drain(client.responsesRawStream({ model: "m", input: "hi" })),
  embeddings: (client) => client.embeddings({ model: "m", input: "hi" }),
  responsesInputTokens: (client, options) => client.responsesInputTokens({ model: "m", input: "hi", ...options }),
  request: (client) => client.request("POST", "/messages", { body: {} }),
  models: (client) => client.models(),
};

new Headers(); // Node makes its dispatcher when the first part of fetch is used.
const placeOf = (place) => Symbol.for(`undici.globalDispatcher.${place}`);
/** Where Node's own fetch looks for its dispatcher, and the other place that an undici may use. */
const PLACE = Number.parseInt(process.versions.undici, 10) >= 8 ? 2 : 1;
const OTHER = 3 - PLACE;
const { constructor: Agent } = globalThis[placeOf(PLACE)];

/** An agent of undici that notes what it is asked and fails as `end` says. */
function noting(seen, own = new Agent(), end = () => { throw new Error("nothing is sent"); }) {
  own.dispatch = function dispatch(options) {
    assert.equal(this, own);
    seen.push(options);
    return end();
  };
  return own;
}

/** Runs the body with these dispatchers in the two places. */
async function withDispatchers(dispatchers, body) {
  const before = [1, 2].map((place) => globalThis[placeOf(place)]);
  const put = (place, dispatcher) => {
    if (dispatcher === undefined) delete globalThis[placeOf(place)];
    else globalThis[placeOf(place)] = dispatcher;
  };
  // Node's own cannot be deleted, but another value can take its place.
  const all = { [PLACE]: before[PLACE - 1], [OTHER]: {}, ...dispatchers };
  try {
    for (const place of [1, 2]) put(place, all[place]);
    return await body();
  } finally {
    for (const place of [1, 2]) put(place, before[place - 1]);
  }
}

/** Makes the call, and gives what the dispatcher that fetch uses was asked. */
async function asked(call, own, end) {
  const seen = [];
  await withDispatchers({ [PLACE]: noting(seen, own, end) }, () => (
    assert.rejects(call(), /nothing is sent|fetch failed|aborted/i)));
  return seen;
}

/** Puts a clock that only the test moves in the place of the timers. */
function clock(t) {
  const own = { setTimeout: globalThis.setTimeout, clearTimeout: globalThis.clearTimeout };
  const timers = new Map();
  let now = 0;
  let last = 0;
  globalThis.setTimeout = (done, wait = 0, ...args) => {
    last += 1;
    timers.set(last, { at: now + wait, done: () => done(...args) });
    return last;
  };
  globalThis.clearTimeout = (id) => { timers.delete(id); };
  t.after(() => { Object.assign(globalThis, own); });
  return (wait) => {
    now += wait;
    for (const [id, { at, done }] of timers) if (at <= now && timers.delete(id)) done();
  };
}

function client(options = {}) {
  return new TrustedRouter({
    apiKey: "k",
    baseUrl: "http://gateway.test/v1",
    controlBaseUrl: "http://control.test/v1",
    maxRetries: 0,
    ...options,
  });
}

async function withGlobalFetch(fetch, body) {
  const own = globalThis.fetch;
  globalThis.fetch = fetch;
  try {
    return await body();
  } finally {
    globalThis.fetch = own;
  }
}

test("this Node keeps its dispatcher where the SDK looks for it", async () => {
  assert.equal(DEFAULT_ANSWER_TIMEOUT_MS, HOUR);
  assert.equal(client().usesNodesFetch, true);
  assert.equal((await asked(() => fetch("http://gateway.test/"))).length, 1);
});

for (const [name, call] of Object.entries(ANSWERS)) {
  test(`${name} may take an hour, and as long as a given timeout`, async () => {
    for (const [options, wait] of [
      [{}, HOUR], [{ timeout: null }, HOUR], [{ timeout: Number.NaN }, HOUR],
      [{ timeout: 3_000_000 }, 0], [{ timeout: 300_000 }, 0], [{ timeout: 0 }, 0],
    ]) {
      const seen = await asked(() => call(client(), options));
      assert.equal(seen.length, 1);
      assert.equal(seen[0].headersTimeout, wait);
      assert.equal(seen[0].bodyTimeout, wait);
      assert.equal(seen[0].path, `/v1/${name}`);
      assert.equal(seen[0].method, "POST");
    }
  });

  test(`${name} may take an hour in each attempt`, async (t) => {
    const pass = clock(t);
    for (const [options, wait] of [[{}, HOUR], [{ timeout: 0 }, 0]]) {
      let ended = false;
      const attempt = () => { pass(HOUR - 1); throw new Error("nothing is sent"); };
      const seen = await asked(async () => {
        const answer = call(client({ maxRetries: 2 }), options).finally(() => { ended = true; });
        answer.catch(() => {});
        while (!ended) {
          await turn();
          pass(1_000); // The waits between the attempts.
        }
        return answer;
      }, new Agent(), attempt);
      assert.deepEqual(seen.map((one) => [one.headersTimeout, one.bodyTimeout]), Array(3).fill([wait, wait]));
    }
  });

  test(`${name} ends when its timeout does`, async (t) => {
    const pass = clock(t);
    let ended = false;
    const seen = [];
    await withDispatchers({ [PLACE]: noting(seen, new Agent(), () => true) }, async () => {
      const answer = assert.rejects(call(client(), { timeout: 300_000 }), { name: "AbortError" }).then(() => { ended = true; });
      while (seen.length === 0) await turn();
      pass(299_999);
      await turn();
      assert.equal(ended, false);
      pass(1);
      await answer;
    });
  });

  test(`${name} leaves the limits of the program's own dispatcher`, async () => {
    const proxied = (options) => ({ [Symbol("http proxy agent")]: new Agent(options) });
    for (const make of [(options) => new Agent(options), proxied]) {
      for (const options of [{ headersTimeout: 100, bodyTimeout: 200 }, { headersTimeout: 100 }, { bodyTimeout: 0 }, {}]) {
        const [seen] = await asked(() => call(client()), make(options));
        // What was given to the agent stays with it: the request says nothing of it.
        assert.equal(seen.headersTimeout, "headersTimeout" in options ? undefined : HOUR);
        assert.equal(seen.bodyTimeout, "bodyTimeout" in options ? undefined : HOUR);
      }
      const [seen] = await asked(() => call(client(), { timeout: 5_000 }), make({ headersTimeout: 100 }));
      assert.equal(seen.headersTimeout, undefined);
      assert.equal(seen.bodyTimeout, 0);
    }
    // A dispatcher of another kind does not show its limits, so it keeps them.
    const [seen] = await asked(() => call(client()), {});
    assert.equal(seen.headersTimeout, undefined);
    assert.equal(seen.bodyTimeout, undefined);
  });

  test(`${name} looks at the dispatcher that Node uses, not at one beside it`, async () => {
    class Dispatcher1Wrapper {}
    for (const [own, headers] of [[new Agent(), HOUR], [new Dispatcher1Wrapper(), undefined]]) {
      const seen = [];
      // An undici 8 of the program wraps its agent for the fetch of an older Node. The
      // other place says nothing about any other dispatcher.
      await withDispatchers({
        [PLACE]: noting(seen, own),
        [OTHER]: noting([], new Agent({ headersTimeout: 100 })),
      }, () => assert.rejects(call(client())));
      assert.equal(seen.length, 1);
      assert.equal(seen[0].headersTimeout, headers);
      if (PLACE === 1) assert.equal(seen[0].bodyTimeout, HOUR);
    }
  });

  test(`${name} gives an undici MockAgent the body as text`, async () => {
    const [plain] = await asked(() => call(client()));
    assert.notEqual(typeof plain.body, "string");
    const [mocked] = await asked(() => call(client()), { isMockActive: true });
    assert.equal(JSON.parse(mocked.body).model, "m");
  });

  test(`${name} leaves a fetch that is not Node's own alone`, async () => {
    const native = globalThis.fetch;
    const proxy = [];
    const seen = [];
    const dispatcher = noting(proxy);
    const throughProxy = (url, init) => native(url, { dispatcher, ...init });
    await withDispatchers({ [PLACE]: noting(seen) }, async () => {
      await assert.rejects(call(client({ fetchImpl: throughProxy })));
      globalThis.fetch = throughProxy;
      try {
        await assert.rejects(call(client()));
        await assert.rejects(call(client({ fetchImpl: globalThis.fetch })));
      } finally {
        globalThis.fetch = native;
      }
      assert.equal(proxy.length, 3);
      assert.equal(seen.length, 0);
      await assert.rejects(call(client({ fetchImpl: native })));
      assert.equal(seen[0].headersTimeout, HOUR);
    });
    // Without a dispatcher where it is expected, Node's fetch gets nothing.
    await withDispatchers({ [PLACE]: {} }, () => assert.rejects(call(client())));
  });
}

test("responsesInputTokens ends when its timeout does", async (t) => {
  const pass = clock(t);
  const seen = [];
  await withDispatchers({ [PLACE]: noting(seen, new Agent(), () => true) }, async () => {
    const answer = assert.rejects(OTHERS.responsesInputTokens(client(), { timeout: 10 }), { name: "AbortError" });
    while (seen.length === 0) await turn();
    pass(10);
    await answer;
  });
});

for (const [name, call] of Object.entries(OTHERS)) {
  test(`${name} keeps the runtime's own limits`, async () => {
    const seen = await asked(() => call(client()));
    assert.equal(seen.length, 1);
    assert.equal(seen[0].headersTimeout, undefined);
    assert.equal(seen[0].bodyTimeout, undefined);
  });
}
