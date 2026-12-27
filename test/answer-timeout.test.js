// How long Node's own fetch may wait for each call. The agents of Node's undici note what
// they are asked and send nothing.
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
const own = globalThis[placeOf(PLACE)];
const { constructor: Agent } = own;
/** What an agent inherits its `dispatch` from. */
let base = Agent.prototype;
while (!Object.hasOwn(base, "dispatch")) base = Object.getPrototypeOf(base);

/** Runs the body with these dispatchers in the two places. */
async function withDispatchers(dispatchers, body) {
  const before = [1, 2].map((place) => globalThis[placeOf(place)]);
  try {
    for (const [place, dispatcher] of Object.entries(dispatchers)) globalThis[placeOf(place)] = dispatcher;
    return await body();
  } finally {
    for (const place of [1, 2]) {
      if (before[place - 1] === undefined) delete globalThis[placeOf(place)];
      else globalThis[placeOf(place)] = before[place - 1];
    }
  }
}

/**
 * Makes the call, and gives what each dispatcher was asked. Every agent of Node's undici
 * notes that and ends as `end` says.
 */
async function asked(call, dispatchers = {}, end = () => { throw new Error("nothing is sent"); }) {
  const seen = [];
  const { dispatch } = base;
  base.dispatch = function note(options) {
    seen.push({ by: this, ...options });
    return end(seen);
  };
  try {
    await withDispatchers(dispatchers, () => assert.rejects(call(seen), /nothing is sent|fetch failed|aborted/i));
  } finally {
    base.dispatch = dispatch;
  }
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

const waits = (seen) => seen.map((one) => [one.headersTimeout, one.bodyTimeout]);
const NONE = [undefined, undefined]; // The request says nothing: the dispatcher's own limits count.

test("the constants", () => {
  assert.equal(DEFAULT_ANSWER_TIMEOUT_MS, HOUR);
});

for (const [name, call] of Object.entries(ANSWERS)) {
  test(`${name} may take an hour, and as long as a given timeout`, async () => {
    for (const [options, wait] of [
      [{}, HOUR], [{ timeout: null }, HOUR], [{ timeout: Number.NaN }, HOUR],
      [{ timeout: 3_000_000 }, 0], [{ timeout: 300_000 }, 0], [{ timeout: 0 }, 0],
    ]) {
      const seen = await asked(() => call(client(), options));
      assert.deepEqual(waits(seen), [[wait, wait]]);
      assert.equal(seen[0].by, own);
      assert.equal(seen[0].path, `/v1/${name}`);
      assert.equal(seen[0].method, "POST");
    }
  });

  test(`${name} may take an hour in each attempt`, async (t) => {
    const pass = clock(t);
    for (const [options, wait] of [[{}, HOUR], [{ timeout: 0 }, 0]]) {
      let ended = false;
      const seen = await asked(async () => {
        const answer = call(client({ maxRetries: 2 }), options).finally(() => { ended = true; });
        answer.catch(() => {});
        while (!ended) {
          await turn();
          pass(1_000); // The waits between the attempts.
        }
        return answer;
      }, {}, () => { pass(HOUR - 1); throw new Error("nothing is sent"); });
      assert.deepEqual(waits(seen), Array(3).fill([wait, wait]));
    }
  });

  for (const timeout of [300_000, 5_400_000]) {
    test(`${name} ends when its timeout of ${timeout} ms does`, async (t) => {
      const pass = clock(t);
      let ended = false;
      await asked(async (seen) => {
        const answer = call(client(), { timeout }).finally(() => { ended = true; });
        answer.catch(() => {});
        while (seen.length === 0) await turn();
        pass(timeout - 1);
        await turn();
        assert.equal(ended, false);
        pass(1);
        return answer;
      }, {}, () => true);
    });
  }

  test(`${name} leaves a dispatcher that the program chose alone`, async () => {
    const theirs = [];
    const dispatch = (options) => { theirs.push(options); throw new Error("nothing is sent"); };
    class Slow extends Agent {}
    for (const [dispatcher, expected] of [
      [new Agent(), [HOUR, HOUR]],
      [new Agent({ headersTimeout: 100 }), NONE],
      [new Agent({ bodyTimeout: 0 }), NONE],
      [new Agent({ connections: 1 }), NONE],
      [new Agent({ factory: (origin, options) => new Agent(origin, options) }), NONE],
      [new Slow(), NONE],
      // Something that the program put around an agent, or a dispatcher of its own.
      [Object.assign(new Agent(), { dispatch }), NONE],
      [Object.assign(Object.create(null), { dispatch }), NONE],
      [{ dispatch, isMockActive: true }, NONE],
    ]) {
      const seen = await asked(() => call(client()), { [PLACE]: dispatcher });
      assert.deepEqual(waits([...seen, ...theirs.splice(0)]), [expected]);
      if (seen.length > 0) assert.equal(seen[0].by, dispatcher);
    }
  });

  test(`${name} waits for a proxy that the environment names`, async () => {
    class EnvHttpProxyAgent extends Agent {}
    for (const [options, expected] of [[undefined, [HOUR, HOUR]], [{ headersTimeout: 100 }, NONE]]) {
      const dispatcher = Object.assign(new EnvHttpProxyAgent(), { [Symbol("no proxy agent")]: new Agent(options) });
      assert.deepEqual(waits(await asked(() => call(client()), { [PLACE]: dispatcher })), [expected]);
    }
  });

  test(`${name} looks at the dispatcher that Node uses, not at one beside it`, async () => {
    const limited = new Agent({ headersTimeout: 100 });
    assert.deepEqual(waits(await asked(() => call(client()), { [OTHER]: limited })), [[HOUR, HOUR]]);
    // An undici 8 that the program imports wraps its agent for the fetch of an older Node.
    class Dispatcher1Wrapper extends Agent {}
    const wrapper = new Dispatcher1Wrapper();
    for (const [wrapped, expected] of [[new Agent(), PLACE === 1 ? [HOUR, HOUR] : NONE], [limited, NONE]]) {
      const seen = await asked(() => call(client()), { [OTHER]: wrapped, [PLACE]: wrapper });
      assert.deepEqual(waits(seen), [expected]);
      assert.equal(seen[0].by, wrapper);
    }
  });

  test(`${name} leaves a fetch that is not Node's own alone`, async () => {
    const native = globalThis.fetch;
    const proxy = new Agent({ connections: 1 });
    const throughProxy = (url, init) => native(url, { dispatcher: proxy, ...init });
    const later = client();
    later.fetch = throughProxy;
    for (const make of [
      () => client({ fetchImpl: throughProxy }),
      () => later,
      () => { globalThis.fetch = throughProxy; return client(); },
      () => { globalThis.fetch = throughProxy; return client({ fetchImpl: globalThis.fetch }); },
    ]) {
      try {
        const seen = await asked(() => call(make()));
        assert.deepEqual(waits(seen), [NONE]);
        assert.equal(seen[0].by, proxy);
      } finally {
        globalThis.fetch = native;
      }
    }
    assert.deepEqual(waits(await asked(() => call(client({ fetchImpl: native })))), [[HOUR, HOUR]]);
  });

  test(`${name} tells telemetry how long it waited`, async () => {
    for (const [options, dispatcher, limit] of [
      [{}, own, HOUR], [{ timeout: 0 }, own, null], [{}, new Agent({ headersTimeout: 100 }), null],
    ]) {
      const events = [];
      const sdk = client({ telemetry: true });
      sdk._telemetrySinkOrStart = () => ({ onRequest: (event) => { events.push(event); } });
      await asked(() => call(sdk, options), { [PLACE]: dispatcher }, () => {
        throw Object.assign(new Error("nothing is sent"), { name: "HeadersTimeoutError", code: "UND_ERR_HEADERS_TIMEOUT" });
      });
      assert.deepEqual(events.map((event) => event.configured_timeout_ms), [limit]);
    }
  });
}

for (const [name, call] of Object.entries({
  responsesInputTokens: OTHERS.responsesInputTokens,
  billingCheckout: (sdk, options) => sdk.billingCheckout({ amount: 25, ...options }),
  stablecoinCheckout: (sdk, options) => sdk.stablecoinCheckout({ amount: 25, ...options }),
})) {
  test(`${name} ends when its timeout does`, async (t) => {
    const pass = clock(t);
    await asked(async (seen) => {
      const answer = call(client(), { timeout: 10 });
      answer.catch(() => {});
      while (seen.length === 0) await turn();
      pass(10);
      return answer;
    }, {}, () => true);
  });
}

for (const [name, call] of Object.entries(OTHERS)) {
  test(`${name} keeps the runtime's own limits`, async () => {
    assert.deepEqual(waits(await asked(() => call(client()))), [NONE]);
  });
}
