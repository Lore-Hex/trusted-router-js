// How long Node's own fetch may wait for each call. The dispatchers that it can use are
// replaced by ones that note what they are asked and send nothing.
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
  responsesInputTokens: (client) => client.responsesInputTokens({ model: "m", input: "hi" }),
  request: (client) => client.request("POST", "/messages", { body: {} }),
  models: (client) => client.models(),
};

new Headers(); // Node makes its dispatcher when the first part of fetch is used.
const PLACES = [1, 2];
const placeOf = (version) => Symbol.for(`undici.globalDispatcher.${version}`);
const OWN = PLACES.filter((version) => globalThis[placeOf(version)] !== undefined);

/** Makes the call with a dispatcher in each of these places, and gives what they were asked. */
async function asked(call, { places = OWN, dispatcher = () => ({}) } = {}) {
  const real = new Map(OWN.map((version) => [version, globalThis[placeOf(version)]]));
  const seen = [];
  for (const place of places) {
    const own = dispatcher(place);
    own.dispatch = function dispatch(options) {
      assert.equal(this, own);
      seen.push({ place, ...options });
      throw new Error("nothing is sent");
    };
    globalThis[placeOf(place)] = own;
  }
  try {
    await assert.rejects(call(seen), /nothing is sent|fetch failed|aborted/i);
  } finally {
    for (const place of places) {
      if (real.has(place)) globalThis[placeOf(place)] = real.get(place);
      else delete globalThis[placeOf(place)];
    }
  }
  return seen;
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

test("this runtime keeps its dispatcher where the SDK looks for it", () => {
  assert.notEqual(OWN.length, 0);
  assert.equal(DEFAULT_ANSWER_TIMEOUT_MS, HOUR);
});

for (const [name, call] of Object.entries(ANSWERS)) {
  test(`${name} may take an hour, and as long as a given timeout`, async () => {
    const given = [[{}, HOUR], [{ timeout: null }, HOUR], [{ timeout: 3_000_000 }, 0], [{ timeout: 300_000 }, 0], [{ timeout: 0 }, 0]];
    for (const [options, wait] of given) {
      const seen = await asked(() => call(client(), options));
      assert.equal(seen.length, 1);
      assert.equal(seen[0].headersTimeout, wait);
      assert.equal(seen[0].bodyTimeout, wait);
      assert.equal(seen[0].path, `/v1/${name}`);
      assert.equal(seen[0].method, "POST");
    }
  });

  test(`${name} may take an hour in each attempt`, async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] }); // The waits between the attempts.
    const seen = await asked(async (sofar) => {
      let ended = false;
      const answer = call(client({ maxRetries: 2 })).finally(() => { ended = true; });
      answer.catch(() => {});
      while (!ended) {
        await turn();
        if (sofar.length < 3) t.mock.timers.tick(60_000);
      }
      return answer;
    });
    assert.deepEqual(seen.map((options) => options.headersTimeout), [HOUR, HOUR, HOUR]);
    assert.deepEqual(seen.map((options) => options.bodyTimeout), [HOUR, HOUR, HOUR]);
  });

  test(`${name} ends when its timeout does`, async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    let ended = false;
    let asks = 0;
    await withGlobalFetch((_url, { signal, dispatcher }) => new Promise((_resolve, reject) => {
      assert.ok(dispatcher);
      asks += 1;
      signal.addEventListener("abort", () => reject(signal.reason));
    }), async () => {
      const answer = assert.rejects(call(client(), { timeout: 300_000 }), { name: "AbortError" }).then(() => { ended = true; });
      while (asks === 0) await turn();
      t.mock.timers.tick(299_999);
      await turn();
      assert.equal(ended, false);
      t.mock.timers.tick(1);
      await answer;
    });
  });

  test(`${name} sends with the dispatcher that fetch would have used`, async () => {
    const [native] = await asked(() => fetch("http://gateway.test/"));
    const [ours] = await asked(() => call(client()));
    assert.equal(ours.place, native.place);
    // The program may have installed the fetch of another undici. How it speaks tells which.
    for (const [handler, places, place] of [
      [{ onConnect() {} }, [1, 2], 1],
      [{ onRequestStart() {} }, [1, 2], 2],
    ]) {
      const installed = async (_url, init) => init.dispatcher.dispatch({}, handler);
      const [used] = await withGlobalFetch(installed, () => asked(() => call(client()), { places }));
      assert.equal(used.place, place);
    }
  });

  test(`${name} leaves the limits of the program's own dispatcher`, async () => {
    const [{ place }] = await asked(() => fetch("http://gateway.test/"));
    const { constructor: Agent } = globalThis[placeOf(place)];
    const proxied = (options) => ({ [Symbol("http proxy agent")]: new Agent(options) });
    for (const make of [(options) => new Agent(options), proxied]) {
      for (const [options, headers, body] of [
        [{ headersTimeout: 100, bodyTimeout: 200 }, 100, 200],
        [{ headersTimeout: 100 }, 100, HOUR],
        [{ bodyTimeout: 0 }, HOUR, 0],
        [{}, HOUR, HOUR],
      ]) {
        const [seen] = await asked(() => call(client()), { dispatcher: () => make(options) });
        assert.equal(seen.headersTimeout, headers);
        assert.equal(seen.bodyTimeout, body);
      }
      const [seen] = await asked(() => call(client(), { timeout: 5_000 }), { dispatcher: () => make({ headersTimeout: 100 }) });
      assert.equal(seen.headersTimeout, 100);
      assert.equal(seen.bodyTimeout, 0);
    }
    // undici 8 gives a fetch of the versions before it a wrapper, which hides the limits.
    const older = async (_url, init) => init.dispatcher.dispatch({}, { onConnect() {} });
    const [seen] = await withGlobalFetch(older, () => asked(() => call(client()), {
      places: [1, 2],
      dispatcher: (version) => (version === 1 ? {} : new Agent({ headersTimeout: 100 })),
    }));
    assert.equal(seen.place, 1);
    assert.equal(seen.headersTimeout, 100);
    assert.equal(seen.bodyTimeout, HOUR);
  });

  test(`${name} gives an undici MockAgent the body as text`, async () => {
    const [plain] = await asked(() => call(client()));
    assert.notEqual(typeof plain.body, "string");
    const [mocked] = await asked(() => call(client()), { dispatcher: () => ({ isMockActive: true }) });
    assert.equal(JSON.parse(mocked.body).model, "m");
  });

  test(`${name} leaves a fetch of the caller, and a runtime without a dispatcher, alone`, async () => {
    const inits = [];
    const fetchImpl = async (_url, init) => {
      inits.push(init);
      throw new Error("nothing is sent");
    };
    await assert.rejects(call(client({ fetchImpl })));
    await withGlobalFetch(fetchImpl, async () => {
      const patched = client();
      const real = OWN.map((version) => globalThis[placeOf(version)]);
      for (const version of OWN) globalThis[placeOf(version)] = {};
      try {
        await assert.rejects(call(patched));
      } finally {
        OWN.forEach((version, index) => { globalThis[placeOf(version)] = real[index]; });
      }
      await assert.rejects(call(patched));
    });
    assert.deepEqual(inits.map((init) => "dispatcher" in init), [false, false, true]);
  });
}

for (const [name, call] of Object.entries(OTHERS)) {
  test(`${name} keeps the runtime's own limits`, async () => {
    const seen = await asked(() => call(client()));
    assert.equal(seen.length, 1);
    assert.equal(seen[0].headersTimeout, undefined);
    assert.equal(seen[0].bodyTimeout, undefined);
  });
}
