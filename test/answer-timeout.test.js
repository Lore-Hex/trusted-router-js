// How long Node's own fetch may wait for each call. Its dispatcher is replaced by
// one that notes the limits it is given and sends nothing.
import { test } from "node:test";
import assert from "node:assert/strict";

import { DEFAULT_ANSWER_TIMEOUT_MS, TrustedRouter } from "../dist/index.js";

const MESSAGES = [{ role: "user", content: "hi" }];
const ANSWERS = {
  messages: (client, options) => client.messages({ model: "m", messages: MESSAGES, ...options }),
  responses: (client, options) => client.responses({ model: "m", input: "hi", ...options }),
};
const OTHERS = {
  chatCompletions: (client) => client.chatCompletions({ model: "m", messages: MESSAGES }),
  embeddings: (client) => client.embeddings({ model: "m", input: "hi" }),
  responsesInputTokens: (client) => client.responsesInputTokens({ model: "m", input: "hi" }),
  request: (client) => client.request("POST", "/messages", { body: {} }),
  models: (client) => client.models(),
};

new Headers(); // Node makes its dispatcher when the first part of fetch is used.
const SLOTS = [1, 2]
  .map((version) => Symbol.for(`undici.globalDispatcher.${version}`))
  .filter((slot) => globalThis[slot] !== undefined);

/** Calls with every dispatcher of the runtime replaced, and gives what they were asked. */
async function asked(replacement, call) {
  const real = SLOTS.map((slot) => globalThis[slot]);
  const seen = [];
  const dispatcher = replacement ?? {
    seen,
    dispatch(options) {
      this.seen.push(options); // Fails without its own `this`.
      throw new Error("nothing is sent");
    },
  };
  for (const slot of SLOTS) globalThis[slot] = dispatcher;
  try {
    await assert.rejects(call);
  } finally {
    SLOTS.forEach((slot, index) => { globalThis[slot] = real[index]; });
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

test("this runtime keeps its dispatcher where the SDK looks for it", () => {
  assert.notEqual(SLOTS.length, 0);
});

for (const [name, call] of Object.entries(ANSWERS)) {
  test(`${name} may take an hour, and as long as a given timeout`, async () => {
    assert.equal(DEFAULT_ANSWER_TIMEOUT_MS, 3_600_000);
    for (const [options, wait] of [[{}, 3_600_000], [{ timeout: 3_000_000 }, 0], [{ timeout: 0 }, 3_600_000]]) {
      const seen = await asked(null, () => call(client(), options));
      assert.equal(seen.length, 1);
      assert.equal(seen[0].headersTimeout, wait);
      assert.equal(seen[0].bodyTimeout, wait);
      assert.equal(seen[0].path, `/v1/${name}`);
      assert.equal(seen[0].method, "POST");
    }
  });

  test(`${name} leaves a fetch of the caller, and a runtime without a dispatcher, alone`, async () => {
    const inits = [];
    const fetchImpl = async (_url, init) => {
      inits.push(init);
      throw new Error("nothing is sent");
    };
    await assert.rejects(call(client({ fetchImpl })));
    const own = globalThis.fetch;
    globalThis.fetch = fetchImpl;
    try {
      const patched = client();
      await asked({}, () => call(patched));
      const undici = Object.getOwnPropertyDescriptor(process.versions, "undici");
      Object.defineProperty(process.versions, "undici", { ...undici, value: undefined });
      try {
        await assert.rejects(call(patched));
      } finally {
        Object.defineProperty(process.versions, "undici", undici);
      }
      await assert.rejects(call(patched));
    } finally {
      globalThis.fetch = own;
    }
    assert.deepEqual(inits.map((init) => "dispatcher" in init), [false, false, false, true]);
  });
}

for (const [name, call] of Object.entries(OTHERS)) {
  test(`${name} keeps the runtime's own limits`, async () => {
    const seen = await asked(null, () => call(client()));
    assert.equal(seen.length, 1);
    assert.ok(!seen[0].headersTimeout && !seen[0].bodyTimeout);
  });
}
