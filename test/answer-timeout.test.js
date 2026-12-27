// How long Node's own fetch may wait for each call. The agents of Node's undici note what
// they are asked and send nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { setImmediate as turn } from "node:timers/promises";
import { promisify } from "node:util";
import { runInNewContext } from "node:vm";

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
  chatCompletionsText: (client) => drain(client.chatCompletionsText({ model: "m", messages: MESSAGES })),
  fusion: (client) => client.fusion({ messages: MESSAGES }),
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
// With NODE_USE_ENV_PROXY, the agent is one of several in an EnvHttpProxyAgent.
const inner = Object.getOwnPropertySymbols(own).find((one) => one.description === "no proxy agent");
const { constructor: Agent } = inner ? own[inner] : own;
const DispatcherBase = Object.getPrototypeOf(Agent);
/** What an agent does when undici's `dispatch` and all that is around it are done. */
const DISPATCH = Object.getOwnPropertySymbols(Agent.prototype).find((one) => one.description === "dispatch");
class ProxyAgent extends DispatcherBase {}
/** The class of Node's own with NODE_USE_ENV_PROXY, as far as it matters here. */
class EnvHttpProxyAgent extends DispatcherBase {
  constructor(options) {
    super();
    const agents = { no: new Agent(options), http: new ProxyAgent(), https: new ProxyAgent() };
    for (const [name, agent] of Object.entries(agents)) this[Symbol(`${name} proxy agent`)] = agent;
  }

  [DISPATCH](...given) { return Agent.prototype[DISPATCH].apply(this, given); }
}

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
 * notes that, with the limits that hold in the end, and ends as `end` says.
 */
async function asked(call, dispatchers = {}, end = () => { throw new Error("nothing is sent"); }) {
  const seen = [];
  const kinds = new Set([Agent.prototype, Object.getPrototypeOf(own)]);
  const before = [...kinds].map((kind) => [kind, kind[DISPATCH]]);
  for (const kind of kinds) {
    kind[DISPATCH] = function note(options, handler) {
      seen.push({ by: this, handler, ...options });
      return end(seen);
    };
  }
  try {
    await withDispatchers(dispatchers, () => assert.rejects(call(seen), /nothing is sent|fetch failed|aborted/i));
  } finally {
    for (const [kind, dispatch] of before) kind[DISPATCH] = dispatch;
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
    // Node makes 1 ms of a wait that is too long for it.
    timers.set(last, { at: now + (wait < 2 ** 31 ? wait : 1), done: () => done(...args) });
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
      let before;
      const seen = await asked(async (sent) => {
        const answer = call(client(), { timeout }).finally(() => { ended = true; });
        answer.catch(() => {});
        while (sent.length === 0) await turn();
        pass(timeout - 1);
        await turn();
        before = ended;
        pass(1);
        return answer;
      }, {}, () => true);
      assert.equal(before, false);
      assert.deepEqual(waits(seen), [[0, 0]]);
    });
  }

  test(`${name} leaves a dispatcher that the program chose alone`, async () => {
    const theirs = [];
    const dispatch = (options) => { theirs.push(options); throw new Error("nothing is sent"); };
    // As packages do it that keep the look of a function they wrap.
    const mimic = (wrapper) => Object.assign(wrapper, { toString: () => `/* wrapped */ ${Agent.prototype.dispatch}` });
    class Slow extends Agent {}
    const Named = { Agent: class Agent extends Slow { constructor() { super({ headersTimeout: 100 }); } } }.Agent;
    class Routed {
      #inner = { dispatch };
      get dispatch() { return this.#inner.dispatch.bind(this.#inner); }
    }
    const around = (agent) => new Proxy(agent, {
      get: (target, key) => (key === "dispatch" ? dispatch : target[key]),
    });
    function defaultFactory(origin, options) { return new Agent({ ...options, headersTimeout: 100 }); }
    for (const [dispatcher, chosen] of [
      [new Agent(), false],
      [new Agent({ headersTimeout: 100 }), true],
      [new Agent({ bodyTimeout: 0 }), true],
      [new Agent({ connections: 1 }), true],
      [new Agent({ factory: (origin, options) => new Agent(origin, options) }), true],
      [new Agent({ factory: defaultFactory }), true],
      [new Slow(), true],
      [new Named(), true],
      // Something that the program put around an agent, or a dispatcher of its own.
      [Object.assign(new Agent(), { dispatch: mimic(dispatch) }), true],
      [Object.assign(new Agent(), { dispatch }), true],
      [around(new Agent()), true], // As undici's own `compose` does it.
      [new Routed(), true],
      [Object.assign(Object.create(null), { dispatch }), true],
      [{ dispatch, isMockActive: true }, true],
    ]) {
      for (const [options, wait] of [[{}, HOUR], [{ timeout: 0 }, 0], [{ timeout: 60_000 }, 0]]) {
        const seen = await asked(() => call(client(), options), { [PLACE]: dispatcher });
        assert.deepEqual(waits([...seen, ...theirs.splice(0)]), [chosen ? NONE : [wait, wait]]);
        if (seen.length > 0) assert.equal(seen[0].by, dispatcher);
      }
    }
  });

  test(`${name} leaves agents alone whose class the program changed`, async () => {
    for (const kind of [Agent.prototype, ProxyAgent.prototype, DispatcherBase.prototype]) {
      const before = Object.getOwnPropertyDescriptor(kind, "dispatch");
      const { dispatch } = kind;
      kind.dispatch = function limited(options, handler) {
        return dispatch.call(this, { headersTimeout: 100, bodyTimeout: 200, ...options }, handler);
      };
      try {
        for (const options of [{}, { timeout: 0 }, { timeout: 60_000 }]) {
          // The class, or for the proxies' agents, that of the parts that send.
          for (const agent of [new Agent(), new EnvHttpProxyAgent()]) {
            if (kind === ProxyAgent.prototype && agent instanceof Agent) continue;
            const seen = await asked(() => call(client(), options), { [PLACE]: agent });
            assert.deepEqual(waits(seen), [agent instanceof kind.constructor ? [100, 200] : NONE]);
          }
        }
      } finally {
        if (before) Object.defineProperty(kind, "dispatch", before);
        else delete kind.dispatch;
      }
    }
  });

  test(`${name} leaves an agent alone that something was put around later`, async () => {
    // Up to undici 6, a list that the program may change. Later, it does nothing.
    const limit = "interceptors" in DispatcherBase.prototype ? 20 : undefined;
    for (const agent of [new Agent(), new EnvHttpProxyAgent()]) {
      if (!Array.isArray(agent.interceptors)) agent.interceptors = [];
      agent.interceptors.push((dispatch) => (options, handler) => dispatch({ headersTimeout: 20, ...options }, handler));
      assert.deepEqual(waits(await asked(() => call(client()), { [PLACE]: agent })), [[limit, undefined]]);
    }
  });

  test(`${name} takes the dispatcher that a program's own class adds`, async () => {
    const proxy = new Agent({ connections: 1 });
    for (const [dispatcher, by, wait] of [[proxy, proxy, NONE], [undefined, own, [HOUR, HOUR]], [null, own, [HOUR, HOUR]]]) {
      class Proxied extends TrustedRouter {
        request(method, path, init = {}) { return super.request(method, path, { ...init, dispatcher }); }
      }
      const sdk = new Proxied({ apiKey: "k", baseUrl: "http://gateway.test/v1", maxRetries: 0 });
      const seen = await asked(() => call(sdk));
      assert.deepEqual(waits(seen), [wait]);
      assert.equal(seen[0].by, by);
    }
  });

  test(`${name} leaves the fetch of another realm alone`, async () => {
    // It has the text of Node's own, but a dispatcher that is not the one here.
    const undici = () => globalThis; // What the text asks for differs from version to version.
    const names = { fetchImpl: globalThis.fetch, lazyUndici: undici, require: undici };
    const theirs = runInNewContext(`(${globalThis.fetch})`, names);
    assert.equal(String(theirs), String(globalThis.fetch));
    const seen = await asked(() => call(client({ fetchImpl: theirs })));
    assert.deepEqual(waits(seen), [NONE]);
  });

  test(`${name} works with a fetch that does not let itself be looked at`, async () => {
    const shy = new Proxy(globalThis.fetch, { getPrototypeOf() { throw new Error("no"); } });
    assert.deepEqual(waits(await asked(() => call(client({ fetchImpl: shy })))), [NONE]);
  });

  test(`${name} has one timeout for all its attempts`, async (t) => {
    const pass = clock(t);
    let ended = false;
    let passed = 0;
    const seen = await asked(async () => {
      const answer = call(client({ maxRetries: 2 }), { timeout: 10_000 }).finally(() => { ended = true; });
      answer.catch(() => {});
      while (!ended && passed < 60_000) {
        await turn();
        if (ended) break;
        pass(100);
        passed += 100;
      }
      return answer;
    }, {}, (sent) => {
      if (sent.length > 1) return true; // The second attempt hears nothing.
      pass(6_000);
      passed += 6_000;
      throw new Error("nothing is sent");
    });
    assert.deepEqual(waits(seen), [[0, 0], [0, 0]]);
    assert.equal(passed, 10_000);
  });

  test(`${name} works where nothing tells of Node`, async () => {
    const { process } = globalThis;
    const sdk = client();
    let seen;
    try {
      delete globalThis.process;
      seen = await asked(() => call(sdk));
    } finally {
      globalThis.process = process;
    }
    assert.deepEqual(waits(seen), [NONE]);
  });

  test(`${name} waits for a proxy that the environment names`, async () => {
    for (const [options, expected] of [[undefined, [HOUR, HOUR]], [{ headersTimeout: 100 }, NONE]]) {
      const dispatcher = new EnvHttpProxyAgent(options);
      const seen = await asked(() => call(client()), { [PLACE]: dispatcher });
      assert.deepEqual(waits(seen), [expected]);
      assert.equal(seen[0].by, dispatcher);
    }
  });

  test(`${name} looks at the dispatcher that Node uses, not at one beside it`, async () => {
    const limited = new Agent({ headersTimeout: 100 });
    assert.deepEqual(waits(await asked(() => call(client()), { [OTHER]: limited })), [[HOUR, HOUR]]);
    // An undici 8 that the program imports wraps an agent for the fetch of an older Node.
    // Nothing tells which one, or its limits: it need not be the one in the other place.
    class Dispatcher1Wrapper { dispatch(...given) { return limited.dispatch(...given); } }
    const seen = await asked(() => call(client()), { [OTHER]: new Agent(), [PLACE]: new Dispatcher1Wrapper() });
    assert.deepEqual(waits(seen), [NONE]);
  });

  test(`${name} leaves a fetch that is not Node's own alone`, async () => {
    const native = globalThis.fetch;
    const proxy = new Agent({ connections: 1 });
    const throughProxy = (url, init) => native(url, { dispatcher: proxy, ...init });
    const lazyUndici = () => ({ fetch: native });
    const later = client();
    later.fetch = throughProxy;
    for (const make of [
      () => client({ fetchImpl: throughProxy }),
      () => client({ fetchImpl: (url, init) => lazyUndici().fetch(url, { dispatcher: proxy, ...init }) }),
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

  test(`${name} tells telemetry how long it waited`, async (t) => {
    const silent = () => {
      throw Object.assign(new Error("nothing is sent"), { name: "HeadersTimeoutError", code: "UND_ERR_HEADERS_TIMEOUT" });
    };
    const pass = clock(t);
    for (const [options, dispatcher, replaced, limit] of [
      [{}, own, false, HOUR],
      [{ timeout: 0 }, own, false, null],
      [{}, new Agent({ headersTimeout: 100 }), false, null],
      [{}, own, true, null], // The last attempt went another way.
    ]) {
      const events = [];
      const sdk = client({ telemetry: true, maxRetries: 1 });
      sdk._telemetrySinkOrStart = () => ({ onRequest: (event) => { events.push(event); } });
      let ended = false;
      const seen = await asked(async () => {
        const answer = call(sdk, options).finally(() => { ended = true; });
        answer.catch(() => {});
        while (!ended) {
          await turn();
          pass(1_000);
        }
        return answer;
      }, { [PLACE]: dispatcher }, () => {
        if (replaced) sdk.fetch = silent;
        return silent();
      });
      assert.equal(seen.length, replaced ? 1 : 2);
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
    let ended = false;
    let before;
    await asked(async (seen) => {
      const answer = call(client(), { timeout: 10 }).finally(() => { ended = true; });
      answer.catch(() => {});
      while (seen.length === 0) await turn();
      pass(9);
      await turn();
      before = ended;
      pass(1);
      return answer;
    }, {}, () => true);
    assert.equal(before, false);
  });
}

for (const [name, call] of Object.entries(OTHERS)) {
  test(`${name} keeps the runtime's own limits, and has no other`, async (t) => {
    assert.deepEqual(waits(await asked(() => call(client()))), [NONE]);
    const pass = clock(t);
    let ended = false;
    let before;
    let stop;
    await asked(async (sent) => {
      const answer = call(client()).finally(() => { ended = true; });
      answer.catch(() => {});
      while (sent.length === 0) await turn();
      pass(24 * HOUR);
      await turn();
      before = ended;
      stop();
      return answer;
    }, {}, (sent) => {
      stop = () => (sent[0].handler.onResponseError ?? sent[0].handler.onError)
        .call(sent[0].handler, ...(sent[0].handler.onResponseError ? [null] : []), new Error("nothing is sent"));
      return true;
    });
    assert.equal(before, false);
  });
}

// In a process of its own, with a `Headers` of the program's, so that nothing has made
// Node's dispatcher before the first request. Undici itself tells what limits it was given.
// Not every Node takes a proxy from the environment.
for (const proxied of process.allowedNodeEnvironmentFlags.has("--use-env-proxy") ? [false, true] : [false]) {
  test(`the first request of a program waits an hour, too${proxied ? ", through a proxy" : ""}`, async (t) => {
    const paths = [];
    const answer = (request, response) => { paths.push(request.url); response.writeHead(418).end("{}"); };
    const server = createServer(answer).on("connect", (request, socket) => {
      paths.push(request.url);
      socket.write("HTTP/1.1 200 OK\r\n\r\n");
      socket.once("data", () => socket.end("HTTP/1.1 418 No\r\ncontent-length: 2\r\n\r\n{}"));
    });
    await new Promise((ready) => { server.listen(0, "127.0.0.1", ready); });
    t.after(() => { server.close(); server.closeAllConnections(); });
    const address = `http://127.0.0.1:${server.address().port}`;
    const program = `
      import { subscribe } from "node:diagnostics_channel";
      subscribe("undici:request:create", ({ request }) => {
        if (request.path.endsWith("/messages")) console.log(request.headersTimeout, request.bodyTimeout);
      });
      class Headers extends Map {
        constructor(given = {}) {
          super();
          for (const [name, value] of given[Symbol.iterator] ? given : Object.entries(given)) this.set(name, value);
        }
        get(name) { return super.get(name.toLowerCase()) ?? null; }
        set(name, value) { return super.set(name.toLowerCase(), String(value)); }
        has(name) { return super.has(name.toLowerCase()); }
        delete(name) { return super.delete(name.toLowerCase()); }
      }
      Object.assign(globalThis, { Headers, FormData: class FormData {} });
      const { TrustedRouter } = await import(${JSON.stringify(new URL("../dist/index.js", import.meta.url).href)});
      const baseUrl = ${JSON.stringify(proxied ? "http://gateway.test/v1" : `${address}/v1`)};
      const sdk = new TrustedRouter({ apiKey: "k", baseUrl, maxRetries: 0, telemetry: false });
      console.log(Symbol.for("undici.globalDispatcher.${PLACE}") in globalThis);
      for (const timeout of [undefined, 0]) {
        await sdk.messages({ model: "m", messages: [], timeout }).catch((error) => console.log(error.statusCode));
      }
    `;
    const env = { PATH: process.env.PATH, ...(proxied && { NODE_USE_ENV_PROXY: "1", HTTP_PROXY: address }) };
    const { stdout } = await promisify(execFile)(process.execPath, ["--input-type=module", "-e", program], { env });
    assert.deepEqual(stdout.trim().split("\n"), [String(proxied), `${HOUR} ${HOUR}`, "418", "0 0", "418"]);
    assert.ok(paths.length > 0);
  });
}

for (const [name, call] of Object.entries({ ...ANSWERS, responsesInputTokens: OTHERS.responsesInputTokens })) {
  test(`${name} does not end at once with a timeout that is too long for a timer`, async (t) => {
    const pass = clock(t);
    for (const timeout of [30 * 24 * HOUR, Number.POSITIVE_INFINITY]) {
      let ended = false;
      let before;
      await asked(async (sent) => {
        const answer = call(client(), { timeout }).finally(() => { ended = true; });
        answer.catch(() => {});
        while (sent.length === 0) await turn();
        pass(24 * 24 * HOUR);
        await turn();
        before = ended;
        pass(24 * HOUR);
        return answer;
      }, {}, () => true);
      assert.equal(before, false);
    }
  });
}

for (const checkout of ["billingCheckout", "stablecoinCheckout"]) {
  test(`${checkout} ends when its signal says so`, async () => {
    const reason = new Error("aborted: the program is done");
    const stop = new AbortController();
    let ended;
    await asked(async (seen) => {
      const answer = client()[checkout]({ amount: 25, signal: stop.signal });
      answer.catch((error) => { ended = error; });
      while (seen.length === 0) await turn();
      stop.abort(reason);
      return answer;
    }, {}, () => true);
    assert.equal(ended, reason);
  });
}
