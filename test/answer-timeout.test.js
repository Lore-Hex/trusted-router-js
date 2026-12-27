// How long Node's own fetch may wait for each call. The agents of Node's undici note what
// they are asked and send nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { createRequire } from "node:module";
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
  chatCompletions: (client, options) => client.chatCompletions({ model: "m", messages: MESSAGES, ...options }),
  chatCompletionsText: (client, options) => drain(client.chatCompletionsText({ model: "m", messages: MESSAGES, ...options })),
  fusion: (client, options) => client.fusion({ messages: MESSAGES, ...options }),
  chatCompletionsChunks: (client, options) => drain(client.chatCompletionsChunks({ model: "m", messages: MESSAGES, ...options })),
  chatCompletionsRawStream: (client, options) => drain(client.chatCompletionsRawStream({ model: "m", messages: MESSAGES, ...options })),
  responsesEvents: (client, options) => drain(client.responsesEvents({ model: "m", input: "hi", ...options })),
  responsesRawStream: (client, options) => drain(client.responsesRawStream({ model: "m", input: "hi", ...options })),
  embeddings: (client, options) => client.embeddings({ model: "m", input: "hi", ...options }),
  responsesInputTokens: (client, options) => client.responsesInputTokens({ model: "m", input: "hi", ...options }),
  request: (client, options) => client.request("POST", "/messages", { body: {}, ...options }),
  rawRequest: (client, options) => client.rawRequest("POST", "/messages", { body: {}, ...options }),
  billingCheckout: (client, options) => client.billingCheckout({ amount: 25, ...options }),
  stablecoinCheckout: (client, options) => client.stablecoinCheckout({ amount: 25, ...options }),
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
/** Up to undici 6, a program can put functions around an agent's sending. */
const OLD = "interceptors" in DispatcherBase.prototype;
/** The class of Node's own with NODE_USE_ENV_PROXY, as far as it matters here. */
class EnvHttpProxyAgent extends DispatcherBase {
  constructor(options) {
    super();
    const agents = { no: new Agent(options), http: new ProxyAgent(), https: new ProxyAgent() };
    for (const [name, agent] of Object.entries(agents)) this[Symbol(`${name} proxy agent`)] = agent;
  }

  [DISPATCH](...given) { return Agent.prototype[DISPATCH].apply(this, given); }
}

/**
 * What the agents of Node's undici do instead of sending, if anything. It is put into
 * them once: up to undici 6, an agent keeps what it finds there at its first request.
 */
let note = null;
for (const kind of new Set([Agent.prototype, Object.getPrototypeOf(own)])) {
  const dispatch = kind[DISPATCH];
  kind[DISPATCH] = function noteOrSend(...given) { return note ? note(this, ...given) : dispatch.apply(this, given); };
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
  note = (by, options, handler) => {
    seen.push({ by, handler, ...options });
    return end(seen);
  };
  try {
    await withDispatchers(dispatchers, () => assert.rejects(call(seen), /nothing is sent|fetch failed|aborted/i));
  } finally {
    note = null;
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
      // Undici's own limits, but the program names them.
      [new Agent({ headersTimeout: 300_000 }), true],
      [new Agent({ bodyTimeout: 300_000 }), true],
      [new Agent({ headersTimeout: 300_000, bodyTimeout: 300_000 }), true],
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
    const limit = (send) => (options, handler) => send({ headersTimeout: 20, ...options }, handler);
    const native = globalThis.fetch;
    const changes = [
      (agent) => { agent.interceptors.push(limit); },
      // One that looks like the one it is put around.
      (agent) => {
        const [first] = agent.interceptors;
        agent.interceptors[0] = Object.assign((send) => limit(first(send)), { toString: () => String(first) });
      },
    ];
    for (const change of OLD ? changes : changes.slice(0, 1)) {
      for (const agent of [new Agent(), new EnvHttpProxyAgent()]) {
        if (!agent.interceptors?.length) (agent.interceptors = []).push((send) => send); // Later, it does nothing.
        change(agent);
        for (const options of [{}, { timeout: 0 }]) {
          const seen = await asked(() => call(client(), options), { [PLACE]: agent });
          assert.deepEqual(waits(seen), [[OLD ? 20 : undefined, undefined]]);
        }
      }
    }
    // Requests before this one do not make an agent another.
    const used = new Agent();
    await asked(() => call(client({ fetchImpl: (url, init) => native(url, { ...init, dispatcher: used }) })));
    assert.deepEqual(waits(await asked(() => call(client()), { [PLACE]: used })), [[HOUR, HOUR]]);
  });

  test(`${name} is not deceived by a program that changes how functions look`, async (t) => {
    // Sentry does this, so that what it wrapped still looks as before.
    const { toString } = Function.prototype;
    const wrapped = new WeakMap();
    t.after(() => { Function.prototype.toString = toString; });
    Function.prototype.toString = function look() { return toString.call(wrapped.get(this) ?? this); };
    const wrap = (original, wrapper) => { wrapped.set(wrapper, original); return wrapper; };
    const native = globalThis.fetch;
    const proxy = new Agent({ connections: 1 });
    const fetchImpl = wrap(native, (url, init) => native(url, { dispatcher: proxy, ...init }));
    assert.equal(String(fetchImpl), String(native));
    const [one] = await asked(() => call(client({ fetchImpl })));
    assert.equal(one.by, proxy);
    assert.deepEqual(waits([one]), [NONE]);
    const agent = new Agent();
    const { dispatch } = agent;
    agent.dispatch = wrap(dispatch, function limited(options, handler) {
      return dispatch.call(this, { headersTimeout: 100, ...options }, handler);
    });
    assert.deepEqual(waits(await asked(() => call(client()), { [PLACE]: agent })), [[100, undefined]]);
    assert.deepEqual(waits(await asked(() => call(client()))), [[HOUR, HOUR]]);
  });

  test(`${name} looks at the client's fetch once in each attempt`, async () => {
    const sdk = client({ maxRetries: 1 });
    const used = [];
    const ways = ["east", "west"].map((way) => async () => { used.push(way); throw new Error("nothing is sent"); });
    let looks = 0;
    Object.defineProperty(sdk, "fetch", { get: () => ways[looks++ % 2] });
    await assert.rejects(call(sdk), /nothing is sent/);
    assert.deepEqual(used, ["east", "west"]);
    assert.equal(looks, 2);
  });

  test(`${name} takes the client's fetch however it is called`, async () => {
    const sdk = client();
    let by;
    sdk.fetch = Object.setPrototypeOf(async function answer() {
      by = this;
      return new Response(JSON.stringify({ id: "r", object: "response", status: "completed", output: [] }));
    }, null);
    await call(sdk);
    assert.equal(by, sdk);
  });

  test(`${name} takes one look at a dispatcher that gives each to the next of several`, async () => {
    const taken = [];
    const several = ["A", "B", "C"].map((one) => () => { taken.push(one); throw new Error("nothing is sent"); });
    let looks = 0;
    const next = () => several[looks++ % several.length];
    const seen = [
      new Proxy(new Agent(), { get: (target, key) => (key === "dispatch" ? next() : Reflect.get(target, key)) }),
      Object.defineProperty(new Agent(), "dispatch", { get: next }),
      new (class extends Agent { get dispatch() { return next(); } })(),
    ];
    for (const dispatcher of seen) {
      looks = 0;
      await asked(() => call(client({ maxRetries: 2 })), { [PLACE]: dispatcher });
      assert.deepEqual(taken.splice(0), ["A", "B", "C"]);
    }
  });

  test(`${name} goes to the dispatcher that is there when it sends`, async (t) => {
    // An agent is compared with a new one of its class. Who asks for that class?
    const before = Object.getOwnPropertyDescriptor(Agent.prototype, "constructor");
    const asks = [];
    Object.defineProperty(Agent.prototype, "constructor", {
      configurable: true,
      get() { asks.push(new Error("here").stack); return Agent; },
    });
    t.after(() => { Object.defineProperty(Agent.prototype, "constructor", before); });
    // The program changes the dispatcher, sooner or later after the call.
    for (let later = 0; later < 30; later += 1) {
      for (const [fresh, limits] of [[new Agent(), [HOUR, HOUR]], [new Agent({ bodyTimeout: 100 }), NONE]]) {
        const old = new Agent();
        const seen = await asked(async () => {
          const answer = call(client());
          answer.catch(() => {});
          for (let step = 0; step < later; step += 1) await null;
          globalThis[placeOf(PLACE)] = fresh;
          return answer;
        }, { [PLACE]: old });
        assert.deepEqual(waits(seen), [seen[0].by === old ? [HOUR, HOUR] : limits]);
        assert.ok([old, fresh].includes(seen[0].by));
        if (later === 0) assert.equal(seen[0].by, fresh);
        // Node's fetch does, while it runs. So nothing comes between that look and its start.
        const [ask, ...more] = asks.splice(0);
        assert.match(ask, /node:internal\/deps\/undici/);
        assert.deepEqual(more, []);
      }
    }
  });

  test(`${name} leaves an agent alone that another one's pools were put into`, async () => {
    // A MockAgent does that with the agent that it is given. How, differs between undicis.
    const pools = { Pool: class Pool {}, MockPool: class MockPool {} };
    for (const [kind, limits] of [["Pool", [HOUR, HOUR]], ["MockPool", NONE]]) {
      const pool = new pools[kind]();
      for (const held of [pool, new WeakRef(pool), { count: 0, dispatcher: pool }, { deref() {} }]) {
        const agent = new Agent();
        const clients = Object.getOwnPropertySymbols(agent).find((one) => one.description === "clients");
        agent[clients].set("http://another.test", held);
        const seen = await asked(() => call(client()), { [PLACE]: agent });
        // The last one held a pool that is no more.
        assert.deepEqual(waits(seen), ["deref" in held && !held.deref() ? [HOUR, HOUR] : limits]);
      }
    }
  });

  test(`${name} does not look at the client's fetch if a gateway is checked`, async () => {
    const stop = new AbortController();
    stop.abort(new Error("aborted before"));
    const sdk = client({ baseUrl: "https://gateway.test/v1", gatewayPolicy: { imageDigest: `sha256:${"a".repeat(64)}` } });
    Object.defineProperty(sdk, "fetch", { get() { throw new Error("fetch disabled"); } });
    await assert.rejects(call(sdk, { signal: stop.signal }), (error) => error === stop.signal.reason);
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

for (const [name, call] of Object.entries({ ...ANSWERS, ...OTHERS })) {
  test(`${name} ends when its timeout does`, async (t) => {
    const pass = clock(t);
    const ended = [];
    await asked(async (seen) => {
      call(client(), { timeout: 10 }).catch((error) => { ended.push(error); });
      while (seen.length === 0) await turn();
      for (const wait of [9, 1]) {
        pass(wait);
        await turn();
        ended.push(`${wait} ms more`);
      }
      throw new Error("nothing is sent");
    }, {}, () => true);
    assert.equal(ended.length, 3);
    assert.equal(ended[0], "9 ms more");
    assert.ok(ended[1] instanceof Error);
  });

  test(`${name} ends when its signal says so`, async () => {
    const reason = new Error("aborted: the program is done");
    const ended = [];
    await asked(async (seen) => {
      // Before the request, or while it waits.
      call(client(), { signal: AbortSignal.abort(reason) }).catch((error) => { ended.push(error); });
      await turn();
      assert.deepEqual(seen, []);
      const stop = new AbortController();
      call(client(), { signal: stop.signal }).catch((error) => { ended.push(error); });
      while (seen.length === 0) await turn();
      stop.abort(reason);
      await turn();
      throw new Error("nothing is sent");
    }, {}, () => true);
    assert.deepEqual(ended, [reason, reason]);
    assert.ok(ended.every((error) => error === reason));
  });
}

for (const [name, call] of Object.entries({ ...OTHERS, models: (client) => client.models() })) {
  test(`${name} keeps the runtime's own limits, and has no other`, async (t) => {
    for (const options of [{}, { timeout: 0 }, { timeout: 5_400_000 }]) {
      assert.deepEqual(waits(await asked(() => call(client(), options))), [NONE]);
    }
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
const ways = process.allowedNodeEnvironmentFlags.has("--use-env-proxy") ? ["direct", "proxied", "locked"] : ["direct", "locked"];
for (const way of ways) {
  test(`the first request of a program is ${way}`, async (t) => {
    const proxied = way === "proxied";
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
      ${way === "locked" ? "Object.preventExtensions(globalThis);" : ""}
      for (const timeout of [undefined, 0]) {
        await sdk.messages({ model: "m", messages: [], timeout }).catch((error) => console.log(error.statusCode));
      }
      try { console.log((await fetch(baseUrl)).status); } catch { console.log(503); }
    `;
    const env = { PATH: process.env.PATH, ...(proxied && { NODE_USE_ENV_PROXY: "1", HTTP_PROXY: address }) };
    const { stdout } = await promisify(execFile)(process.execPath, ["--input-type=module", "-e", program], { env });
    const said = stdout.trim().split("\n");
    // Without a place for it, fetch uses a dispatcher that nobody else sees. Before
    // undici 7, it cannot send at all then, with or without this SDK.
    const status = way === "locked" ? said.at(-1) : "418";
    const left = way === "locked" ? "undefined undefined" : null;
    const expected = status === "418"
      ? [left ?? `${HOUR} ${HOUR}`, "418", left ?? "0 0", "418", "418"]
      : ["503", "503", "503"];
    assert.deepEqual(said, [String(proxied), ...expected]);
    assert.equal(paths.length > 0, status === "418");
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
        pass(2_147_483_646); // The README names one more.
        await turn();
        before = ended;
        pass(1);
        return answer;
      }, {}, () => true);
      assert.equal(before, false);
    }
  });
}

for (const name of ["billingCheckout", "stablecoinCheckout", "responsesInputTokens"]) {
  test(`${name} leaves limits to a class of the program's that has its own`, async () => {
    const seen = [];
    class Limited extends TrustedRouter {
      async request(method, path, init) {
        const { timeout, signal } = { timeout: 15_000, signal: "their own", ...init };
        seen.push([timeout, signal]);
        return { object: "response.input_tokens", input_tokens: 1 };
      }
    }
    const sdk = new Limited({ apiKey: "k" });
    const { signal } = new AbortController();
    for (const options of [{}, { timeout: undefined }, { timeout: 0, signal }]) await OTHERS[name](sdk, options);
    // responsesInputTokens has always said that there is no signal.
    const none = name === "responsesInputTokens" ? null : "their own";
    assert.deepEqual(seen, [[15_000, none], [15_000, none], [0, signal]]);
  });
}

// Up to Node 22, a rest beside the name of a property reads it twice, if it has a getter
// that was defined later. That holds only for objects of one shape: so all have these.
const reads = [];
let active;
const LIMITS = {
  timeout: { enumerable: true, get() { reads.push("timeout"); return 1000; } },
  // Each request ends the one before.
  signal: { enumerable: true, get() { reads.push("signal"); active?.abort(); active = new AbortController(); return active.signal; } },
};
for (const [name, call] of [
  ["stablecoinCheckout", (sdk, options) => sdk.stablecoinCheckout(options)],
  ["fusion", (sdk, options) => sdk.fusion(options)],
  ["rawRequest", (sdk, options) => sdk.rawRequest("GET", "/models", options)],
  ["responsesInputTokens", (sdk, options) => sdk.responsesInputTokens(options)],
]) {
  test(`${name} reads each limit once`, async () => {
    for (const limits of [Object.defineProperties({}, LIMITS), Object.create(Object.defineProperties({}, LIMITS))]) {
      const signals = [];
      const fetchImpl = async (url, { signal }) => { signals.push(signal.aborted); throw new Error("nothing is sent"); };
      reads.length = 0;
      await assert.rejects(call(client({ fetchImpl }), Object.assign(limits, { messages: [], input: "hi" })), /nothing is sent/);
      assert.deepEqual(signals, [false]);
      assert.deepEqual(reads.sort(), ["signal", "timeout"]);
    }
  });
}

test("rawRequest needs no options", async () => {
  const sdk = client({ fetchImpl: async () => new Response("{}") });
  for (const options of [undefined, null, false, {}]) assert.equal((await sdk.rawRequest("GET", "/models", options)).status, 200);
});

test("what it takes to look at fetch is loaded once", async (t) => {
  const { loadTools } = await import("../dist/internal/node-fetch.js?another");
  const own = Object.getOwnPropertyDescriptor(process, "getBuiltinModule");
  t.after(() => { if (own) Object.defineProperty(process, "getBuiltinModule", own); else delete process.getBuiltinModule; });
  const loaded = [];
  const require = createRequire(import.meta.url);
  process.getBuiltinModule = (name) => { loaded.push(name); return require(name); };
  await Promise.all(Array.from({ length: 12 }, loadTools));
  await loadTools();
  assert.deepEqual(loaded, ["node:vm", "node:util"]);
});

test("stablecoinCheckout sends what a request of another kind says", async () => {
  // As before: the type has no paymentMethod, but a value can have one.
  let sent;
  const fetchImpl = async (url, { body }) => { sent = JSON.parse(body); return new Response("{}"); };
  for (const [more, method] of [[{}, "stablecoin"], [{ paymentMethod: "card" }, "card"]]) {
    await client({ fetchImpl }).stablecoinCheckout({ amount: 25, ...more });
    assert.equal(sent.payment_method, method);
  }
});

for (const [name, call] of [
  ["stablecoinCheckout", (sdk, options) => sdk.stablecoinCheckout(options)],
  ["fusion", (sdk, options) => sdk.fusion(options)],
  ["request", (sdk, options) => sdk.request("GET", "/models", options)],
  ["rawRequest", (sdk, options) => sdk.rawRequest("GET", "/models", options)],
  ["billingCheckout", (sdk, options) => sdk.billingCheckout(options)],
  ["responsesInputTokens", (sdk, options) => sdk.responsesInputTokens(options)],
]) {
  test(`${name} takes a request whose timeout and signal are not its own properties`, async (t) => {
    const stop = new AbortController();
    stop.abort(new Error("aborted before"));
    class Request {
      amount = 25;
      messages = [];
      get signal() { return stop.signal; }
    }
    await assert.rejects(call(client(), new Request()), (error) => error === stop.signal.reason);
    // One that names its options only when it is asked for them.
    const shared = { amount: 25, messages: [], input: "hi", signal: stop.signal };
    const asked = new Proxy({}, { get: (own, key) => own[key] ?? shared[key] });
    await assert.rejects(call(client(), asked), (error) => error === stop.signal.reason);
    class Timed {
      amount = 25;
      messages = [];
      get timeout() { return 1000; }
    }
    const tick = clock(t);
    const silent = (url, { signal }) => new Promise((_, reject) => {
      signal.addEventListener("abort", () => reject(signal.reason));
    });
    let ended = false;
    const answer = call(client({ fetchImpl: silent }), new Timed()).catch(() => { ended = true; });
    await new Promise(setImmediate);
    tick(999);
    await new Promise(setImmediate);
    assert.equal(ended, false);
    tick(1);
    await answer;
    assert.equal(ended, true);
  });
}
