// Node's own `fetch`, and how long it waits. It gives up after five minutes without
// a word of the response, and takes no option against that but a dispatcher.

type Fetch = typeof globalThis.fetch;
type Send = (options: object, handler: object) => unknown;
interface Dispatcher {
  dispatch: Send;
  /** Up to undici 6: functions that the program can put around its sending. */
  interceptors?: ((send: Send) => Send)[];
}

/** For each client's fetch, the one that it was made with. */
const implementations = new WeakMap<object, Fetch>();

/**
 * The fetch of a client. It is called as a plain function, never as a method of
 * the client: a browser's native fetch throws "Illegal invocation" when its
 * receiver is not the global object.
 */
export function clientFetch(fetchImpl: Fetch): Fetch {
  const call: Fetch = (input, init) => fetchImpl(input, init);
  implementations.set(call, fetchImpl);
  return call;
}

/** What it takes to look at a function or an object without a word to the program. */
interface Tools {
  textOf(value: unknown): string;
  isProxy(value: unknown): boolean;
}
let tools: Tools | undefined;
let loading: Promise<void> | undefined;

/** Loads what `waitUpTo` needs, on Node, once for all calls. */
export async function loadTools(): Promise<void> {
  if (tools) return;
  loading ??= load();
  await loading;
  loading = undefined; // It would keep what the program stored for its first call (in an AsyncLocalStorage).
}

/**
 * There are packages (Sentry's is one) that change `Function.prototype.toString` so
 * that what they wrapped still looks as before. So this takes the one of a new realm,
 * where nobody has been.
 */
async function load(): Promise<void> {
  try {
    if (!process.versions.undici) return;
    // The names are not literals there, so that a bundler for browsers does not look for them.
    const node = async (name: string): Promise<unknown> => process.getBuiltinModule?.(name) ?? await import(name);
    const { runInNewContext } = await node("node:vm") as typeof import("node:vm");
    const { types } = await node("node:util") as typeof import("node:util");
    const toString: unknown = runInNewContext("Function.prototype.toString");
    tools = { textOf: (value) => (toString as () => string).call(value), isProxy: types.isProxy };
  } catch {
    // Nothing here tells of Node. Its fetch keeps the limits that it has.
  }
}

/** How Node's own fetch begins, and how it reaches undici: up to Node 20.11, and later. */
const NODES_FETCH = new RegExp(
  String.raw`^(async )?function fetch\(input, init = undefined\) \{` +
  String.raw`(\s*return lazyUndici\(\)\.fetch\(input, init\);\s*\}$|[^]*require\('internal/deps/undici/undici'\))`,
);

/** The classes of undici in which a `dispatch` is, and what only undici's own does there. */
const UNDICIS_DISPATCH = new Map([
  ["DispatcherBase", /ClientDestroyedError[^]*this\[k(Intercepted)?Dispatch\]\(opts, handler\)/],
  ["ProxyAgent", /throwIfProxyAuthIsSent[^]*this\[kAgent\]\.dispatch\(/],
]);

/** What undici keeps in an object of its own, under a symbol of this name. */
function kept(owner: object, name: string): unknown {
  const symbol = Object.getOwnPropertySymbols(owner).find((one) => one.description === name);
  return symbol && Reflect.get(owner, symbol);
}

/**
 * Whether this sends by undici's own `dispatch`: not by one that the program put into the
 * agent or into its class. A proxy or a getter is not even asked for it: it may count
 * that, as one does that gives each request to the next of several.
 */
function sendsAsUndici(dispatcher: Dispatcher): boolean {
  if (tools!.isProxy(dispatcher)) return false;
  let owner: unknown = dispatcher;
  while (!Object.hasOwn(owner as object, "dispatch")) owner = Object.getPrototypeOf(owner);
  const { constructor: Kind } = owner as object;
  const text = tools!.textOf(Object.getOwnPropertyDescriptor(owner, "dispatch")!.value);
  return UNDICIS_DISPATCH.get(Kind.name)?.test(text) ?? false;
}

/**
 * Whether each pool of connections that an agent holds is one that it made itself. A
 * `MockAgent` puts its own, with their own limits, into the agent that it was given.
 */
function holdsItsOwnPools(agent: Dispatcher): boolean {
  // The pool, a WeakRef to it, or a record with it: that differs between undicis.
  const pools = kept(agent, "clients") as Map<unknown, { deref?(): object | undefined; dispatcher?: object }>;
  return [...pools.values()].every((one) => {
    const pool = one.deref ? one.deref() : one.dispatcher ?? one;
    const kind: unknown = pool && Object.getPrototypeOf(pool);
    return !kind || kind.constructor.name === "Pool";
  });
}

/**
 * Whether undici made this dispatcher without an option for its connections, and
 * nothing is around it. Another agent, made now by the same class, is the measure.
 */
function isPlain(dispatcher: Dispatcher): boolean {
  if (!sendsAsUndici(dispatcher)) return false;
  const kind: unknown = Object.getPrototypeOf(dispatcher);
  const { constructor: Kind } = kind as { constructor: new () => Dispatcher };
  const parent: unknown = Object.getPrototypeOf(Kind);
  if ((parent as { name?: unknown }).name !== "DispatcherBase") return false;
  if (Kind.name === "EnvHttpProxyAgent") {
    // Node's own with NODE_USE_ENV_PROXY. It gives its options to each of its agents.
    const [direct, ...proxies] = ["no proxy agent", "http proxy agent", "https proxy agent"]
      .map((name) => kept(dispatcher, name) as Dispatcher);
    return !dispatcher.interceptors && isPlain(direct!) && proxies.every(sendsAsUndici);
  }
  if (Kind.name !== "Agent") return false;
  const measure = new Kind();
  const options = Object.entries(kept(dispatcher, "options") as object);
  const usual = new Map(Object.entries(kept(measure, "options") as object));
  const around = ({ interceptors = [] }: Dispatcher) => interceptors.map(tools!.textOf).join();
  return kept(dispatcher, "factory") === kept(measure, "factory")
    && options.every(([name, value]) => value === usual.get(name))
    && around(dispatcher) === around(measure)
    && holdsItsOwnPools(dispatcher);
}

/** The dispatcher that Node's own fetch uses, where undici could put it there. */
function nodesDispatcher(): Dispatcher | undefined {
  const undici = Number.parseInt(process.versions.undici!, 10);
  if (undici > 8) return undefined; // Not known yet.
  const own: unknown = Reflect.get(globalThis, Symbol.for(`undici.globalDispatcher.${undici === 8 ? 2 : 1}`));
  return own as Dispatcher | undefined;
}

/**
 * Lets this fetch of a client hear nothing for so many milliseconds (0 is without limit),
 * before the response and between its parts, and calls `done` when it does. The request goes
 * to the dispatcher that fetch would have used, and nothing else changes.
 *
 * A fetch that is not Node's own, but one that the program wrapped around it or put
 * in its place, may choose its own dispatcher and is left alone. So is the one of
 * another realm (of the program around a `vm` context, say), whose dispatcher cannot
 * be seen from here, and a dispatcher that is not as Node makes it: they keep the
 * limits that they have.
 */
export function waitUpTo(waitMs: number, fetch: Fetch, init: RequestInit, done: () => void): void {
  const implementation = implementations.get(fetch);
  if (!tools || !implementation || !NODES_FETCH.test(tools.textOf(implementation))) return;
  if (!(implementation instanceof Function)) return;
  Object.defineProperty(init, "dispatcher", {
    configurable: true,
    enumerable: true,
    // Fetch reads it at once, where it would take its own. It has made that by then.
    get(): Dispatcher | undefined {
      try {
        const own = nodesDispatcher();
        if (!own || !isPlain(own)) return undefined;
        done();
        return {
          dispatch: (options, handler) => own.dispatch({ ...options, headersTimeout: waitMs, bodyTimeout: waitMs }, handler),
        };
      } catch {
        return undefined; // Not made by undici at all.
      }
    },
  });
}
