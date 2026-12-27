// Node's own `fetch`, and how long it waits. It gives up after five minutes without
// a word of the response, and takes no option against that but a dispatcher.

type Fetch = typeof globalThis.fetch;
type TextOf = (value: unknown) => string;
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

let reader: Promise<TextOf> | undefined;

/**
 * Reads the source text of functions. There are packages (Sentry's is one) that
 * change `Function.prototype.toString` so that what they wrapped still looks as
 * before. So this takes the one of a new realm, where nobody has been.
 */
async function sourceReader(): Promise<TextOf> {
  const name = "node:vm"; // Not a literal, so that a bundler for browsers does not look for it.
  const found: unknown = process.getBuiltinModule?.(name) ?? await import(name);
  const own: unknown = (found as typeof import("node:vm")).runInNewContext("Function.prototype.toString");
  return (value) => (own as () => string).call(value);
}

/** How Node's own fetch begins, and how it reaches undici: up to Node 20.11, and later. */
const NODES_FETCH = new RegExp(
  String.raw`^(async )?function fetch\(input, init = undefined\) \{` +
  String.raw`(\s*return lazyUndici\(\)\.fetch\(input, init\);\s*\}$|[^]*require\('internal/deps/undici/undici'\))`,
);

/** Words of undici's own `dispatch`, and of its `ProxyAgent`'s. One put around them does not have them. */
const UNDICIS_DISPATCH = /handler must be an object|throwIfProxyAuthIsSent/;

/** What undici keeps in an object of its own, under a symbol of this name. */
function kept(owner: object, name: string): unknown {
  const symbol = Object.getOwnPropertySymbols(owner).find((one) => one.description === name);
  return symbol && Reflect.get(owner, symbol);
}

/**
 * Whether undici made this dispatcher without an option for its connections, and
 * nothing is around it. Another agent, made now by the same class, is the measure.
 */
function isPlain(dispatcher: Dispatcher, textOf: TextOf): boolean {
  const kind: unknown = Object.getPrototypeOf(dispatcher);
  const { constructor: Kind } = kind as { constructor: new () => Dispatcher };
  const parent: unknown = Object.getPrototypeOf(Kind);
  if ((parent as { name?: unknown }).name !== "DispatcherBase") return false;
  if (!UNDICIS_DISPATCH.test(textOf(dispatcher.dispatch))) return false;
  if (Kind.name === "EnvHttpProxyAgent") {
    // Node's own with NODE_USE_ENV_PROXY. It gives its options to each of its agents.
    const [direct, ...proxies] = ["no proxy agent", "http proxy agent", "https proxy agent"]
      .map((name) => kept(dispatcher, name) as Dispatcher);
    return !dispatcher.interceptors && isPlain(direct!, textOf)
      && proxies.every((proxy) => UNDICIS_DISPATCH.test(textOf(proxy.dispatch)));
  }
  if (Kind.name !== "Agent") return false;
  const measure = new Kind();
  const options = Object.entries(kept(dispatcher, "options") as object);
  const usual = new Map(Object.entries(kept(measure, "options") as object));
  if (kept(dispatcher, "factory") !== kept(measure, "factory")) return false;
  if (!options.every(([name, value]) => value === usual.get(name))) return false;
  return (dispatcher.interceptors ?? []).map(textOf).join() === (measure.interceptors ?? []).map(textOf).join();
}

/** The dispatcher that Node's own fetch uses. There is none before undici's first use. */
function nodesDispatcher(): Dispatcher | undefined {
  const undici = Number.parseInt(process.versions.undici!, 10);
  if (undici > 8) throw new Error("Not known yet.");
  const own: unknown = Reflect.get(globalThis, Symbol.for(`undici.globalDispatcher.${undici === 8 ? 2 : 1}`));
  return own as Dispatcher | undefined;
}

/**
 * The option that lets a client's fetch wait so many milliseconds (0 is without
 * limit) for a response, and for each part of it, or null. It sends with the
 * dispatcher that fetch would have used, and changes nothing else.
 *
 * A fetch that is not Node's own, but one that the program wrapped around it or put
 * in its place, may choose its own dispatcher and is left alone. So is the one of
 * another realm (of the program around a `vm` context, say), whose dispatcher cannot
 * be seen from here, and a dispatcher that is not as Node makes it: they keep the
 * limits that they have.
 */
export async function patience(fetch: Fetch, waitMs: number): Promise<{ dispatcher: Dispatcher } | null> {
  try {
    const implementation = implementations.get(fetch);
    if (!process.versions.undici || !(implementation instanceof Function)) return null;
    const textOf = await (reader ??= sourceReader());
    if (!NODES_FETCH.test(textOf(implementation))) return null;
    const own = nodesDispatcher();
    // Without one yet, fetch makes it before it sends, if it can.
    if (own ? !isPlain(own, textOf) : !Object.isExtensible(globalThis)) return null;
    return {
      dispatcher: {
        dispatch: (options, handler) => (own ?? nodesDispatcher()!)
          .dispatch({ ...options, headersTimeout: waitMs, bodyTimeout: waitMs }, handler),
      },
    };
  } catch {
    return null; // Not made by undici at all, or nothing here tells of Node.
  }
}
