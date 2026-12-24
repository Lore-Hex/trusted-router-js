/**
 * Wait for `work` until `signal` says stop, whether or not `work` listens to
 * the signal itself. The promise is then rejected with the signal's reason, also
 * when `work` ends at the same moment. What `work` gives after that is dropped:
 * it goes to `drop` alone, which can let go of what it holds.
 */
export async function unlessAborted<T>(work: T | PromiseLike<T>, signal: AbortSignal | null | undefined,
                                       drop: (late: T) => unknown = () => {}): Promise<T> {
  if (!signal) return work;
  const result = Promise.resolve(work);
  let stop = () => {};
  const stopped = new Promise<void>((resolve) => { stop = resolve; });
  signal.addEventListener("abort", stop, { once: true });
  if (signal.aborted) stop();
  await Promise.race([result.then(() => {}, () => {}), stopped]);
  signal.removeEventListener("abort", stop);
  if (signal.aborted) result.then(drop).catch(() => {});
  signal.throwIfAborted();
  return result;
}
