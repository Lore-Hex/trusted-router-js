import { unlessAborted } from "./abort.js";

/**
 * Let go of what is left of a body, without waiting for it. What a fetch of
 * another library gives need not have a `cancel`, or one that gives a promise.
 */
export function letGo(rest: { cancel?(): Promise<void> } | null | undefined): void {
  (async () => rest?.cancel?.())().catch(() => {});
}

/**
 * The body, read no further than the chunk that takes it past `limit`, nor after
 * `signal` fires. The stream is let go of at the end, however that comes.
 */
export async function bodyUpTo(response: Response, limit: number, signal: AbortSignal | null): Promise<Uint8Array[]> {
  const reader = response.body?.getReader();
  if (!reader) return [];
  const chunks: Uint8Array[] = [];
  try {
    for (let size = 0; size <= limit;) {
      const { done, value } = await unlessAborted(reader.read(), signal);
      if (done) break;
      chunks.push(value);
      size += value.length;
    }
    return chunks;
  } finally {
    letGo(reader);
  }
}
