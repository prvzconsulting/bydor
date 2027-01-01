/** Rejects if `promise` has not settled within `ms`. The underlying work is abandoned, not cancelled. */
export function withTimeout<T>(promise: Promise<T>, ms: number, message = `timed out after ${ms}ms`): Promise<T> {
  let timer: NodeJS.Timeout;
  const timeout = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(message)), ms); });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/**
 * Waits `ms` for `work`, then asks how much longer to wait, if someone can be asked. `waitedMs` comes back when the wait
 * is given up; the work is then abandoned, not cancelled.
 */
export async function waitOrSkip<T>(work: Promise<T>, ms: number, askMore?: (waitedMs: number) => Promise<number>): Promise<{ value: T } | { waitedMs: number }> {
  let result: { value: T } | undefined;
  const done = work.then((value) => (result = { value }));
  done.catch(() => {}); // an abandoned page fails when it is closed
  for (let waited = 0, next = ms; ;) {
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([done, new Promise<void>((r) => { timer = setTimeout(r, next); })]).finally(() => clearTimeout(timer));
    if (result) return result;
    waited += next;
    next = (await askMore?.(waited)) ?? 0;
    if (result) return result; // it finished while the question was open
    if (!next) return { waitedMs: waited };
  }
}

/** Concurrent HTTP probes per check. */
export const PROBE_CONCURRENCY = 6;

/** `items.map(fn)` with at most `limit` calls in flight; results keep the order of `items`. */
export async function mapPool<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}
