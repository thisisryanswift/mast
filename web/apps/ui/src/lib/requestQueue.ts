/** Runs at most `limit` requests at a time, in order. */
export function createRequestQueue(limit: number) {
  let running = 0;
  const waiting: (() => void)[] = [];

  const next = () => {
    if (running >= limit) return;
    const start = waiting.shift();
    if (!start) return;
    running += 1;
    start();
  };

  /** Runs `request` when it is its turn. Aborting takes it out of the queue, or cancels it. */
  return function enqueue<T>(request: (signal: AbortSignal) => Promise<T>, signal: AbortSignal): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const start = () => {
        signal.removeEventListener("abort", leave);
        // A request that throws at once must not keep its place, either.
        Promise.resolve()
          .then(() => request(signal))
          .then(resolve, reject)
          .finally(() => {
            running -= 1;
            next();
          });
      };
      const leave = () => {
        const at = waiting.indexOf(start);
        if (at >= 0) waiting.splice(at, 1);
        reject(signal.reason);
      };
      if (signal.aborted) {
        reject(signal.reason);
        return;
      }
      signal.addEventListener("abort", leave, { once: true });
      waiting.push(start);
      next();
    });
  };
}
