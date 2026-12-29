import { describe, expect, it } from "vitest";
import { createRequestQueue } from "./requestQueue";

/** A request that ends when told to. */
function controlled() {
  let finish: (value: string) => void = () => {};
  let started = false;
  let signal: AbortSignal | undefined;
  const request = (s: AbortSignal) => {
    started = true;
    signal = s;
    return new Promise<string>((resolve) => (finish = resolve));
  };
  return { request, finish: (v: string) => finish(v), started: () => started, signal: () => signal };
}

const settle = () => new Promise((resolve) => setTimeout(resolve));

describe("createRequestQueue", () => {
  it("starts requests in order, and only as many as allowed", async () => {
    const enqueue = createRequestQueue(2);
    const requests = [controlled(), controlled(), controlled(), controlled()];
    const results = requests.map((r) => enqueue(r.request, new AbortController().signal));
    await settle();
    expect(requests.map((r) => r.started())).toEqual([true, true, false, false]);
    requests[1]!.finish("b");
    expect(await results[1]).toBe("b");
    await settle();
    expect(requests.map((r) => r.started())).toEqual([true, true, true, false]);
  });

  it("goes on after a failure", async () => {
    const enqueue = createRequestQueue(1);
    const { signal } = new AbortController();
    const failing = enqueue(() => {
      throw new Error("offline");
    }, signal);
    const next = enqueue(async () => "next", signal);
    await expect(failing).rejects.toThrow("offline");
    expect(await next).toBe("next");
  });

  it("forgets aborted requests that wait and cancels those that run", async () => {
    const enqueue = createRequestQueue(1);
    const [running, waiting, last] = [controlled(), controlled(), controlled()];
    const [abortRunning, abortWaiting] = [new AbortController(), new AbortController()];
    const first = enqueue(running.request, abortRunning.signal);
    const second = enqueue(waiting.request, abortWaiting.signal);
    const third = enqueue(last.request, new AbortController().signal);
    abortWaiting.abort(new Error("gone"));
    await expect(second).rejects.toThrow("gone");
    await settle();
    abortRunning.abort();
    expect(running.signal()!.aborted).toBe(true);
    running.finish("late");
    await first;
    await settle();
    expect(waiting.started()).toBe(false);
    last.finish("last");
    expect(await third).toBe("last");
    await expect(enqueue(async () => "never", AbortSignal.abort(new Error("already")))).rejects.toThrow("already");
  });
});
