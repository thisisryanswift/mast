import { act, renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { deferred } from "@/test/utils";
import { ApiError } from "./api";
import type { ErrorCode } from "./types";
import { useDialogWrite } from "./useDialogWrite";

/** Like `fetch`: rejects with an `AbortError` once its signal is aborted. */
const untilAborted = (signal: AbortSignal) =>
  new Promise<never>((_, reject) => signal.addEventListener("abort", () => reject(signal.reason)));

function setup<R>(fn: (signal: AbortSignal) => Promise<R>) {
  const opts = { onDone: vi.fn(), onAborted: vi.fn(), onRefreshVaults: vi.fn() };
  return { ...opts, ...renderHook(() => useDialogWrite(fn, opts)) };
}

describe("useDialogWrite", () => {
  it("is pending until the write is done, then hands over its result", async () => {
    const answer = deferred<string>();
    const { result, onDone } = setup(() => answer.promise);
    act(() => void result.current.run());
    expect(result.current.pending).toBe(true);
    await act(async () => answer.resolve("saved"));
    expect(result.current).toMatchObject({ pending: false, error: null });
    expect(onDone).toHaveBeenCalledExactlyOnceWith("saved");
  });

  it.each<[number, ErrorCode, number]>([
    [403, "forbidden", 0],
    [404, "not_found", 1],
    [409, "conflict", 0],
    [423, "vault_locked", 1],
  ])("shows why a %i was refused, and refreshes the Vaults if they are out of date", async (status, code, refreshes) => {
    const { result, onDone, onRefreshVaults } = setup(() => Promise.reject(new ApiError(status, code, "refused")));
    await act(() => result.current.run());
    expect(result.current).toMatchObject({ pending: false, error: "refused" });
    expect(onDone).not.toHaveBeenCalled();
    expect(onRefreshVaults).toHaveBeenCalledTimes(refreshes);
  });

  it("reports a cancelled write as aborted, not as an error", async () => {
    const { result, onDone, onAborted } = setup(untilAborted);
    act(() => void result.current.run());
    await act(async () => result.current.cancel());
    expect(result.current).toMatchObject({ pending: false, error: null });
    expect(onAborted).toHaveBeenCalledTimes(1);
    expect(onDone).not.toHaveBeenCalled();
  });

  it("ignores the result of a cancelled write that succeeds nevertheless", async () => {
    const answer = deferred<string>();
    const { result, onDone, onAborted } = setup(() => answer.promise);
    act(() => void result.current.run());
    act(() => result.current.cancel());
    await act(async () => answer.resolve("late"));
    expect(onDone).not.toHaveBeenCalled();
    expect(onAborted).toHaveBeenCalledTimes(1);
  });

  it("aborts when the dialog unmounts", async () => {
    let signal!: AbortSignal;
    const { result, unmount } = setup((s) => {
      signal = s;
      return untilAborted(s);
    });
    act(() => void result.current.run());
    unmount();
    expect(signal.aborted).toBe(true);
  });

  it("forgets an earlier error when it runs again", async () => {
    const answer = deferred<string>();
    const fn = vi.fn().mockRejectedValueOnce(new Error("refused")).mockReturnValueOnce(answer.promise);
    const { result } = setup(fn);
    await act(() => result.current.run());
    act(() => void result.current.run());
    expect(result.current.error).toBeNull();
  });
});
