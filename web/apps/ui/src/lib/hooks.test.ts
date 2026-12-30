import { act, renderHook, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { useResource } from "./hooks";

describe("useResource", () => {
  it("ignores a slow response for previous deps", async () => {
    const pending = new Map<string, (v: string) => void>();
    const load = (id: string) => new Promise<string>((resolve) => pending.set(id, resolve));
    const { result, rerender } = renderHook(({ id }) => useResource(() => load(id), [id]), {
      initialProps: { id: "a" },
    });
    rerender({ id: "b" });
    await act(async () => pending.get("b")!("data for b"));
    await waitFor(() => expect(result.current.data).toBe("data for b"));
    await act(async () => pending.get("a")!("data for a"));
    expect(result.current.data).toBe("data for b");
    expect(result.current.loading).toBe(false);
  });

  it("keeps an in-order response even when a newer reload is already in flight", async () => {
    const pending: ((v: number) => void)[] = [];
    const { result } = renderHook(() => useResource(() => new Promise<number>((r) => pending.push(r))));
    act(() => void result.current.reload());
    await act(async () => pending[0]!(1));
    expect(result.current.data).toBe(1);
    await act(async () => pending[1]!(2));
    expect(result.current.data).toBe(2);
  });

  it("supersedes an earlier in-flight reload when setData applies a local write", async () => {
    const pending: ((v: number) => void)[] = [];
    const { result } = renderHook(() => useResource(() => new Promise<number>((r) => pending.push(r))));
    await act(async () => pending[0]!(1));
    expect(result.current.data).toBe(1);

    // Start a reload, then write locally before it resolves
    act(() => void result.current.reload());
    act(() => result.current.setData(() => 2));
    expect(result.current.data).toBe(2);

    // Resolving the earlier reload must not clobber the local write
    await act(async () => pending[1]!(1));
    expect(result.current.data).toBe(2);

    // A later reload still supersedes the local write
    act(() => void result.current.reload());
    await act(async () => pending[2]!(3));
    expect(result.current.data).toBe(3);
  });
});
