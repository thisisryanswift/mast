import { createElement, type ReactNode } from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ApiProvider } from "@/app/ApiContext";
import { deferred, service, stubApi } from "@/test/utils";
import type { ServiceDto } from "./types";
import { loadVaultServicesSettled, useVaultServices } from "./useVaultServices";

type Answer = { services: ServiceDto[] };
const inA = service({ id: "sA", vault_id: "vA" });
const inB = service({ id: "sB", vault_id: "vB" });
const added = service({ id: "sNew", vault_id: "vA" });

function setup(listServices: (vaultId: string) => Promise<Answer>, ids = ["vA", "vB"]) {
  const api = stubApi({ listServices });
  const wrapper = ({ children }: { children: ReactNode }) => createElement(ApiProvider, { client: api, children });
  const { result, rerender } = renderHook((vaultIds: string[]) => useVaultServices(vaultIds), { wrapper, initialProps: ids });
  return { api, result, rerender };
}

const failingB = async (id: string) => {
  if (id === "vB") throw new Error("B is down");
  return { services: [inA] };
};

describe("loadVaultServicesSettled", () => {
  it("returns the Services of healthy Vaults next to the errors of others", async () => {
    const { byVault, errors } = await loadVaultServicesSettled(stubApi({ listServices: failingB }), [{ id: "vA" }, { id: "vB" }]);
    expect([...byVault]).toEqual([["vA", [inA]]]);
    expect([...errors]).toEqual([["vB", "B is down"]]);
  });
});

describe("useVaultServices", () => {
  it("keeps healthy Vaults visible when one fails", async () => {
    const { result } = setup(failingB);
    expect(result.current.loading).toBe(true);
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.services).toEqual([inA]);
    expect(result.current.errors.get("vB")).toBe("B is down");
  });

  it("loads only the given Vault again and clears its error", async () => {
    let down = true;
    const { api, result } = setup(async (id) => (down ? failingB(id) : { services: id === "vA" ? [inA] : [inB] }));
    await waitFor(() => expect(result.current.errors.size).toBe(1));
    down = false;
    await act(() => result.current.refresh("vB"));
    expect(result.current.services).toEqual([inA, inB]);
    expect(result.current.errors.size).toBe(0);
    expect(vi.mocked(api.listServices).mock.calls.map(([id]) => id)).toEqual(["vA", "vB", "vB"]);
  });

  it("discards a superseded answer that arrives last", async () => {
    const answers = [deferred<Answer>(), deferred<Answer>()];
    let asked = 0;
    const { result } = setup(() => answers[asked++]!.promise, ["vA"]);
    act(() => void result.current.refresh());
    await act(async () => answers[1]!.resolve({ services: [added] }));
    await act(async () => answers[0]!.resolve({ services: [inA] }));
    expect(result.current.services).toEqual([added]);
  });

  it("asks again when a local write overtakes a load", async () => {
    const older = deferred<Answer>();
    const list = vi.fn().mockResolvedValueOnce({ services: [inA] }).mockReturnValueOnce(older.promise);
    const { result } = setup(list.mockResolvedValue({ services: [inA, added] }), ["vA"]);
    await waitFor(() => expect(result.current.services).toEqual([inA]));
    act(() => void result.current.refresh());
    act(() => result.current.setVaultServices("vA", (services) => [...services, added]));
    expect(result.current.services).toEqual([inA, added]);
    await act(async () => older.resolve({ services: [inA] }));
    expect(result.current.services).toEqual([inA, added]);
  });

  it("drops the Services of a Vault that is not asked for anymore", async () => {
    const { result, rerender } = setup(async (id) => ({ services: id === "vA" ? [inA] : [inB] }));
    await waitFor(() => expect(result.current.services).toEqual([inA, inB]));
    rerender(["vB"]);
    expect(result.current.services).toEqual([inB]);
  });
});
