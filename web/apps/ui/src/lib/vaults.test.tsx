import type { ReactNode } from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { ApiProvider } from "@/app/ApiContext";
import { deferred, stubApi, vault } from "@/test/utils";
import { emitVaultsChanged } from "./events";
import type { VaultDto } from "./types";
import { useVaults, VaultsProvider, vaultDisplayLabel } from "./vaults";

const a = vault({ id: "vA", slug: "a", display_name: "A" });
const b = vault({ id: "vB", slug: "b", display_name: "B" });

/** Two components that use the Vaults, inside one provider or without any. */
function setup(listVaults: () => Promise<{ vaults: VaultDto[] }>, provided = true) {
  const api = stubApi({ listVaults });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <ApiProvider client={api}>
      <MemoryRouter>{provided ? <VaultsProvider>{children}</VaultsProvider> : children}</MemoryRouter>
    </ApiProvider>
  );
  const { result } = renderHook(() => [useVaults(), useVaults()] as const, { wrapper });
  return { api, result };
}

describe("useVaults", () => {
  it("loads once for everything inside the provider", async () => {
    const { api, result } = setup(async () => ({ vaults: [a] }));
    expect(result.current[0]).toMatchObject({ vaults: undefined, loading: true });
    await waitFor(() => expect(result.current[1].vaults).toEqual([a]));
    expect(result.current[0]).toBe(result.current[1]);
    expect(api.listVaults).toHaveBeenCalledTimes(1);
  });

  it("loads by itself without a provider", async () => {
    const { result } = setup(async () => ({ vaults: [a] }), false);
    await waitFor(() => expect(result.current[0].vaults).toEqual([a]));
  });

  it("keeps the newest answer when an older one arrives last", async () => {
    const answers = [deferred<{ vaults: VaultDto[] }>(), deferred<{ vaults: VaultDto[] }>()];
    let asked = 0;
    const { result } = setup(() => answers[asked++]!.promise);
    act(() => void result.current[0].refresh());
    await act(async () => answers[1]!.resolve({ vaults: [b] }));
    await act(async () => answers[0]!.resolve({ vaults: [a] }));
    expect(result.current[0].vaults).toEqual([b]);
  });

  it("keeps the Vaults it has when a refresh fails", async () => {
    const list = vi.fn().mockResolvedValueOnce({ vaults: [a] }).mockRejectedValueOnce(new Error("down"));
    const { result } = setup(list);
    await waitFor(() => expect(result.current[0].vaults).toEqual([a]));
    await act(() => result.current[0].refresh());
    expect(result.current[0]).toMatchObject({ vaults: [a], error: "down" });
  });

  it("shows Vaults as locked before the server confirms it", async () => {
    const confirmed = deferred<{ vaults: VaultDto[] }>();
    const list = vi.fn().mockResolvedValueOnce({ vaults: [a, b] }).mockReturnValueOnce(confirmed.promise);
    const { result } = setup(list);
    await waitFor(() => expect(result.current[0].vaults).toHaveLength(2));
    act(() => result.current[0].markLocked(["vA"]));
    expect(result.current[0].vaults!.map((v) => v.unlocked)).toEqual([false, true]);
    await act(async () => confirmed.resolve({ vaults: [{ ...a, unlocked: false }, { ...b, unlocked: false }] }));
    expect(result.current[0].vaults!.map((v) => v.unlocked)).toEqual([false, false]);
  });

  it("asks again when a local write overtakes a load", async () => {
    const first = deferred<{ vaults: VaultDto[] }>();
    const list = vi.fn().mockReturnValueOnce(first.promise).mockResolvedValueOnce({ vaults: [a, b] });
    const { result } = setup(list);
    act(() => result.current[0].setVaults((vaults) => [...vaults, b]));
    await act(async () => first.resolve({ vaults: [a] }));
    expect(result.current[0].vaults).toEqual([a, b]);
  });

  it("refreshes on VAULTS_CHANGED", async () => {
    let vaults = [a];
    const { result } = setup(async () => ({ vaults }));
    await waitFor(() => expect(result.current[0].vaults).toEqual([a]));
    vaults = [a, b];
    act(() => emitVaultsChanged());
    await waitFor(() => expect(result.current[0].vaults).toEqual([a, b]));
  });
});

describe("vaultDisplayLabel", () => {
  const team = vault({ id: "01AAAA", slug: "team", display_name: "Team" });

  it("is the name alone while no other Vault has it", () => {
    expect(vaultDisplayLabel(team, [team, b])).toBe("Team");
  });

  it("adds the slug for Vaults of the same name", () => {
    expect(vaultDisplayLabel(team, [team, vault({ id: "01BBBB", slug: "ops", display_name: "Team" })])).toBe("Team (team)");
  });

  it("adds the end of the ID if the slug is the same too", () => {
    expect(vaultDisplayLabel(team, [team, vault({ id: "01BBBB", slug: "team", display_name: "Team" })])).toBe(
      "Team (team · AAAA)",
    );
  });
});
