import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { createApiClient, type ApiClient } from "@/lib/api";
import { ApiProvider, useApi } from "./ApiContext";
import { StepUpProvider } from "./StepUp";

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function PanicButton() {
  const api = useApi();
  const [msg, setMsg] = useState("");
  return (
    <button onClick={async () => setMsg(String((await api.panicLock()).locked_vault_ids.length))}>panic {msg}</button>
  );
}

describe("StepUpProvider", () => {
  it("opens the inline step-up modal on step_up_required, verifies by password, and retries", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(json(403, { error: { code: "step_up_required", message: "Step-up required" } }))
      .mockResolvedValueOnce(json(200, { step_up_valid_until: 123 }))
      .mockResolvedValueOnce(json(200, { locked_vault_ids: ["a", "b"] }));
    const client: ApiClient = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });
    const onStepUp = vi.fn();

    render(
      <ApiProvider client={client}>
        <StepUpProvider onStepUp={onStepUp}>
          <PanicButton />
        </StepUpProvider>
      </ApiProvider>,
    );

    await userEvent.click(screen.getByRole("button", { name: /panic/i }));
    const dialog = await screen.findByRole("dialog", { name: /confirm it’s you/i });
    await userEvent.type(within(dialog).getByLabelText(/account password/i), "s3cret-pass");
    await userEvent.click(within(dialog).getByRole("button", { name: /^verify$/i }));

    expect(await screen.findByRole("button", { name: "panic 2" })).toBeInTheDocument();
    expect(fetch.mock.calls.map((c) => c[0])).toEqual([
      "/api/v1/vaults/panic-lock",
      "/api/v1/auth/step-up/password",
      "/api/v1/vaults/panic-lock",
    ]);
    expect(onStepUp).toHaveBeenCalledWith(123);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
