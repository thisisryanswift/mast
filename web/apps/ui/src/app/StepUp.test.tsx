import { describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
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
    <button type="button" onClick={async () => setMsg(String((await api.panicLock()).locked_vault_ids.length))}>panic {msg}</button>
  );
}

describe("StepUpProvider", () => {
  it("opens the inline step-up modal on step_up_required, verifies by password, and retries", async () => {
    const fetch = vi.fn(async (url: string) => {
      if (url === "/api/v1/auth/me") {
        return json(200, {
          user: { id: "u1", username: "alice", display_name: "Alice", email: null, role: "admin", created_at: 1 },
          passkeys: [],
          mfa: { totp_enabled: false, recovery_codes_remaining: 0, require_strong_auth: false },
          step_up_valid_until: null,
        });
      }
      if (url === "/api/v1/auth/step-up/password") {
        return json(200, { step_up_valid_until: 123 });
      }
      if (url === "/api/v1/vaults/panic-lock") {
        const calls = fetch.mock.calls.filter((c) => c[0] === "/api/v1/vaults/panic-lock").length;
        return calls === 1
          ? json(403, { error: { code: "step_up_required", message: "Step-up required" } })
          : json(200, { locked_vault_ids: ["a", "b"] });
      }
      return json(404, {});
    });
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
    await userEvent.type(await within(dialog).findByLabelText(/user password/i), "s3cret-pass");
    expect(within(dialog).queryByRole("button", { name: /verify with passkey/i })).not.toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: /^verify$/i }));

    expect(await screen.findByRole("button", { name: "panic 2" })).toBeInTheDocument();
    expect(fetch.mock.calls.map((c) => c[0])).toEqual([
      "/api/v1/vaults/panic-lock",
      "/api/v1/auth/me",
      "/api/v1/auth/step-up/password",
      "/api/v1/vaults/panic-lock",
    ]);
    expect(onStepUp).toHaveBeenCalledWith(123);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("defaults to TOTP and hides password step-up when 2FA is enabled", async () => {
    const fetch = vi.fn(async (url: string) => {
      if (url === "/api/v1/auth/me") {
        return json(200, {
          user: { id: "u1", username: "alice", display_name: "Alice", email: null, role: "admin", created_at: 1 },
          passkeys: [],
          mfa: { totp_enabled: true, recovery_codes_remaining: 10, require_strong_auth: false },
          step_up_valid_until: null,
        });
      }
      if (url === "/api/v1/auth/step-up/totp") {
        return json(200, { step_up_valid_until: 456 });
      }
      if (url === "/api/v1/vaults/panic-lock") {
        const calls = fetch.mock.calls.filter((c) => c[0] === "/api/v1/vaults/panic-lock").length;
        return calls === 1
          ? json(403, { error: { code: "step_up_required", message: "Step-up required" } })
          : json(200, { locked_vault_ids: ["a"] });
      }
      return json(404, {});
    });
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
    const codeInput = await within(dialog).findByLabelText(/authenticator code/i);
    expect(codeInput).toHaveAttribute("type", "text");
    expect(codeInput).toHaveAttribute("name", "totp");
    expect(codeInput).toHaveAttribute("autocomplete", "one-time-code");
    expect(codeInput).toHaveAttribute("inputmode", "numeric");
    expect(codeInput).toHaveAttribute("pattern", "[0-9]*");
    expect(within(dialog).queryByLabelText(/user password/i)).not.toBeInTheDocument();
    await userEvent.type(codeInput, "123456");
    await userEvent.click(within(dialog).getByRole("button", { name: /^verify$/i }));

    expect(await screen.findByRole("button", { name: "panic 1" })).toBeInTheDocument();
    expect(onStepUp).toHaveBeenCalledWith(456);
  });

  /** Starts two deletes that both wait for one step-up. */
  async function twoWaiting() {
    const fetch = vi.fn(async (url: string) =>
      url.includes("/services/")
        ? json(403, { error: { code: "step_up_required", message: "Step-up required" } })
        : json(404, {}),
    );
    const client = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });
    render(
      <ApiProvider client={client}>
        <StepUpProvider>page</StepUpProvider>
      </ApiProvider>,
    );
    const start = (id: string) => {
      const controller = new AbortController();
      const outcome = client.deleteService(id, controller.signal).catch((e: Error) => e.name);
      return { controller, outcome };
    };
    const writes = [start("one"), start("two")] as const;
    await screen.findByRole("dialog", { name: /confirm it’s you/i });
    const deletes = () => fetch.mock.calls.filter(([url]) => url.includes("/services/")).length;
    await waitFor(() => expect(deletes()).toBe(2));
    return { writes, deletes };
  }

  it("keeps asking while another request still waits for the step-up", async () => {
    const { writes } = await twoWaiting();
    await act(async () => writes[0].controller.abort());
    expect(await writes[0].outcome).toBe("AbortError");
    expect(screen.getByRole("dialog", { name: /confirm it’s you/i })).toBeInTheDocument();
  });

  it("closes the prompt and repeats nothing once every waiting request is aborted", async () => {
    const { writes, deletes } = await twoWaiting();
    await act(async () => {
      for (const w of writes) w.controller.abort();
    });
    expect(await Promise.all(writes.map((w) => w.outcome))).toEqual(["AbortError", "AbortError"]);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(deletes()).toBe(2);
  });

  it("tracks visualViewport resize and visibility return so dialogs stay above mobile keyboards", async () => {
    const listeners = new Map<string, Set<EventListener>>();
    const mockVv = {
      height: 812,
      offsetTop: 0,
      addEventListener: (type: string, fn: EventListener) => {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type)!.add(fn);
      },
      removeEventListener: (type: string, fn: EventListener) => {
        listeners.get(type)?.delete(fn);
      },
    };
    const orig = Object.getOwnPropertyDescriptor(window, "visualViewport");
    Object.defineProperty(window, "visualViewport", { value: mockVv, configurable: true });
    try {
      const fetch = vi.fn(async (url: string) =>
        url === "/api/v1/vaults/panic-lock"
          ? json(403, { error: { code: "step_up_required", message: "Step-up required" } })
          : json(200, {
              user: { id: "u1", username: "alice", display_name: "Alice", email: null, role: "admin", created_at: 1 },
              passkeys: [],
              mfa: { totp_enabled: true, recovery_codes_remaining: 5, require_strong_auth: false },
              step_up_valid_until: null,
            }),
      );
      const client = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });
      render(
        <ApiProvider client={client}>
          <StepUpProvider>
            <PanicButton />
          </StepUpProvider>
        </ApiProvider>,
      );
      await userEvent.click(screen.getByRole("button", { name: /panic/i }));
      const dialog = await screen.findByRole("dialog", { name: /confirm it’s you/i });
      const overlay = dialog.parentElement as HTMLElement;
      expect(overlay.style.height).toBe("812px");

      // Simulate soft keyboard opening + alt-tabbing away and returning with a panned visualViewport.
      await act(async () => {
        mockVv.height = 420;
        mockVv.offsetTop = 24;
        for (const fn of listeners.get("resize") ?? []) fn(new Event("resize"));
      });
      expect(overlay.style.height).toBe("420px");
      expect(overlay.style.top).toBe("24px");

      await act(async () => {
        mockVv.height = 400;
        mockVv.offsetTop = 0;
        document.dispatchEvent(new Event("visibilitychange"));
      });
      expect(overlay.style.height).toBe("400px");
      expect(overlay.style.top).toBe("0px");
    } finally {
      if (orig) Object.defineProperty(window, "visualViewport", orig);
      else Reflect.deleteProperty(window, "visualViewport");
    }
  });
});
