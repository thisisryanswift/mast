import { afterEach, describe, expect, it, vi } from "vitest";
import { act, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { approval, renderWithApi, stubApi } from "@/test/utils";
import { ApprovalCard } from "./ApprovalCard";
import type { DecideRequest } from "@/lib/types";

function decideStub(status: "approved" | "denied" = "approved", extra: object = {}) {
  return stubApi({
    decideApproval: async (id: string, b: DecideRequest) => ({
      approval: approval({ id, status: b.decision === "deny" ? "denied" : status }),
      ...extra,
    }),
  });
}

describe("ApprovalCard (mobile PWA)", () => {
  it("shows the requesting Agent, target, capability, exact args, truncated call hash and countdown", () => {
    renderWithApi(<ApprovalCard approval={approval()} />, decideStub());
    expect(screen.getByText("create_issue")).toBeInTheDocument();
    expect(screen.getByText("claude-laptop")).toBeInTheDocument();
    expect(screen.getByText("personal/github")).toBeInTheDocument();
    expect(screen.getByLabelText("Exact arguments")).toHaveTextContent("acme/widgets");
    expect(screen.getByText(/^aaaaaaaaaa…bbbbbb$/)).toBeInTheDocument();
    expect(screen.getByRole("timer")).toHaveTextContent(/0[45]:\d\d/);
    expect(screen.queryByLabelText(/vault master password/i)).not.toBeInTheDocument();
  });

  it("submits Approve Once without a password for an unlocked Vault", async () => {
    const api = decideStub();
    renderWithApi(<ApprovalCard approval={approval()} />, api);
    await userEvent.click(screen.getByRole("button", { name: /^approve once$/i }));
    expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "approve_once" });
    expect(await screen.findByText(/decision recorded: approved/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve once/i })).not.toBeInTheDocument();
  });

  it("submits an approve_lease with the selected TTL", async () => {
    const api = decideStub("approved", { lease_id: "01LEASEXYZ" });
    renderWithApi(<ApprovalCard approval={approval()} />, api);
    await userEvent.click(screen.getByRole("button", { name: /lease 1h/i }));
    expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "approve_lease", lease_ttl_seconds: 3600 });
  });

  it("locked Vault: requires the master password, then sends it for one-step Unlock & Approve", async () => {
    const api = decideStub("approved", { vault_unlocked: true });
    renderWithApi(<ApprovalCard approval={approval({ vault_locked: true })} />, api);

    expect(screen.getByText(/vault “personal” is locked/i)).toBeInTheDocument();
    const approveBtn = screen.getByRole("button", { name: /unlock & approve once/i });
    await userEvent.click(approveBtn);
    expect(api.decideApproval).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent(/master password/i);

    await userEvent.type(screen.getByLabelText(/vault master password/i), "hunter2-hunter2");
    await userEvent.click(approveBtn);
    expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", {
      decision: "approve_once",
      vault_master_password: "hunter2-hunter2",
    });
    expect(await screen.findByText(/vault unlocked/i)).toBeInTheDocument();
  });

  it("Deny never sends the vault password and does not require it", async () => {
    const api = decideStub();
    renderWithApi(<ApprovalCard approval={approval({ vault_locked: true })} />, api);
    await userEvent.type(screen.getByLabelText(/vault master password/i), "typed-but-unused");
    await userEvent.click(screen.getByRole("button", { name: /^deny$/i }));
    expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "deny" });
    expect(await screen.findByText(/decision recorded: denied/i)).toBeInTheDocument();
  });

  it("Promote to Allow submits promote_allow", async () => {
    const api = decideStub();
    renderWithApi(<ApprovalCard approval={approval()} />, api);
    await userEvent.click(screen.getByRole("button", { name: /promote to allow/i }));
    expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "promote_allow" });
  });

  it("hides decision actions for expired or already-decided requests", () => {
    renderWithApi(<ApprovalCard approval={approval({ expires_at: Date.now() - 1000 })} />, decideStub());
    expect(screen.getByText("expired")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve/i })).not.toBeInTheDocument();
  });

  describe("live hold countdown", () => {
    afterEach(() => vi.useRealTimers());

    it("shows a 1-second live 'Agent waiting live' countdown while hold_until is in the future", () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
      const now = Date.now();
      renderWithApi(
        <ApprovalCard approval={approval({ hold_until: now + 48_000, expires_at: now + 300_000, created_at: now })} />,
        decideStub(),
      );
      expect(screen.getByLabelText("Agent hold status")).toHaveTextContent("Agent waiting live · 48s");

      act(() => vi.advanceTimersByTime(1_000));
      expect(screen.getByLabelText("Agent hold status")).toHaveTextContent("Agent waiting live · 47s");

      act(() => vi.advanceTimersByTime(47_000));
      expect(screen.getByLabelText("Agent hold status")).toHaveTextContent("Ticket mode · agent will retry");
    });

    it("shows ticket mode when hold_until is absent", () => {
      renderWithApi(<ApprovalCard approval={approval({ hold_until: null })} />, decideStub());
      expect(screen.getByLabelText("Agent hold status")).toHaveTextContent("Ticket mode · agent will retry");
    });
  });

  it("Shared Vault: labels the unlock password as master or account password", () => {
    renderWithApi(<ApprovalCard approval={approval({ vault_locked: true })} sharedVault />, decideStub());
    expect(screen.getByLabelText("Vault master password or your account password")).toBeInTheDocument();
  });

  it("Vault locked by hand: has to be unlocked before approving, without a password", async () => {
    const api = stubApi({
      unlockVault: async () => ({ vault: {} }),
      decideApproval: async () => ({ approval: approval({ status: "approved" }) }),
    });
    renderWithApi(<ApprovalCard approval={approval({ vault_locked: true, vault_lock_policy: "auto_unlock" })} />, api);
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument();
    const approve = screen.getByRole("button", { name: /^approve once$/i });
    expect(approve).toBeDisabled();
    expect(screen.getByRole("button", { name: "Deny" })).toBeEnabled();
    await userEvent.click(screen.getByRole("button", { name: "Unlock Vault" }));
    expect(api.unlockVault).toHaveBeenCalledWith("01VAULT");
    await userEvent.click(approve);
    expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "approve_once" });
  });
});
