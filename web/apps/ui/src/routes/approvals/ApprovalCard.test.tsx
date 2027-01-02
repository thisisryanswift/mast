import { afterEach, describe, expect, it, vi } from "vitest";
import { act, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { approval, renderWithApi, stubApi } from "@/test/utils";
import * as webauthn from "@/lib/webauthn";
import { ApprovalCard } from "./ApprovalCard";
import type { DecideRequest } from "@/lib/types";

function decideStub(status: "approved" | "denied" = "approved", extra: object = {}) {
  return stubApi({
    decideApproval: async (id: string, b: DecideRequest) => ({
      approval: approval({
        id,
        status: b.decision === "deny" ? "denied" : status,
        decision_scope:
          b.decision === "approve_once"
            ? "once"
            : b.decision === "approve_lease"
              ? "lease"
              : b.decision === "promote_allow"
                ? "promote_allow"
                : null,
      }),
      lease_id: b.decision === "approve_once" ? "01SINGLEUSE" : undefined,
      ...extra,
    }),
  });
}

describe("ApprovalCard (editorial warrant)", () => {
  it("shows Agent, Service, capability, exact args, expandable SHA-512 call hash, and human countdown", async () => {
    const req = approval();
    renderWithApi(<ApprovalCard approval={req} />, decideStub());
    expect(screen.getByRole("heading", { level: 2, name: "create_issue" })).toBeInTheDocument();
    expect(screen.getByText("claude-laptop")).toBeInTheDocument();
    expect(screen.getByText("personal/github")).toBeInTheDocument();
    expect(screen.getByLabelText("Exact arguments")).toHaveTextContent("acme/widgets");
    expect(screen.getByRole("timer")).toHaveTextContent(/Expires in (5m 00s|4m \d\ds)/);
    expect(screen.queryByLabelText(/vault master password/i)).not.toBeInTheDocument();

    const hashToggle = screen.getByRole("button", { name: "Call hash (SHA-512)" });
    expect(hashToggle).toHaveTextContent("aaaaaaaa…bbbb");
    expect(hashToggle).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(hashToggle);
    expect(hashToggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText(req.call_hash_hex)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy hash" })).toBeInTheDocument();
  });

  it("submits Approve Once without a password for an unlocked Vault, reporting Approved once even when a single-use lease_id is returned", async () => {
    const api = decideStub();
    renderWithApi(<ApprovalCard approval={approval()} />, api);
    await userEvent.click(screen.getByRole("button", { name: /^approve once$/i }));
    expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "approve_once" });
    expect(await screen.findByText("Approved once")).toBeInTheDocument();
    expect(screen.queryByText(/timed lease/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /manage grant \/ revoke/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve once/i })).not.toBeInTheDocument();
  });

  it("submits an approve_lease with the selected TTL and links to policy management", async () => {
    const api = decideStub("approved", { lease_id: "01LEASEXYZ" });
    renderWithApi(<ApprovalCard approval={approval()} />, api);
    await userEvent.click(screen.getByRole("button", { name: /lease 1h/i }));
    expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "approve_lease", lease_ttl_seconds: 3600 });
    expect(await screen.findByText("Approved with 1h Lease")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /manage grant \/ revoke/i })).toHaveAttribute(
      "href",
      "/grants?agent_id=01AGENT&service_id=01SVC",
    );
  });

  it("locked Vault: requires the master password and submits Unlock & Approve Once on Enter", async () => {
    const api = decideStub("approved", { vault_unlocked: true });
    renderWithApi(<ApprovalCard approval={approval({ vault_locked: true })} />, api);

    expect(screen.getByText(/vault “personal” is locked/i)).toBeInTheDocument();
    const approveBtn = screen.getByRole("button", { name: /unlock & approve once/i });
    await userEvent.click(approveBtn);
    expect(api.decideApproval).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent(/master password/i);

    const pwd = screen.getByLabelText(/vault master password/i);
    await userEvent.type(pwd, "hunter2-hunter2{Enter}");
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
    expect(await screen.findByRole("alert")).toHaveTextContent("Denied");
  });

  it("Promote to Allow requires confirmation dialog before submitting promote_allow", async () => {
    const api = decideStub();
    renderWithApi(<ApprovalCard approval={approval()} />, api);
    await userEvent.click(screen.getByRole("button", { name: /promote to allow/i }));
    expect(api.decideApproval).not.toHaveBeenCalled();

    const dialog = screen.getByRole("dialog", { name: "Promote to Allow?" });
    expect(dialog).toHaveTextContent(/permanently changes the Policy Rule/i);
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(api.decideApproval).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: /promote to allow/i }));
    const reopened = screen.getByRole("dialog", { name: "Promote to Allow?" });
    await userEvent.click(within(reopened).getByRole("button", { name: "Approve & Promote" }));
    expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "promote_allow" });
    expect(await screen.findByText("Approved and promoted to Allow")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /manage grant \/ revoke/i })).toBeInTheDocument();
  });

  it("hides decision actions for expired or already-decided requests", () => {
    renderWithApi(<ApprovalCard approval={approval({ expires_at: Date.now() - 1000 })} />, decideStub());
    expect(screen.getByText("Expired")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve/i })).not.toBeInTheDocument();
  });

  it("displays labeled Agent token badge, falls back to prefix when unlabeled, and omits badge when unattributed", () => {
    const { unmount: unmountLabeled } = renderWithApi(
      <ApprovalCard
        approval={approval({
          agent_token_id: "01TOK1",
          agent_token_prefix: "aaaaaaaaaaaa",
          agent_token_label: "codex\u202e",
        })}
      />,
      decideStub(),
    );
    const labeledBadge = screen.getByText("codex[U+202E RLO]");
    expect(labeledBadge).toHaveAttribute("title", "Agent token · codex[U+202E RLO] · aaaaaaaaaaaa… · (01TOK1)");
    unmountLabeled();

    const { unmount: unmountPrefix } = renderWithApi(
      <ApprovalCard
        approval={approval({
          agent_token_id: "01TOK2",
          agent_token_prefix: "bbbbbbbbbbbb",
          agent_token_label: null,
        })}
      />,
      decideStub(),
    );
    expect(screen.getByText("bbbbbbbbbbbb…")).toHaveAttribute(
      "title",
      "Agent token · bbbbbbbbbbbb… · (01TOK2)",
    );
    unmountPrefix();

    renderWithApi(
      <ApprovalCard
        approval={approval({
          agent_token_id: null,
          agent_token_prefix: null,
          agent_token_label: null,
        })}
      />,
      decideStub(),
    );
    expect(screen.queryByTitle(/^Agent token ·/)).not.toBeInTheDocument();
  });

  describe("live hold countdown", () => {
    afterEach(() => vi.useRealTimers());

    it("shows human-readable live wait countdown, flags urgency <= 15s, and transitions cleanly to waiting for retry", () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
      const now = Date.now();
      renderWithApi(
        <ApprovalCard approval={approval({ hold_until: now + 48_000, expires_at: now + 300_000, created_at: now })} />,
        decideStub(),
      );
      const status = () => screen.getByLabelText("Agent hold status");
      expect(status()).toHaveTextContent("Live wait · 48s");
      expect(status().className).toContain("text-allow-ink");

      act(() => vi.advanceTimersByTime(1_000));
      expect(status()).toHaveTextContent("Live wait · 47s");

      act(() => vi.advanceTimersByTime(35_000));
      expect(status()).toHaveTextContent("Live wait · 12s");
      expect(status().className).toContain("text-ask-ink");

      act(() => vi.advanceTimersByTime(12_000));
      expect(status()).toHaveTextContent("Waiting for retry · approve before expiry");
    });

    it("shows waiting for retry when hold_until is absent", () => {
      renderWithApi(<ApprovalCard approval={approval({ hold_until: null })} />, decideStub());
      expect(screen.getByLabelText("Agent hold status")).toHaveTextContent("Waiting for retry · approve before expiry");
    });
  });

  it("Shared Vault: labels the unlock password as master or User password", () => {
    renderWithApi(<ApprovalCard approval={approval({ vault_locked: true })} sharedVault />, decideStub());
    expect(screen.getByLabelText("Vault master password or your User password")).toBeInTheDocument();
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

  describe("mobile single-row decision bar (3B)", () => {
    afterEach(() => vi.unstubAllGlobals());

    function stubMobileViewport() {
      vi.stubGlobal("matchMedia", (query: string) => ({
        matches: query === "(max-width: 767px)",
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }));
    }

    it("renders Deny, More, and Approve Once in order, opens Leases and Promote from More, and closes on Escape", async () => {
      stubMobileViewport();
      const api = decideStub("approved", { lease_id: "01LEASE" });
      renderWithApi(<ApprovalCard approval={approval()} />, api);

      const deny = screen.getByRole("button", { name: /^deny$/i });
      const more = screen.getByRole("button", { name: /^more$/i });
      const approve = screen.getByRole("button", { name: /^approve once$/i });
      expect(deny.compareDocumentPosition(more) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(more.compareDocumentPosition(approve) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      // Button row must not carry z-50 when More is closed, or it paints over the z-30 mobile bottom nav.
      expect(deny.parentElement!.className).not.toContain("z-50");
      expect(screen.queryByRole("menuitem", { name: /lease 15m/i })).not.toBeInTheDocument();

      await userEvent.click(more);
      expect(deny.parentElement!.className).toContain("z-50");
      const menu = screen.getByRole("menu", { name: "More approval options" });
      const lease15 = within(menu).getByRole("menuitem", { name: /lease 15m/i });
      expect(document.activeElement).toBe(lease15);

      await userEvent.keyboard("{Escape}");
      expect(screen.queryByRole("menu")).not.toBeInTheDocument();
      expect(document.activeElement).toBe(more);

      await userEvent.click(more);
      await userEvent.click(screen.getByRole("menuitem", { name: /promote to allow/i }));
      expect(screen.queryByRole("menu")).not.toBeInTheDocument();
      const dialog = screen.getByRole("dialog", { name: "Promote to Allow?" });
      await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));

      await userEvent.click(more);
      await userEvent.click(screen.getByRole("menuitem", { name: /lease 15m/i }));
      expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", {
        decision: "approve_lease",
        lease_ttl_seconds: 900,
      });
    });

    it("omits Lease, Promote, and mobile More controls when approval_mode is once or once_passkey", () => {
      for (const mode of ["once", "once_passkey"] as const) {
        const { unmount } = renderWithApi(
          <ApprovalCard approval={approval({ approval_mode: mode })} />,
          decideStub(),
        );
        expect(screen.queryByRole("button", { name: /lease/i })).not.toBeInTheDocument();
        expect(screen.queryByRole("button", { name: /promote/i })).not.toBeInTheDocument();
        expect(screen.queryByRole("button", { name: /^more$/i })).not.toBeInTheDocument();
        unmount();
      }
      stubMobileViewport();
      for (const mode of ["once", "once_passkey"] as const) {
        const { unmount } = renderWithApi(
          <ApprovalCard approval={approval({ approval_mode: mode })} />,
          decideStub(),
        );
        expect(screen.queryByRole("button", { name: /^more$/i })).not.toBeInTheDocument();
        expect(screen.getByRole("button", { name: /^deny$/i })).toBeEnabled();
        unmount();
      }
    });
  });

  describe("approval_mode: once and once_passkey", () => {
    afterEach(() => vi.restoreAllMocks());

    it("displays Once only badge and approves once without Lease/Promote options", async () => {
      const api = decideStub();
      renderWithApi(<ApprovalCard approval={approval({ approval_mode: "once" })} />, api);
      expect(screen.getByText("Once only")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /lease/i })).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /promote/i })).not.toBeInTheDocument();

      await userEvent.click(screen.getByRole("button", { name: /^approve once$/i }));
      expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "approve_once" });
      expect(await screen.findByText("Approved once")).toBeInTheDocument();
    });

    it("completes the two-step WebAuthn Passkey proof ceremony for once_passkey (including Unlock & Approve) and keeps Deny step-up-free", async () => {
      const fakeAssertion = {
        id: "cred-1",
        rawId: "cred-1",
        type: "public-key",
        response: {
          clientDataJSON: "Y2xpZW50",
          authenticatorData: "YXV0aA",
          signature: "c2ln",
          userHandle: null,
        },
        clientExtensionResults: {},
      };
      const assertionSpy = vi.spyOn(webauthn, "getPasskeyAssertion").mockResolvedValue(fakeAssertion);

      const api = stubApi({
        passkeyApproveStart: async () => ({
          challenge_id: "01CHALLENGE",
          publicKey: { challenge: "det-ch", userVerification: "required" },
          proof_challenge: {
            v: 1,
            domain: "mast.approval-proof.v1",
            aud: "https://mcp.example.com",
            approval_id: "01APPROVAL",
            expires_at: Date.now() + 60_000,
            capability: "create_issue",
            call_hash: "a".repeat(64) + "b".repeat(64),
          },
        }),
        passkeyApproveFinish: async (id: string, body: { challenge_id: string; vault_master_password?: string }) => ({
          approval: approval({ id, approval_mode: "once_passkey", status: "approved", decision_scope: "once" }),
          lease_id: "01PROOFLEASE",
          vault_unlocked: Boolean(body.vault_master_password),
        }),
        decideApproval: async (id: string) => ({
          approval: approval({ id, approval_mode: "once_passkey", status: "denied" }),
        }),
      });

      const { unmount } = renderWithApi(
        <ApprovalCard approval={approval({ approval_mode: "once_passkey", vault_locked: true })} />,
        api,
      );
      expect(screen.getByText("Passkey proof required")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /lease/i })).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /promote/i })).not.toBeInTheDocument();

      await userEvent.type(screen.getByLabelText(/vault master password/i), "vault-pass-123");
      await userEvent.click(screen.getByRole("button", { name: /unlock & approve with passkey/i }));

      expect(api.passkeyApproveStart).toHaveBeenCalledWith("01APPROVAL");
      expect(assertionSpy).toHaveBeenCalledWith({ challenge: "det-ch", userVerification: "required" });
      expect(api.passkeyApproveFinish).toHaveBeenCalledWith("01APPROVAL", {
        challenge_id: "01CHALLENGE",
        credential: fakeAssertion,
        vault_master_password: "vault-pass-123",
      });
      expect(api.decideApproval).not.toHaveBeenCalled();
      expect(await screen.findByText("Approved once")).toBeInTheDocument();
      expect(screen.getByText(/vault unlocked/i)).toBeInTheDocument();
      unmount();

      // Cancelling the browser WebAuthn prompt returns quietly without firing a destructive error banner,
      // and Deny works without invoking WebAuthn at all.
      assertionSpy.mockRejectedValueOnce(new webauthn.PasskeyCancelledError());
      renderWithApi(<ApprovalCard approval={approval({ approval_mode: "once_passkey" })} />, api);
      await userEvent.click(screen.getByRole("button", { name: /approve with passkey/i }));
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();

      await userEvent.click(screen.getByRole("button", { name: /^deny$/i }));
      expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "deny" });
      expect(await screen.findByRole("alert")).toHaveTextContent("Denied");
    });
  });
});
