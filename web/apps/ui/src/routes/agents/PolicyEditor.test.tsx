import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { service } from "@/test/utils";
import { PolicyEditor } from "./PolicyEditor";
import type { GrantDto } from "@/lib/types";

const grant: GrantDto = {
  id: "g1",
  agent_id: "a1",
  agent_slug: "claude",
  service_id: "01SVC",
  service_slug: "github",
  vault_slug: "personal",
  unknown_tool_action: "ask",
  max_pending_approvals: 3,
  deny_cooldown_seconds: 60,
  revoked_at: null,
  rules: [{ id: "r1", capability: "delete_repo", effect: "deny", constraints: {}, priority: 0 }],
  created_at: 0,
};

describe("PolicyEditor", () => {
  it("shows existing effects as pressed toggles and saves the updated 3-state rules", async () => {
    const onSave = vi.fn();
    render(<PolicyEditor service={service()} grant={grant} onSave={onSave} />);

    const del = screen.getByRole("group", { name: "Effect for delete_repo" });
    expect(within(del).getByRole("button", { name: "deny" })).toHaveAttribute("aria-pressed", "true");

    const list = screen.getByRole("group", { name: "Effect for list_repos" });
    expect(within(list).getAllByRole("button").every((b) => b.getAttribute("aria-pressed") === "false")).toBe(true);
    await userEvent.click(within(list).getByRole("button", { name: "allow" }));
    expect(within(list).getByRole("button", { name: "allow" })).toHaveAttribute("aria-pressed", "true");

    const create = screen.getByRole("group", { name: "Effect for create_issue" });
    await userEvent.click(within(create).getByRole("button", { name: "ask" }));
    await userEvent.click(within(create).getByRole("button", { name: "ask" })); // toggle off → inherit

    await userEvent.type(screen.getByLabelText("Custom capability glob"), "admin_*");
    await userEvent.click(screen.getByRole("button", { name: /add glob/i }));
    await userEvent.click(within(screen.getByRole("group", { name: "Effect for admin_*" })).getByRole("button", { name: "deny" }));

    await userEvent.click(screen.getByRole("button", { name: /save policy/i }));
    expect(onSave).toHaveBeenCalledWith(
      { unknown_tool_action: "ask", max_pending_approvals: 3, deny_cooldown_seconds: 60 },
      [
        { capability: "list_repos", effect: "allow" },
        { capability: "delete_repo", effect: "deny" },
        { capability: "admin_*", effect: "deny" },
      ],
    );
  });

  it("blocks saving when constraint JSON is invalid", async () => {
    const onSave = vi.fn();
    render(<PolicyEditor service={service()} grant={null} onSave={onSave} />);
    await userEvent.click(within(screen.getByRole("group", { name: "Effect for list_repos" })).getByRole("button", { name: "allow" }));
    await userEvent.click(screen.getByRole("button", { name: "Constraints for list_repos" }));
    await userEvent.type(screen.getByLabelText("Constraints JSON for list_repos"), "not json");
    await userEvent.click(screen.getByRole("button", { name: /create grant/i }));
    expect(onSave).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent(/not valid JSON/);
  });
});
