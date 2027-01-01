import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { renderWithApi, stubApi } from "@/test/utils";
import type { CreateChannelRequest, NotificationChannelDto, PatchChannelRequest } from "@/lib/types";
import { ChannelsPanel } from "./ChannelsPanel";

const channel = (over: Partial<NotificationChannelDto> = {}): NotificationChannelDto => ({
  id: "01CH",
  kind: "ntfy",
  display_name: "Phone",
  target_preview: "ntfy.example.com/…",
  enabled: true,
  created_at: 1_700_000_000_000,
  ...over,
});

const OPT_IN = "Enable one-tap notification actions (Approve Once / Deny)";

/** Echoes the created channel the way the server does. */
const createChannel = async (b: CreateChannelRequest) => ({
  channel: channel({ id: "01NEW", kind: b.kind, display_name: b.display_name, allow_quick_actions: b.config.allow_quick_actions === true }),
});

async function openForm() {
  await userEvent.click(await screen.findByRole("button", { name: "Add channel" }));
  return within(screen.getByRole("dialog", { name: "Add Notification Channel" }));
}

describe("ChannelsPanel", () => {
  it("shows why a test failed next to the failed badge", async () => {
    const api = stubApi({
      listChannels: async () => ({ channels: [channel()] }),
      testChannel: async () => ({ delivered: false, detail: "HTTP 403" }),
    });
    renderWithApi(<ChannelsPanel />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Test" }));
    const result = await screen.findByRole("status");
    expect(result).toHaveTextContent("Failed");
    expect(within(result).getByText("HTTP 403")).toBeVisible();
  });

  it("shows the error when the test request itself fails", async () => {
    const api = stubApi({
      listChannels: async () => ({ channels: [channel()] }),
      testChannel: async () => Promise.reject(new Error("connection refused")),
    });
    renderWithApi(<ChannelsPanel />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Test" }));
    expect(await screen.findByText("connection refused")).toBeVisible();
  });

  it("badges only channels with quick actions enabled", async () => {
    const api = stubApi({
      listChannels: async () => ({
        channels: [channel({ allow_quick_actions: true }), channel({ id: "02CH", display_name: "Tablet", allow_quick_actions: false })],
      }),
    });
    renderWithApi(<ChannelsPanel />, api);
    const [phone, tablet] = await screen.findAllByRole("listitem");
    expect(within(phone!).getByText("Quick actions")).toBeVisible();
    expect(within(tablet!).queryByText("Quick actions")).not.toBeInTheDocument();
  });

  it.each([
    [false, "leaves quick actions off by default"],
    [true, "sends the quick-actions opt-in and badges the new channel"],
  ])("ntfy, opted in: %s — %s", async (optIn) => {
    const api = stubApi({ listChannels: async () => ({ channels: [] }), createChannel });
    renderWithApi(<ChannelsPanel />, api);
    const form = await openForm();
    await userEvent.type(form.getByLabelText("Server URL"), "https://ntfy.example.com");
    await userEvent.type(form.getByLabelText("Topic"), "approvals");
    const box = form.getByRole("checkbox", { name: OPT_IN });
    expect(box).not.toBeChecked();
    expect(box).toHaveAccessibleDescription(/Requires HTTPS and a private, access-controlled ntfy topic/);
    if (optIn) await userEvent.click(box);
    await userEvent.click(form.getByRole("button", { name: "Add channel" }));

    await screen.findByRole("listitem");
    expect(api.createChannel).toHaveBeenCalledWith({
      kind: "ntfy",
      display_name: "ntfy",
      config: { server_url: "https://ntfy.example.com", topic: "approvals", allow_quick_actions: optIn },
      enabled: true,
    });
    expect(screen.queryAllByText("Quick actions")).toHaveLength(optIn ? 1 : 0);
  });

  it("offers quick actions for ntfy only", async () => {
    const api = stubApi({ listChannels: async () => ({ channels: [] }), createChannel });
    renderWithApi(<ChannelsPanel />, api);
    const form = await openForm();
    await userEvent.click(form.getByRole("checkbox", { name: OPT_IN }));
    await userEvent.selectOptions(form.getByLabelText("Kind"), "slack");
    expect(form.queryByRole("checkbox")).not.toBeInTheDocument();
    await userEvent.type(form.getByLabelText("Incoming webhook URL"), "https://hooks.example.com/x");
    await userEvent.click(form.getByRole("button", { name: "Add channel" }));
    await screen.findByRole("listitem");
    expect(api.createChannel).toHaveBeenCalledWith(expect.objectContaining({ config: { webhook_url: "https://hooks.example.com/x" } }));
  });

  it("confirms deletion in a dialog and warns when deleting the last enabled channel", async () => {
    const api = stubApi({
      listChannels: async () => ({ channels: [channel()] }),
      deleteChannel: async () => ({}),
    });
    renderWithApi(<ChannelsPanel />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Delete Phone" }));
    expect(api.deleteChannel).not.toHaveBeenCalled();
    const dialog = screen.getByRole("dialog", { name: "Delete channel “Phone”?" });
    expect(dialog).toHaveTextContent(/last enabled Notification Channel/i);
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete channel" }));
    expect(api.deleteChannel).toHaveBeenCalledWith("01CH");
    expect(await screen.findByText("No channels configured")).toBeInTheDocument();
  });

  it("clears entered secrets and config fields when switching channel kind", async () => {
    const api = stubApi({ listChannels: async () => ({ channels: [] }), createChannel });
    renderWithApi(<ChannelsPanel />, api);
    const form = await openForm();
    await userEvent.selectOptions(form.getByLabelText("Kind"), "matrix");
    await userEvent.type(form.getByLabelText("Access token"), "syt_secret_matrix_token");
    await userEvent.selectOptions(form.getByLabelText("Kind"), "slack");
    await userEvent.type(form.getByLabelText("Incoming webhook URL"), "https://hooks.example.com/y");
    await userEvent.click(form.getByRole("button", { name: "Add channel" }));
    await screen.findByRole("listitem");
    expect(api.createChannel).toHaveBeenCalledWith({
      kind: "slack",
      display_name: "slack",
      config: { webhook_url: "https://hooks.example.com/y" },
      enabled: true,
    });
  });

  it("edits an existing channel in place, sending only changed fields and preserving stored secrets", async () => {
    const existing = channel({
      display_name: "Phone",
      enabled: true,
      allow_quick_actions: false,
      has_secret: true,
      config: { server_url: "https://ntfy.example.com" },
    });
    const api = stubApi({
      listChannels: async () => ({ channels: [existing] }),
      patchChannel: async (_id: string, patch: PatchChannelRequest) => ({
        channel: {
          ...existing,
          display_name: patch.display_name ?? existing.display_name,
          enabled: patch.enabled ?? existing.enabled,
          allow_quick_actions:
            typeof patch.config?.allow_quick_actions === "boolean"
              ? patch.config.allow_quick_actions
              : existing.allow_quick_actions,
          target_preview: "ntfy https://ntfy.example.com/new…",
          config: { server_url: "https://ntfy.example.com" },
        },
      }),
    });
    renderWithApi(<ChannelsPanel />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Phone" }));
    const dialog = within(screen.getByRole("dialog", { name: "Edit ntfy channel" }));
    const nameInput = dialog.getByLabelText("Display name");
    await userEvent.clear(nameInput);
    await userEvent.type(nameInput, "Work Phone");
    const topicInput = dialog.getByLabelText("Topic");
    expect(topicInput).toHaveValue("");
    expect(topicInput).toHaveAttribute("placeholder", "Leave blank to keep current");
    await userEvent.type(topicInput, "new-topic");
    await userEvent.click(dialog.getByRole("checkbox", { name: OPT_IN }));
    await userEvent.click(dialog.getByRole("checkbox", { name: "Channel enabled" }));
    await userEvent.click(dialog.getByRole("button", { name: "Save changes" }));

    expect(api.patchChannel).toHaveBeenCalledWith(
      "01CH",
      {
        display_name: "Work Phone",
        enabled: false,
        config: { topic: "new-topic", allow_quick_actions: true },
      },
      expect.any(AbortSignal),
    );
    const item = await screen.findByRole("listitem");
    expect(item).toHaveTextContent("Work Phone");
    expect(within(item).getByText("Disabled")).toBeVisible();
    expect(within(item).getByText("Quick actions")).toBeVisible();
  });

  it("keeps a hidden ntfy server and topic when changing quick actions", async () => {
    const existing = channel({ config: {} });
    const api = stubApi({
      listChannels: async () => ({ channels: [existing] }),
      patchChannel: async () => ({ channel: { ...existing, allow_quick_actions: true } }),
    });
    renderWithApi(<ChannelsPanel />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Phone" }));
    const dialog = within(screen.getByRole("dialog"));
    expect(dialog.getByText(existing.target_preview)).toBeVisible();
    expect(dialog.getByLabelText("Server URL")).toHaveAttribute("placeholder", "Leave blank to keep current");
    await userEvent.click(dialog.getByRole("checkbox", { name: OPT_IN }));
    await userEvent.click(dialog.getByRole("button", { name: "Save changes" }));
    expect(api.patchChannel).toHaveBeenCalledWith(
      existing.id, { config: { allow_quick_actions: true } }, expect.any(AbortSignal),
    );
  });

  it("removes a Matrix access token without replacing a hidden homeserver URL", async () => {
    const existing = channel({
      kind: "matrix",
      target_preview: "matrix.example.org/…",
      has_secret: true,
      config: { room_id: "!room:example.org" },
    });
    const api = stubApi({
      listChannels: async () => ({ channels: [existing] }),
      patchChannel: async () => ({ channel: { ...existing, has_secret: false } }),
    });
    renderWithApi(<ChannelsPanel />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Phone" }));
    const dialog = within(screen.getByRole("dialog"));
    expect(dialog.getByLabelText("Room ID")).toHaveValue("!room:example.org");
    expect(dialog.getByLabelText("Homeserver URL")).toHaveAttribute("placeholder", "Leave blank to keep current");
    await userEvent.click(dialog.getByRole("checkbox", { name: "Remove saved access token" }));
    await userEvent.click(dialog.getByRole("button", { name: "Save changes" }));
    expect(api.patchChannel).toHaveBeenCalledWith(
      existing.id, { config: { clear_secret: true } }, expect.any(AbortSignal),
    );
  });

  it.each(["", "https://matrix.example.org/new"])("edits a custom Matrix channel with replacement URL '%s'", async (url) => {
    const existing = channel({ kind: "matrix", target_preview: "matrix.example.org/…", config: {} });
    const api = stubApi({
      listChannels: async () => ({ channels: [existing] }),
      patchChannel: async () => ({ channel: { ...existing, enabled: false } }),
    });
    renderWithApi(<ChannelsPanel />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Phone" }));
    const dialog = within(screen.getByRole("dialog"));
    const input = dialog.getByLabelText("Webhook URL");
    expect(input).toHaveAttribute("placeholder", "Leave blank to keep current");
    if (url) await userEvent.type(input, url);
    await userEvent.click(dialog.getByRole("checkbox", { name: "Channel enabled" }));
    await userEvent.click(dialog.getByRole("button", { name: "Save changes" }));
    expect(api.patchChannel).toHaveBeenCalledWith(
      existing.id,
      url ? { enabled: false, config: { webhook_url: url } } : { enabled: false },
      expect.any(AbortSignal),
    );
  });

  it("supports clearing an optional stored secret when editing", async () => {
    const existing = channel({
      kind: "webhook",
      display_name: "Ops Hook",
      target_preview: "webhook https://hooks.example.com/… (signed)",
      has_secret: true,
      config: {},
    });
    const api = stubApi({
      listChannels: async () => ({ channels: [existing] }),
      patchChannel: async () => ({
        channel: { ...existing, has_secret: false, target_preview: "webhook https://hooks.example.com/…" },
      }),
    });
    renderWithApi(<ChannelsPanel />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Ops Hook" }));
    const dialog = within(screen.getByRole("dialog", { name: "Edit Webhook channel" }));
    await userEvent.click(dialog.getByRole("checkbox", { name: "Remove saved HMAC signing secret" }));
    await userEvent.click(dialog.getByRole("button", { name: "Save changes" }));

    expect(api.patchChannel).toHaveBeenCalledWith(
      "01CH",
      { config: { clear_secret: true } },
      expect.any(AbortSignal),
    );
  });
});
