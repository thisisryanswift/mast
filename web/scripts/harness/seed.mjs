// Named demo data sets. Every name is synthetic, and hosts are reserved example domains.
// Each profile starts from `v1-demo` and adds what its pages need.
import { startDemoUpstream } from "./runtime.mjs";

export const ADMIN = { username: "captain", password: "captain-demo-password" };
const MEMBER = { username: "navigator", password: "navigator-demo-password" };
const DAY_MS = 86_400_000;

const PROFILES = {
  "v1-demo": async () => {},
  users: seedUsers,
  audit: seedAudit,
  "account-enrolled": async () => {},
};
export const SEED_NAMES = Object.keys(PROFILES);

/** Fills a fresh server. Returns the Admin User's session and the IDs pages are opened with. */
export async function seed(runtime, origin, profile) {
  const upstream = await startDemoUpstream(runtime);
  const admin = new ApiClient(origin);
  const world = await seedDemo(admin, upstream);
  await PROFILES[profile](admin, world);
  return { admin, pendingApprovalId: world.pendingApprovalId };
}

/** Changes what the browser sees where the real state needs hardware, such as a Passkey. */
export async function mockBrowser(context, profile) {
  if (profile !== "account-enrolled") return;
  await context.route("**/api/v1/auth/me", async (route) => {
    const response = await route.fetch();
    if (!response.ok()) return route.fulfill({ response });
    const me = await response.json();
    const now = Date.now();
    const passkey = (id, label, usedDaysAgo) => ({
      id: `01DEM0PASSKEY${String(id).padStart(13, "0")}`,
      label,
      cose_alg: -7,
      last_used_at: usedDaysAgo === null ? null : now - usedDaysAgo * DAY_MS,
      created_at: now - 90 * DAY_MS,
    });
    return route.fulfill({
      response,
      json: {
        ...me,
        mfa: { totp_enabled: true, recovery_codes_remaining: 8, require_strong_auth: true },
        passkeys: [
          passkey(1, "Workstation platform authenticator", 0),
          // 64 bytes, the longest label the server accepts, and nowhere to break it.
          passkey(2, "BackupHardwareSecurityKeyStoredInTheShipsSafeBelowTheMainDeck-02", 12),
          passkey(3, "Spare key", null),
        ],
      },
    });
  });
}

/** Management API client holding one User's session cookie. */
class ApiClient {
  #origin;
  cookie;

  constructor(origin) {
    this.#origin = origin;
  }

  /** A client for the same server without a session. */
  signedOut = () => new ApiClient(this.#origin);

  async request(method, path, body) {
    const response = await fetch(`${this.#origin}/api/v1${path}`, {
      method,
      headers: {
        "Content-Type": "application/json",
        "X-MAST-CSRF": "1",
        ...(this.cookie && { Cookie: `mast_session=${this.cookie}` }),
      },
      body: body && JSON.stringify(body),
    });
    const session = response.headers.getSetCookie().find((cookie) => cookie.startsWith("mast_session="));
    if (session) this.cookie = session.split(";")[0].slice("mast_session=".length);
    const text = await response.text();
    const reply = text ? JSON.parse(text) : null;
    // The server's message never holds secrets; the request body may, so it is not quoted.
    if (!response.ok) throw new Error(`${method} ${path}: ${response.status} ${reply?.error?.message ?? ""}`);
    return reply;
  }

  get = (path) => this.request("GET", path);
  post = (path, body = {}) => this.request("POST", path, body);
  patch = (path, body) => this.request("PATCH", path, body);

  /** Step-up lasts minutes, so pages that need it ask again right before they open. */
  stepUp = () => this.post("/auth/step-up/password", { password: ADMIN.password });

  /** Calls one MCP tool as an Agent. Refusals are part of the demo, so only a 5xx is an error. */
  async callTool(path, token, name, args = {}) {
    const response = await fetch(`${this.#origin}${path}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    });
    await response.body?.cancel();
    if (response.status >= 500) throw new Error(`MCP call of ${name}: ${response.status}`);
  }

  /** Registers an MCP application that asks for an Agent token, and returns its consent page. */
  async consentUrl() {
    const redirectUri = "http://127.0.0.1/callback";
    const response = await fetch(`${this.#origin}/oauth2/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "Desktop MCP Client", redirect_uris: [redirectUri] }),
    });
    if (!response.ok) throw new Error(`POST /oauth2/register: ${response.status}`);
    const query = new URLSearchParams({
      response_type: "code",
      client_id: (await response.json()).client_id,
      redirect_uri: redirectUri,
      code_challenge: "demo-code-challenge-demo-code-challenge-demo",
      code_challenge_method: "S256",
    });
    return `${this.#origin}/oauth2/authorize?${query}`;
  }
}

async function seedDemo(admin, upstream) {
  const setup = await admin.post("/auth/setup", { ...ADMIN, display_name: "Captain" });
  const personal = setup.default_vault;
  const { vault: team } = await admin.post("/vaults", {
    slug: "team-ops",
    display_name: "Team Ops",
    lock_policy: "auto_unlock",
  });
  await admin.post("/vaults", {
    slug: "production",
    display_name: "Production Keys",
    lock_policy: "ram_locked",
    master_password: "production-demo-password",
  });

  const addService = async (vault, service) => {
    const reply = await admin.post(`/vaults/${vault.id}/services`, {
      audit_redaction_mode: "truncated_scrubbed",
      ...service,
    });
    return reply.service;
  };
  const docs = await addService(personal, {
    slug: "docs-api",
    display_name: "Docs API",
    service_kind: "http_upstream",
    upstream_url: "https://api.example.com/v1",
    auth_mode: "static_bearer",
    static_secret: { value: "demo-docs-token" },
    proxy_config: { allowed_hosts: ["api.example.com"] },
  });
  const github = await addService(personal, {
    slug: "github-mcp",
    display_name: "GitHub MCP",
    service_kind: "mcp_remote",
    upstream_url: "https://mcp.example.com/mcp",
    mcp_transport: "streamable_http",
    auth_mode: "static_bearer",
    static_secret: { value: "demo-github-token" },
  });
  await addService(team, {
    slug: "deploy-ssh",
    display_name: "Deploy SSH",
    service_kind: "ssh_target",
    upstream_url: "ssh://deploy.example.com:22",
    auth_mode: "ssh_ca",
    generate_ssh_ca: true,
  });
  const dns = await addService(team, {
    slug: "dns-mcp",
    display_name: "DNS MCP",
    service_kind: "mcp_remote",
    upstream_url: upstream.mcpUrl,
    mcp_transport: "streamable_http",
    auth_mode: "oauth21",
  });
  await connectOAuth(admin, dns);

  const { agent: workstation } = await admin.post("/agents", {
    slug: "workstation-cli",
    display_name: "Workstation CLI",
    description: "Local coding Agent with read access and approvals for writes.",
  });
  const { agent: runner } = await admin.post("/agents", {
    slug: "ci-runner",
    display_name: "CI Runner",
    description: "Publishes documentation from the release pipeline.",
  });
  const { plaintext_token: token } = await admin.post(`/agents/${workstation.id}/tokens`, { label: "workstation" });
  await admin.post(`/agents/${runner.id}/tokens`, { label: "release pipeline", expires_at: Date.now() + 30 * DAY_MS });

  const rule = (capability, effect) => ({ capability, effect });
  await admin.post("/grants", {
    agent_id: workstation.id,
    service_id: dns.id,
    unknown_tool_action: "deny",
    rules: [
      rule("list_zones", "allow"),
      rule("get_dns_records", "allow"),
      rule("create_dns_record", "ask"),
      rule("delete_zone", "deny"),
    ],
  });
  await admin.post("/grants", {
    agent_id: workstation.id,
    service_id: github.id,
    unknown_tool_action: "deny",
    rules: [rule("get_*", "allow"), rule("create_issue", "ask"), rule("delete_*", "deny")],
  });
  await admin.post("/grants", {
    agent_id: runner.id,
    service_id: docs.id,
    rules: [rule("GET /v1/*", "allow"), rule("DELETE /v1/*", "deny")],
  });
  await admin.post("/bundles", {
    slug: "daily-ops",
    display_name: "Daily Ops",
    description: "The tools Agents use every day, behind one MCP endpoint.",
    services: [
      { service_id: dns.id, tool_prefix: "dns" },
      { service_id: github.id, tool_prefix: "github" },
    ],
  });
  await admin.post("/notifications/channels", {
    kind: "ntfy",
    display_name: "On-call phone",
    config: { server_url: upstream.ntfyUrl, topic: "mast-demo", allow_loopback: true },
  });
  const member = await registerUser(admin, { ...MEMBER, display_name: "Navigator" });
  await admin.post(`/vaults/${team.id}/members`, { user_id: member.id, role: "editor" });

  // Real calls, for the Audit Log and one pending Approval Request.
  const callDns = (tool, args) => admin.callTool("/mcp/team-ops/dns-mcp", token, tool, args);
  await callDns("list_zones");
  await callDns("delete_zone", { zone: "example.com" });
  await callDns("create_dns_record", {
    zone: "example.com",
    type: "TXT",
    name: "_verify.example.com",
    content: "harness-demo",
  });
  const { approvals } = await admin.get("/approvals?status=pending");
  if (approvals.length !== 1) throw new Error(`expected 1 pending Approval Request, got ${approvals.length}`);
  return { personal, team, callDns, pendingApprovalId: approvals[0].id };
}

async function connectOAuth(admin, service) {
  const start = await admin.post(`/services/${service.id}/oauth/start`, { callback_mode: "server_callback" });
  const approved = await fetch(`${start.authorize_url}&auto_approve=1`, { redirect: "manual" });
  const callback = await fetch(approved.headers.get("location"), { redirect: "manual" });
  if (!callback.headers.get("location")?.includes("oauth=connected")) {
    throw new Error(`OAuth enrollment of ${service.slug} failed`);
  }
}

/** Invites a User and registers them in a session of their own. */
async function registerUser(admin, { username, display_name, password, role = "member" }) {
  const email = `${username}@example.com`;
  const { invite_token } = await admin.post("/users/invites", { email, role });
  const { user } = await admin.signedOut().post("/auth/register", {
    invite_token,
    username,
    display_name,
    email,
    password,
  });
  return user;
}

async function seedUsers(admin) {
  await registerUser(admin, {
    username: "first-mate",
    display_name: "First Mate",
    password: "first-mate-demo-password",
    role: "admin",
  });
  await registerUser(admin, {
    username: "quartermaster-of-the-long-haul-fleet",
    display_name: "Quartermaster of the Long-Haul Supply Fleet and Harbor Stores",
    password: "quartermaster-demo-password",
  });
  const former = await registerUser(admin, {
    username: "former-deckhand",
    display_name: "Former Deckhand",
    password: "deckhand-demo-password",
  });
  await admin.patch(`/users/${former.id}`, { disabled: true });
  await admin.post("/users/invites", { email: "new-lookout@example.com", role: "member", expires_in_hours: 48 });
  await admin.post("/users/invites", { role: "admin" });
}

async function seedAudit(admin, { team, callDns }) {
  for (let i = 0; i < 12; i++) {
    await callDns("list_zones");
    await callDns("get_dns_records", { zone: "example.com" });
    await callDns("delete_zone", { zone: `retired-${i}.example.com` });
  }
  await admin.callTool("/mcp/team-ops/dns-mcp", "not-a-real-token", "list_zones");
  await admin.post(`/vaults/${team.id}/lock`);
  await callDns("list_zones");
  await admin.post(`/vaults/${team.id}/unlock`);
}
