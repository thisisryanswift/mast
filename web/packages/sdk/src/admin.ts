import { enc, normalizeBaseUrl, query, readJson, resolveFetch, type FetchLike, type HttpOptions } from "./http.js";
import type * as T from "./types.js";

const SESSION_COOKIE = "mast_session";
type Method = "GET" | "POST" | "PATCH" | "PUT" | "DELETE";

export type MastAdminClientOptions = HttpOptions & {
  /**
   * `mast_session` cookie value for server-side scripts. In browsers omit it: the
   * HttpOnly cookie is sent automatically via `credentials: "include"`.
   */
  sessionCookie?: string;
};

/**
 * Human-plane management client (`/api/v1`). Sends `X-MAST-CSRF: 1` on every mutating
 * request as the contract requires. Step-up-gated endpoints throw `MastSdkError` with
 * code `step_up_required` until `stepUpPassword` succeeds.
 */
export class MastAdminClient {
  readonly baseUrl: string;
  readonly #fetch: FetchLike;
  #cookie: string | undefined;

  constructor(opts: MastAdminClientOptions) {
    this.baseUrl = normalizeBaseUrl(opts.baseUrl);
    this.#fetch = resolveFetch(opts.fetch);
    this.#cookie = opts.sessionCookie;
  }

  toJSON(): Record<string, unknown> {
    return { baseUrl: this.baseUrl, sessionCookie: this.#cookie ? "[redacted]" : undefined };
  }

  get hasSession(): boolean {
    return !!this.#cookie;
  }

  async #request<R>(method: Method, path: string, body?: unknown): Promise<R> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (method !== "GET") headers["X-MAST-CSRF"] = "1";
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (this.#cookie) headers.Cookie = `${SESSION_COOKIE}=${this.#cookie}`;
    const res = await this.#fetch(`${this.baseUrl}/api/v1${path}`, {
      method,
      headers,
      credentials: "include",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    this.#captureSession(res);
    return readJson<R>(res);
  }

  /** Node/Deno expose Set-Cookie to scripts; capture the session after login/register. */
  #captureSession(res: Response): void {
    const h = res.headers as Headers & { getSetCookie?: () => string[] };
    const cookies = typeof h.getSetCookie === "function" ? h.getSetCookie() : [];
    for (const c of cookies) {
      const m = new RegExp(`^${SESSION_COOKIE}=([^;]*)`).exec(c);
      if (m) this.#cookie = m[1] ? m[1] : undefined;
    }
  }

  #get = <R>(p: string) => this.#request<R>("GET", p);
  #post = <R>(p: string, b: unknown = {}) => this.#request<R>("POST", p, b);
  #patch = <R>(p: string, b: unknown) => this.#request<R>("PATCH", p, b);
  #put = <R>(p: string, b: unknown) => this.#request<R>("PUT", p, b);
  #del = (p: string) => this.#request<void>("DELETE", p);

  // Auth
  login(username: string, password: string) {
    return this.#post<T.LoginResponse>("/auth/login", { username, password });
  }
  verifyMfaLogin(b: T.MfaVerifyRequest) {
    return this.#post<T.LoginSuccessResponse>("/auth/mfa/verify", b);
  }
  mfaPasskeyStart(challenge_id: string) {
    return this.#post<T.MfaPasskeyStartResponse>("/auth/mfa/passkey/start", { challenge_id });
  }
  mfaPasskeyFinish(b: T.MfaPasskeyFinishRequest) {
    return this.#post<T.LoginSuccessResponse>("/auth/mfa/passkey/finish", b);
  }
  logout() {
    return this.#post<void>("/auth/logout");
  }
  me() {
    return this.#get<{ user: T.UserDto; mfa?: T.MfaStatusDto; step_up_valid_until: number | null }>("/auth/me");
  }
  stepUpPassword(password: string) {
    return this.#post<{ step_up_valid_until: number }>("/auth/step-up/password", { password });
  }
  stepUpTotp(code: string) {
    return this.#post<{ step_up_valid_until: number }>("/auth/step-up/totp", { code });
  }
  updateMfaPolicy(require_strong_auth: boolean) {
    return this.#post<T.MfaPolicyResponse>("/auth/mfa/policy", { require_strong_auth });
  }
  /** Signs out the User's other sessions and re-seals their post-quantum keypair under the new password. */
  changePassword(b: T.ChangePasswordRequest) {
    return this.#post<T.ChangePasswordResponse>("/auth/change-password", b);
  }
  register(b: T.RegisterRequest) {
    return this.#post<{ user: T.UserDto; default_vault: T.VaultDto }>("/auth/register", b);
  }

  // Vaults & Services
  listVaults() {
    return this.#get<{ vaults: T.VaultDto[] }>("/vaults");
  }
  listServices(vaultId: string) {
    return this.#get<{ services: T.ServiceDto[] }>(`/vaults/${enc(vaultId)}/services`);
  }
  getService(id: string) {
    return this.#get<{ service: T.ServiceDto }>(`/services/${enc(id)}`);
  }
  /** Scopes an OAuth 2.1 Service's provider offers. Needs the Vault `owner` or `editor` role. */
  oauthMetadata(serviceId: string) {
    return this.#get<T.OAuthMetadataResponse>(`/services/${enc(serviceId)}/oauth/metadata`);
  }
  oauthStart(serviceId: string, b: T.OAuthStartRequest) {
    return this.#post<T.OAuthStartResponse>(`/services/${enc(serviceId)}/oauth/start`, b);
  }
  /** Refreshes the cached tool catalog from the upstream. */
  syncTools(id: string) {
    return this.#post<T.ToolSyncResponse>(`/services/${enc(id)}/tools/sync`);
  }
  /** Rules each Grant Preset suggests. With `grant_id`, also which saved rule decides each tool. */
  getServicePresets(id: string, q: { grant_id?: string; preset?: T.GrantPreset } = {}) {
    return this.#get<T.ServicePresetsResponse>(`/services/${enc(id)}/presets${query(q)}`);
  }
  /** Evaluates a whole draft with the server's policy engine. Saves nothing. */
  previewPolicy(serviceId: string, b: T.PolicyPreviewRequest) {
    return this.#post<T.PolicyPreviewResponse>(`/services/${enc(serviceId)}/policy-preview`, b);
  }
  listVaultMembers(vaultId: string) {
    return this.#get<{ members: T.VaultMemberDto[] }>(`/vaults/${enc(vaultId)}/members`);
  }
  addVaultMember(vaultId: string, b: T.AddVaultMemberRequest) {
    return this.#post<{ member: T.VaultMemberDto }>(`/vaults/${enc(vaultId)}/members`, b);
  }
  updateVaultMember(vaultId: string, userId: string, b: { role: T.VaultMemberRole }) {
    return this.#patch<{ member: T.VaultMemberDto }>(`/vaults/${enc(vaultId)}/members/${enc(userId)}`, b);
  }
  removeVaultMember(vaultId: string, userId: string) {
    return this.#del(`/vaults/${enc(vaultId)}/members/${enc(userId)}`);
  }
  rotateVaultKey(vaultId: string) {
    return this.#post<T.RotateVaultKeyResponse>(`/vaults/${enc(vaultId)}/rotate-key`);
  }
  rotateCredential(serviceId: string, b: T.RotateCredentialRequest) {
    return this.#put<T.RotateCredentialResponse>(`/services/${enc(serviceId)}/credential`, b);
  }
  getSshCaPublicKey(serviceId: string) {
    return this.#get<T.SshCaPublicKeyResponse>(`/services/${enc(serviceId)}/ssh/ca-pubkey`);
  }

  // Agents & Grants
  listAgents() {
    return this.#get<{ agents: T.AgentDto[] }>("/agents");
  }
  mintToken(agentId: string, label: string, expires_at: number | null = null) {
    return this.#post<{ token: T.AgentTokenDto; plaintext_token: string }>(`/agents/${enc(agentId)}/tokens`, {
      label,
      expires_at,
    });
  }
  listGrants(q: { agent_id?: string; service_id?: string } = {}) {
    return this.#get<{ grants: T.GrantDto[] }>(`/grants${query(q)}`);
  }
  createGrant(b: T.CreateGrantRequest) {
    return this.#post<{ grant: T.GrantDto }>("/grants", b);
  }
  patchGrant(id: string, b: T.PatchGrantRequest) {
    return this.#patch<{ grant: T.GrantDto }>(`/grants/${enc(id)}`, b);
  }
  putGrantRules(id: string, b: T.PutGrantRulesRequest) {
    return this.#put<{ grant: T.GrantDto }>(`/grants/${enc(id)}/rules`, b);
  }

  // Approvals
  listApprovals(status?: T.ApprovalStatus, page: T.ApprovalListOptions = {}) {
    return this.#get<T.ApprovalListResponse>(`/approvals${query({ status, ...page })}`);
  }

  // Users, Invites & directory (§10)
  listUsers() {
    return this.#get<{ users: T.UserDto[] }>("/users");
  }
  directory() {
    return this.#get<T.DirectoryResponse>("/users/directory");
  }
  listInvites() {
    return this.#get<{ invites: T.UserInviteDto[] }>("/users/invites");
  }
  createInvite(b: T.CreateInviteRequest = {}) {
    return this.#post<T.CreateInviteResponse>("/users/invites", b);
  }
  deleteInvite(id: string) {
    return this.#del(`/users/invites/${enc(id)}`);
  }

  // Bundles (§10)
  listBundles() {
    return this.#get<{ bundles: T.BundleDto[] }>("/bundles");
  }
  createBundle(b: T.CreateBundleRequest) {
    return this.#post<{ bundle: T.BundleDto }>("/bundles", b);
  }
  patchBundle(id: string, b: T.PatchBundleRequest) {
    return this.#patch<{ bundle: T.BundleDto }>(`/bundles/${enc(id)}`, b);
  }
  deleteBundle(id: string) {
    return this.#del(`/bundles/${enc(id)}`);
  }
}
