import {
  enc,
  managementRequest,
  normalizeBaseUrl,
  queryString,
  readJson,
  resolveFetch,
  type FetchLike,
  type HttpMethod,
  type HttpOptions,
} from "./http.js";
import { parseServiceEditPreview, serviceEditPreviewRequest } from "./services.js";
import type * as T from "./types.js";

const SESSION_COOKIE = "mast_session";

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

  async #request<R>(method: HttpMethod, path: string, body?: unknown): Promise<R> {
    const init = managementRequest(method, body);
    if (this.#cookie) init.headers.Cookie = `${SESSION_COOKIE}=${this.#cookie}`;
    const res = await this.#fetch(`${this.baseUrl}/api/v1${path}`, init);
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
    // `passkeys` is always sent, but not required: this answer had no such field before.
    return this.#get<Omit<T.MeResponse, "passkeys"> & { passkeys?: T.PasskeyDto[] }>("/auth/me");
  }
  stepUpPassword(password: string) {
    return this.#post<T.StepUpResponse>("/auth/step-up/password", { password });
  }
  stepUpTotp(code: string) {
    return this.#post<T.StepUpResponse>("/auth/step-up/totp", { code });
  }
  updateMfaPolicy(require_strong_auth: boolean) {
    return this.#post<T.MfaPolicyResponse>("/auth/mfa/policy", { require_strong_auth });
  }
  /** Signs out the User's other sessions and re-seals their post-quantum keypair under the new password. */
  changePassword(b: T.ChangePasswordRequest) {
    return this.#post<T.ChangePasswordResponse>("/auth/change-password", b);
  }
  register(b: T.RegisterRequest) {
    return this.#post<T.RegisterResponse>("/auth/register", b);
  }

  // Vaults & Services
  listVaults() {
    return this.#get<T.VaultListResponse>("/vaults");
  }
  listServices(vaultId: string) {
    return this.#get<T.ServiceListResponse>(`/vaults/${enc(vaultId)}/services`);
  }
  getService(id: string) {
    return this.#get<T.ServiceResponse>(`/services/${enc(id)}`);
  }
  /** What `patchService` would cost with the same edit. Saves nothing and leaves out the client secret. */
  async previewServiceEdit(
    id: string,
    edit: T.PatchServiceRequest | T.ServiceEditPreviewRequest,
  ): Promise<T.ServiceEditPreviewResponse> {
    const body = serviceEditPreviewRequest(edit);
    return parseServiceEditPreview(await this.#post<unknown>(`/services/${enc(id)}/edit-preview`, body));
  }
  /** Needs a recent step-up. Can delete Credentials: see `previewServiceEdit`. */
  patchService(id: string, edit: T.PatchServiceRequest) {
    return this.#patch<T.ServiceResponse>(`/services/${enc(id)}`, edit);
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
  getServicePresets(id: string, q: T.ServicePresetsQuery = {}) {
    return this.#get<T.ServicePresetsResponse>(`/services/${enc(id)}/presets${queryString(q)}`);
  }
  /** Evaluates a whole draft with the server's policy engine. Saves nothing. */
  previewPolicy(serviceId: string, b: T.PolicyPreviewRequest) {
    return this.#post<T.PolicyPreviewResponse>(`/services/${enc(serviceId)}/policy-preview`, b);
  }
  listVaultMembers(vaultId: string) {
    return this.#get<T.VaultMemberListResponse>(`/vaults/${enc(vaultId)}/members`);
  }
  addVaultMember(vaultId: string, b: T.AddVaultMemberRequest) {
    return this.#post<T.VaultMemberResponse>(`/vaults/${enc(vaultId)}/members`, b);
  }
  updateVaultMember(vaultId: string, userId: string, b: T.PatchVaultMemberRequest) {
    return this.#patch<T.VaultMemberResponse>(`/vaults/${enc(vaultId)}/members/${enc(userId)}`, b);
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
    return this.#get<T.AgentListResponse>("/agents");
  }
  patchAgent(agentId: string, b: T.PatchAgentRequest) {
    return this.#patch<T.AgentResponse>(`/agents/${enc(agentId)}`, b);
  }
  mintToken(agentId: string, label: string, expires_at: number | null = null) {
    return this.#post<T.MintTokenResponse>(`/agents/${enc(agentId)}/tokens`, {
      label,
      expires_at,
    });
  }
  listGrants(q: T.GrantListQuery = {}) {
    return this.#get<T.GrantListResponse>(`/grants${queryString(q)}`);
  }
  createGrant(b: T.CreateGrantRequest) {
    return this.#post<T.GrantResponse>("/grants", b);
  }
  patchGrant(id: string, b: T.PatchGrantRequest) {
    return this.#patch<T.GrantResponse>(`/grants/${enc(id)}`, b);
  }
  putGrantRules(id: string, b: T.PutGrantRulesRequest) {
    return this.#put<T.GrantResponse>(`/grants/${enc(id)}/rules`, b);
  }

  // Approvals & Notification Channels
  listApprovals(status?: T.ApprovalStatus, page: T.ApprovalListOptions = {}) {
    return this.#get<T.ApprovalListResponse>(`/approvals${queryString({ status, ...page })}`);
  }
  getApproval(id: string) {
    return this.#get<{ approval: T.ApprovalRequestDto }>(`/approvals/${enc(id)}`);
  }
  decideApproval(id: string, b: T.DecideRequest) {
    return this.#post<T.DecideResponse>(`/approvals/${enc(id)}/decide`, b);
  }
  passkeyApproveStart(id: string) {
    return this.#post<T.PasskeyApproveStartResponse>(`/approvals/${enc(id)}/passkey-approve/start`);
  }
  passkeyApproveFinish(id: string, b: T.PasskeyApproveFinishRequest) {
    return this.#post<T.DecideResponse>(`/approvals/${enc(id)}/passkey-approve/finish`, b);
  }
  listChannels() {
    return this.#get<{ channels: T.NotificationChannelDto[] }>("/notifications/channels");
  }
  createChannel(b: T.CreateChannelRequest) {
    return this.#post<{ channel: T.NotificationChannelDto }>("/notifications/channels", b);
  }
  patchChannel(id: string, b: T.PatchChannelRequest) {
    return this.#patch<{ channel: T.NotificationChannelDto }>(`/notifications/channels/${enc(id)}`, b);
  }
  deleteChannel(id: string) {
    return this.#del(`/notifications/channels/${enc(id)}`);
  }
  testChannel(id: string) {
    return this.#post<T.ChannelTestResponse>(`/notifications/channels/${enc(id)}/test`);
  }

  // Audit (§6)
  listAudit(q: T.AuditQuery = {}) {
    return this.#get<T.AuditListResponse>(`/audit${queryString(q)}`);
  }
  verifyAudit() {
    return this.#post<T.AuditVerifyResponse>("/audit/verify");
  }
  auditVerifyingKey() {
    return this.#get<T.AuditVerifyingKeyResponse>("/audit/verifying-key");
  }
  createAuditCheckpoint() {
    return this.#post<T.AuditCheckpointResponse>("/audit/checkpoint");
  }

  // Users, Invites & directory (§10)
  listUsers() {
    return this.#get<T.UserListResponse>("/users");
  }
  patchUser(id: string, b: T.PatchUserRequest) {
    return this.#patch<T.UserResponse>(`/users/${enc(id)}`, b);
  }
  /** Removes another User's TOTP, recovery codes and strong-auth policy, and signs them out. Passkeys stay. */
  resetUserMfa(id: string) {
    return this.#post<T.ResetUserMfaResponse>(`/users/${enc(id)}/reset-mfa`);
  }
  directory() {
    return this.#get<T.DirectoryResponse>("/users/directory");
  }
  listInvites() {
    return this.#get<T.InviteListResponse>("/users/invites");
  }
  createInvite(b: T.CreateInviteRequest = {}) {
    return this.#post<T.CreateInviteResponse>("/users/invites", b);
  }
  deleteInvite(id: string) {
    return this.#del(`/users/invites/${enc(id)}`);
  }

  // Bundles (§10)
  listBundles() {
    return this.#get<T.BundleListResponse>("/bundles");
  }
  createBundle(b: T.CreateBundleRequest) {
    return this.#post<T.BundleResponse>("/bundles", b);
  }
  patchBundle(id: string, b: T.PatchBundleRequest) {
    return this.#patch<T.BundleResponse>(`/bundles/${enc(id)}`, b);
  }
  deleteBundle(id: string) {
    return this.#del(`/bundles/${enc(id)}`);
  }
}
