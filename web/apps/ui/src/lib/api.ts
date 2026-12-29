import type * as T from "./types";

const API_BASE = "/api/v1";
const MUTATING = new Set(["POST", "PATCH", "PUT", "DELETE"]);

/** Typed error carrying the server's error envelope. Messages never contain secrets. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: T.ErrorCode;
  readonly details: Record<string, unknown>;

  constructor(status: number, code: T.ErrorCode, message: string, details: Record<string, unknown> = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }

  get isStepUpRequired(): boolean {
    return this.code === "step_up_required";
  }
}

/**
 * Invoked when the server answers `403 step_up_required`. Resolve `true` once the
 * User has completed step-up (Passkey or password) so the request is retried once;
 * resolve `false` to surface the original error.
 */
export type StepUpHandler = () => Promise<boolean>;

/** Invoked when a non-`/auth/*` request answers `401` (session expired mid-use). */
export type UnauthorizedHandler = (err: ApiError) => void;

export type ApiClientOptions = {
  fetch?: typeof fetch;
  baseUrl?: string;
  onStepUpRequired?: StepUpHandler;
  onUnauthorized?: UnauthorizedHandler;
};

type Method = "GET" | "POST" | "PATCH" | "PUT" | "DELETE";

const FALLBACK_CODES: Record<number, T.ErrorCode> = {
  400: "validation_error",
  401: "unauthorized",
  403: "forbidden",
  404: "not_found",
  409: "conflict",
  422: "validation_error",
  423: "vault_locked",
  429: "rate_limited",
};

async function toApiError(res: Response): Promise<ApiError> {
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    /* non-JSON error body */
  }
  const env = body as Partial<T.ErrorEnvelope> | null;
  if (env && typeof env === "object" && env.error && typeof env.error.code === "string") {
    return new ApiError(res.status, env.error.code, env.error.message ?? res.statusText, env.error.details ?? {});
  }
  const code = FALLBACK_CODES[res.status] ?? "internal_error";
  return new ApiError(res.status, code, res.statusText || `Request failed (${res.status})`);
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

const enc = encodeURIComponent;

export function createApiClient(opts: ApiClientOptions = {}) {
  const doFetch = opts.fetch ?? ((...args: Parameters<typeof fetch>) => globalThis.fetch(...args));
  const base = opts.baseUrl ?? API_BASE;
  let stepUpHandler: StepUpHandler | undefined = opts.onStepUpRequired;
  let unauthorizedHandler: UnauthorizedHandler | undefined = opts.onUnauthorized;

  /** Unauthenticated login/setup/register/MFA/step-up attempts treat 401 as a form error; every other 401 means an expired session. */
  const fail = (path: string, err: ApiError): never => {
    const isUnauthAuthAttempt =
      path === "/auth/status" ||
      path === "/auth/setup" ||
      path === "/auth/login" ||
      path === "/auth/register" ||
      path === "/auth/logout" ||
      path === "/auth/mfa/verify" ||
      path === "/auth/mfa/passkey/start" ||
      path === "/auth/mfa/passkey/finish" ||
      path.startsWith("/auth/passkeys/login/") ||
      path.startsWith("/auth/step-up/") ||
      path.startsWith("/auth/oidc/");
    if (err.status === 401 && !isUnauthAuthAttempt && unauthorizedHandler) unauthorizedHandler(err);
    throw err;
  };

  async function send(method: Method, path: string, body?: unknown, signal?: AbortSignal): Promise<Response> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (MUTATING.has(method)) headers["X-MAST-CSRF"] = "1";
    if (body !== undefined) headers["Content-Type"] = "application/json";
    return doFetch(`${base}${path}`, {
      method,
      headers,
      credentials: "include",
      body: body === undefined ? undefined : JSON.stringify(body),
      ...(signal ? { signal } : {}),
    });
  }

  async function request<R>(method: Method, path: string, body?: unknown, signal?: AbortSignal): Promise<R> {
    let res = await send(method, path, body, signal);
    if (!res.ok) {
      const err = await toApiError(res);
      if (err.isStepUpRequired && stepUpHandler) {
        const ok = await stepUpHandler();
        if (!ok) throw err;
        res = await send(method, path, body, signal);
        if (!res.ok) fail(path, await toApiError(res));
      } else {
        fail(path, err);
      }
    }
    if (res.status === 204) return undefined as R;
    const text = await res.text();
    return (text ? JSON.parse(text) : undefined) as R;
  }

  const get = <R>(p: string, signal?: AbortSignal) => request<R>("GET", p, undefined, signal);
  const post = <R>(p: string, b?: unknown) => request<R>("POST", p, b ?? {});
  const patch = <R>(p: string, b: unknown) => request<R>("PATCH", p, b);
  const put = <R>(p: string, b: unknown) => request<R>("PUT", p, b);
  const del = (p: string) => request<void>("DELETE", p);

  return {
    setStepUpHandler(h: StepUpHandler | undefined) {
      stepUpHandler = h;
    },
    setUnauthorizedHandler(h: UnauthorizedHandler | undefined) {
      unauthorizedHandler = h;
    },

    // §1 Health & Auth
    health: () => get<T.HealthDto>("/health"),
    authStatus: () => get<T.AuthStatusDto>("/auth/status"),
    setup: (b: T.SetupRequest) => post<T.SetupResponse>("/auth/setup", b),
    login: (b: T.LoginRequest) => post<T.LoginResponse>("/auth/login", b),
    verifyMfaLogin: (b: T.MfaVerifyRequest) => post<T.LoginSuccessResponse>("/auth/mfa/verify", b),
    mfaPasskeyStart: (challenge_id: string) =>
      post<T.MfaPasskeyStartResponse>("/auth/mfa/passkey/start", { challenge_id }),
    mfaPasskeyFinish: (b: T.MfaPasskeyFinishRequest) =>
      post<T.LoginSuccessResponse>("/auth/mfa/passkey/finish", b),
    totpSetup: () => post<T.TotpSetupResponse>("/auth/mfa/totp/setup"),
    totpConfirm: (code: string) => post<T.TotpConfirmResponse>("/auth/mfa/totp/confirm", { code }),
    totpDisable: (code: string) => post<T.TotpDisableResponse>("/auth/mfa/totp/disable", { code }),
    regenerateRecoveryCodes: (code: string) =>
      post<T.RecoveryCodesResponse>("/auth/mfa/recovery-codes/regenerate", { code }),
    updateMfaPolicy: (require_strong_auth: boolean) =>
      post<T.MfaPolicyResponse>("/auth/mfa/policy", { require_strong_auth }),
    logout: () => post<void>("/auth/logout"),
    inspectCliLogin: (b: T.CliLoginRef) => post<T.CliLoginDto>("/auth/cli/inspect", b),
    approveCliLogin: (b: T.CliLoginDecision) => post<{ status: "approved" }>("/auth/cli/approve", b),
    denyCliLogin: (b: T.CliLoginDecision) => post<{ status: "denied" }>("/auth/cli/deny", b),
    me: () => get<T.MeResponse>("/auth/me"),
    stepUpPassword: (password: string) => post<T.StepUpResponse>("/auth/step-up/password", { password }),
    stepUpTotp: (code: string) => post<T.StepUpResponse>("/auth/step-up/totp", { code }),
    changePassword: (b: T.ChangePasswordRequest) => post<T.ChangePasswordResponse>("/auth/change-password", b),
    passkeyRegisterStart: (label: string, authenticator_type?: T.PasskeyAuthenticatorType) =>
      post<T.PasskeyRegisterStart>(
        "/auth/passkeys/register/start",
        authenticator_type ? { label, authenticator_type } : { label },
      ),
    passkeyRegisterFinish: (b: { challenge_id: string; label: string; credential: object }) =>
      post<{ passkey: T.PasskeyDto }>("/auth/passkeys/register/finish", b),
    deletePasskey: (id: string) => del(`/auth/passkeys/${enc(id)}`),
    passkeyLoginStart: (username: string) =>
      post<T.PasskeyAssertionStart>("/auth/passkeys/login/start", { username }),
    passkeyLoginFinish: (b: { challenge_id: string; credential: object }) =>
      post<T.LoginResponse>("/auth/passkeys/login/finish", b),
    stepUpPasskeyStart: () => post<T.PasskeyAssertionStart>("/auth/step-up/passkey/start"),
    stepUpPasskeyFinish: (b: { challenge_id: string; credential: object }) =>
      post<T.StepUpResponse>("/auth/step-up/passkey/finish", b),
    register: (b: T.RegisterRequest) => post<T.RegisterResponse>("/auth/register", b),
    oidcProviders: () => get<{ providers: T.OidcProviderDto[] }>("/auth/oidc/providers"),
    /** Full-page navigation target (302 to the IdP); not fetched. */
    oidcLoginUrl: (providerId: string) => `${base}/auth/oidc/login${qs({ provider: providerId })}`,

    // §2 Vaults
    listVaults: () => get<{ vaults: T.VaultDto[] }>("/vaults"),
    createVault: (b: T.CreateVaultRequest) => post<{ vault: T.VaultDto }>("/vaults", b),
    patchVault: (id: string, b: T.PatchVaultRequest) => patch<{ vault: T.VaultDto }>(`/vaults/${enc(id)}`, b),
    deleteVault: (id: string) => del(`/vaults/${enc(id)}`),
    lockVault: (id: string) => post<{ vault: T.VaultDto }>(`/vaults/${enc(id)}/lock`),
    unlockVault: (id: string, master_password?: string) =>
      post<{ vault: T.VaultDto }>(`/vaults/${enc(id)}/unlock`, master_password ? { master_password } : {}),
    panicLock: () => post<{ locked_vault_ids: string[] }>("/vaults/panic-lock"),
    exportRecoveryKit: (id: string, recipient_public_key?: string) =>
      post<T.RecoveryKitResponse>(
        `/vaults/${enc(id)}/recovery-kit`,
        recipient_public_key ? { recipient_public_key } : {},
      ),
    listVaultMembers: (id: string) => get<{ members: T.VaultMemberDto[] }>(`/vaults/${enc(id)}/members`),
    addVaultMember: (id: string, b: T.AddVaultMemberRequest) =>
      post<{ member: T.VaultMemberDto }>(`/vaults/${enc(id)}/members`, b),
    updateVaultMember: (id: string, userId: string, b: { role: T.VaultMemberRole }) =>
      patch<{ member: T.VaultMemberDto }>(`/vaults/${enc(id)}/members/${enc(userId)}`, b),
    removeVaultMember: (id: string, userId: string) => del(`/vaults/${enc(id)}/members/${enc(userId)}`),
    rotateVaultKey: (id: string) => post<T.RotateVaultKeyResponse>(`/vaults/${enc(id)}/rotate-key`),

    // §3 Services
    listServices: (vaultId: string) => get<{ services: T.ServiceDto[] }>(`/vaults/${enc(vaultId)}/services`),
    createService: (vaultId: string, b: T.CreateServiceRequest) =>
      post<T.CreateServiceResponse>(`/vaults/${enc(vaultId)}/services`, b),
    getService: (id: string) => get<{ service: T.ServiceDto }>(`/services/${enc(id)}`),
    patchService: (id: string, b: T.PatchServiceRequest) =>
      patch<{ service: T.ServiceDto }>(`/services/${enc(id)}`, b),
    deleteService: (id: string) => del(`/services/${enc(id)}`),
    /** Contacts the provider, so pass a `signal` to give up on it. */
    oauthMetadata: (id: string, signal?: AbortSignal) =>
      get<T.OAuthMetadataResponse>(`/services/${enc(id)}/oauth/metadata`, signal),
    oauthStart: (id: string, b: T.OAuthStartRequest) =>
      post<T.OAuthStartResponse>(`/services/${enc(id)}/oauth/start`, b),
    oauthPasteRedirect: (id: string, b: { state: string; pasted_redirect_url: string }) =>
      post<T.OAuthPasteRedirectResponse>(`/services/${enc(id)}/oauth/paste-redirect`, b),
    /** With `grant_id`, also reports which saved rule decides each tool. */
    getServicePresets: (id: string, q: { grant_id?: string; preset?: T.GrantPreset } = {}) =>
      get<T.ServicePresetsResponse>(`/services/${enc(id)}/presets${qs(q)}`),
    /** Evaluates a whole draft with the server's policy engine. Saves nothing. */
    previewPolicy: (id: string, b: T.PolicyPreviewRequest) =>
      post<T.PolicyPreviewResponse>(`/services/${enc(id)}/policy-preview`, b),
    syncTools: (id: string) => post<T.ToolSyncResponse>(`/services/${enc(id)}/tools/sync`),

    // §8 Credential rotation, SSH CA & MITM CA
    rotateCredential: (id: string, b: T.RotateCredentialRequest) =>
      put<T.RotateCredentialResponse>(`/services/${enc(id)}/credential`, b),
    getSshCaPublicKey: (id: string) => get<T.SshCaPublicKeyResponse>(`/services/${enc(id)}/ssh/ca-pubkey`),
    /** MITM proxy root CA PEM; `404 not_found` when the CONNECT proxy is disabled. */
    downloadCaCert: async (): Promise<string> => {
      const res = await doFetch(`${base}/ca/cert`, {
        method: "GET",
        headers: { Accept: "application/x-pem-file" },
        credentials: "include",
      });
      if (!res.ok) fail("/ca/cert", await toApiError(res));
      return res.text();
    },

    // §4 Agents, Tokens & Grants
    listAgents: () => get<{ agents: T.AgentDto[] }>("/agents"),
    createAgent: (b: T.CreateAgentRequest) => post<{ agent: T.AgentDto }>("/agents", b),
    deleteAgent: (id: string) => del(`/agents/${enc(id)}`),
    mintToken: (agentId: string, b: T.MintTokenRequest) =>
      post<T.MintTokenResponse>(`/agents/${enc(agentId)}/tokens`, b),
    revokeToken: (agentId: string, tokenId: string) => del(`/agents/${enc(agentId)}/tokens/${enc(tokenId)}`),
    listGrants: (q: { agent_id?: string; service_id?: string } = {}) =>
      get<{ grants: T.GrantDto[] }>(`/grants${qs(q)}`),
    createGrant: (b: T.CreateGrantRequest) => post<{ grant: T.GrantDto }>("/grants", b),
    patchGrant: (id: string, b: T.PatchGrantRequest) => patch<{ grant: T.GrantDto }>(`/grants/${enc(id)}`, b),
    putGrantRules: (id: string, b: T.PutGrantRulesRequest) =>
      put<{ grant: T.GrantDto }>(`/grants/${enc(id)}/rules`, b),
    deleteGrant: (id: string) => del(`/grants/${enc(id)}`),

    // §5 Approvals & Notifications
    listApprovals: (status?: T.ApprovalStatus, page: T.ApprovalListOptions = {}) =>
      get<T.ApprovalListResponse>(`/approvals${qs({ status, ...page })}`),
    getApproval: (id: string, signal?: AbortSignal) =>
      get<{ approval: T.ApprovalRequestDto }>(`/approvals/${enc(id)}`, signal),
    decideApproval: (id: string, b: T.DecideRequest) => post<T.DecideResponse>(`/approvals/${enc(id)}/decide`, b),
    /** SSE stream URL for `pending_changed` events (consumed via `EventSource`). */
    approvalsStreamUrl: () => `${base}/approvals/stream`,
    listChannels: () => get<{ channels: T.NotificationChannelDto[] }>("/notifications/channels"),
    createChannel: (b: T.CreateChannelRequest) =>
      post<{ channel: T.NotificationChannelDto }>("/notifications/channels", b),
    deleteChannel: (id: string) => del(`/notifications/channels/${enc(id)}`),
    testChannel: (id: string) => post<T.ChannelTestResponse>(`/notifications/channels/${enc(id)}/test`),

    // §10 Users, Invites & Bundles
    listUsers: () => get<{ users: T.UserDto[] }>("/users"),
    directory: () => get<T.DirectoryResponse>("/users/directory"),
    listInvites: () => get<{ invites: T.UserInviteDto[] }>("/users/invites"),
    createInvite: (b: T.CreateInviteRequest) => post<T.CreateInviteResponse>("/users/invites", b),
    deleteInvite: (id: string) => del(`/users/invites/${enc(id)}`),
    listBundles: () => get<{ bundles: T.BundleDto[] }>("/bundles"),
    createBundle: (b: T.CreateBundleRequest) => post<{ bundle: T.BundleDto }>("/bundles", b),
    patchBundle: (id: string, b: T.PatchBundleRequest) => patch<{ bundle: T.BundleDto }>(`/bundles/${enc(id)}`, b),
    deleteBundle: (id: string) => del(`/bundles/${enc(id)}`),

    // §6 Audit
    listAudit: (q: T.AuditQuery = {}) => get<T.AuditListResponse>(`/audit${qs(q)}`),
    verifyAudit: () => post<T.AuditVerifyResponse>("/audit/verify"),
  };
}

export type ApiClient = ReturnType<typeof createApiClient>;

/** App-wide client. The StepUpProvider installs the step-up handler at mount. */
export const api: ApiClient = createApiClient();

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return "Unexpected error";
}
