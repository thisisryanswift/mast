/**
 * Safe same-origin return paths for `/login?next=…`, `/step-up?next=…`, and OIDC SSO.
 * Rejects protocol-relative (`//`) or unknown targets so `next` can never be an open redirect.
 */
export function consentReturnPath(search: string): string | null {
  return validConsentPath(new URLSearchParams(search).get("next"));
}

const validConsentPath = (path: unknown): string | null =>
  typeof path === "string" && path.startsWith("/oauth2/authorize?") && !path.startsWith("//") ? path : null;

/** Pages that single sign-on or step-up may return to: OAuth consent, CLI login, or an Approval deep link. */
export const validReturnPath = (path: unknown): string | null => {
  if (typeof path !== "string" || path.startsWith("//")) return null;
  if (path.startsWith("/cli-login?")) return path;
  if (path.startsWith("/approve/") && !path.includes("://")) return path;
  return validConsentPath(path);
};

const PENDING_CONSENT = "mast:pending-consent";
/** Matches the server's lifetime for a pending OIDC login. */
const PENDING_CONSENT_TTL_MS = 5 * 60_000;

/**
 * Single sign-on leaves the page and always returns to `/vaults` (or `/login?oidc=…` on
 * failure), so the originating consent, CLI login, or approval page waits in session storage.
 * Passing `null` forgets an earlier one.
 */
export function rememberConsent(path: string | null): void {
  try {
    if (path) sessionStorage.setItem(PENDING_CONSENT, JSON.stringify({ path, at: Date.now() }));
    else sessionStorage.removeItem(PENDING_CONSENT);
  } catch {
    /* storage unavailable: the User lands on /vaults */
  }
}

/** The consent, CLI login, or approval page a recent single sign-on started from, if any. */
export function pendingConsent(): string | null {
  try {
    const saved = JSON.parse(sessionStorage.getItem(PENDING_CONSENT) ?? "null") as { path?: unknown; at?: unknown } | null;
    const fresh = typeof saved?.at === "number" && Date.now() - saved.at < PENDING_CONSENT_TTL_MS;
    return fresh ? validReturnPath(saved?.path) : null;
  } catch {
    return null;
  }
}

/** Full page load, which also reaches server-rendered pages outside the SPA router. */
export function leaveSpa(path: string): void {
  window.location.assign(path);
}
