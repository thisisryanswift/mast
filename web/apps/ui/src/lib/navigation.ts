/**
 * The server sends signed-out Users from its OAuth consent page to `/login?next=<path>`.
 * Only that same-origin, server-rendered page is a valid target, so `next` can never
 * become an open redirect.
 */
export function consentReturnPath(search: string): string | null {
  return validConsentPath(new URLSearchParams(search).get("next"));
}

const validConsentPath = (path: unknown): string | null =>
  typeof path === "string" && path.startsWith("/oauth2/authorize?") ? path : null;

/** Pages that single sign-on may return to: the consent page, and approving a CLI login. */
const validReturnPath = (path: unknown): string | null =>
  typeof path === "string" && path.startsWith("/cli-login?") ? path : validConsentPath(path);

const PENDING_CONSENT = "mast:pending-consent";
/** Matches the server's lifetime for a pending OIDC login. */
const PENDING_CONSENT_TTL_MS = 5 * 60_000;

/**
 * Single sign-on leaves the page and always returns to `/vaults` (or `/login?oidc=…` on
 * failure), so the consent or CLI login page waits in this tab's session storage meanwhile.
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

/** The consent or CLI login page a recent single sign-on started from, if any. */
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
