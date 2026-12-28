import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { pendingConsent, rememberConsent } from "./navigation";

const consent = "/oauth2/authorize?client_id=c";

describe("pendingConsent", () => {
  beforeEach(() => sessionStorage.clear());
  afterEach(() => vi.useRealTimers());

  it("expires with the server's pending login", () => {
    vi.useFakeTimers();
    rememberConsent(consent);
    expect(pendingConsent()).toBe(consent);
    vi.advanceTimersByTime(5 * 60_000);
    expect(pendingConsent()).toBeNull();
  });

  it("also resumes approving a CLI login", () => {
    rememberConsent("/cli-login?id=x&code=y");
    expect(pendingConsent()).toBe("/cli-login?id=x&code=y");
  });

  it("rejects other stored targets", () => {
    rememberConsent("https://evil.example.test/oauth2/authorize?x");
    expect(pendingConsent()).toBeNull();
    sessionStorage.setItem("mast:pending-consent", "not json");
    expect(pendingConsent()).toBeNull();
  });
});
