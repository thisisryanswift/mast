// WebAuthn / Passkey helpers: base64url <-> ArrayBuffer conversion and JSON
// (de)serialization of creation/request options and resulting credentials.

export function base64urlToBuffer(input: string): ArrayBuffer {
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

export function bufferToBase64url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function isWebAuthnAvailable(): boolean {
  return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function" && !!navigator.credentials;
}

type JsonDescriptor = { id: string; type: string; transports?: string[] };

function decodeDescriptors(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(list)) return undefined;
  return (list as JsonDescriptor[]).map((d) => ({
    ...d,
    type: "public-key" as const,
    id: base64urlToBuffer(d.id),
    transports: d.transports as AuthenticatorTransport[] | undefined,
  }));
}

/** Server JSON → PublicKeyCredentialCreationOptions (decodes challenge, user.id, excludeCredentials). */
export function decodeCreationOptions(json: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const o = json as Record<string, unknown> & {
    challenge: string;
    user: { id: string; name: string; displayName: string };
  };
  return {
    ...(o as unknown as PublicKeyCredentialCreationOptions),
    challenge: base64urlToBuffer(o.challenge),
    user: { ...o.user, id: base64urlToBuffer(o.user.id) },
    excludeCredentials: decodeDescriptors(o.excludeCredentials),
  };
}

/** Server JSON → PublicKeyCredentialRequestOptions (decodes challenge, allowCredentials). */
export function decodeRequestOptions(json: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  const o = json as Record<string, unknown> & { challenge: string };
  return {
    ...(o as unknown as PublicKeyCredentialRequestOptions),
    challenge: base64urlToBuffer(o.challenge),
    allowCredentials: decodeDescriptors(o.allowCredentials),
  };
}

export type RegistrationCredentialJson = {
  id: string;
  rawId: string;
  type: string;
  response: { clientDataJSON: string; attestationObject: string; transports?: string[] };
  clientExtensionResults: AuthenticationExtensionsClientOutputs;
  authenticatorAttachment?: string | null;
};

export type AssertionCredentialJson = {
  id: string;
  rawId: string;
  type: string;
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle: string | null;
  };
  clientExtensionResults: AuthenticationExtensionsClientOutputs;
  authenticatorAttachment?: string | null;
};

export function encodeRegistration(cred: PublicKeyCredential): RegistrationCredentialJson {
  const r = cred.response as AuthenticatorAttestationResponse;
  return {
    id: cred.id,
    rawId: bufferToBase64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: bufferToBase64url(r.clientDataJSON),
      attestationObject: bufferToBase64url(r.attestationObject),
      transports: typeof r.getTransports === "function" ? r.getTransports() : undefined,
    },
    clientExtensionResults: cred.getClientExtensionResults(),
    authenticatorAttachment: cred.authenticatorAttachment,
  };
}

export function encodeAssertion(cred: PublicKeyCredential): AssertionCredentialJson {
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: bufferToBase64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: bufferToBase64url(r.clientDataJSON),
      authenticatorData: bufferToBase64url(r.authenticatorData),
      signature: bufferToBase64url(r.signature),
      userHandle: r.userHandle ? bufferToBase64url(r.userHandle) : null,
    },
    clientExtensionResults: cred.getClientExtensionResults(),
    authenticatorAttachment: cred.authenticatorAttachment,
  };
}

/** Some servers (webauthn-rs) wrap options as `{ publicKey: {...} }`; accept both shapes. */
function unwrap(json: Record<string, unknown>): Record<string, unknown> {
  const inner = json["publicKey"];
  return inner && typeof inner === "object" ? (inner as Record<string, unknown>) : json;
}

export async function createPasskey(options: Record<string, unknown>): Promise<RegistrationCredentialJson> {
  const cred = (await navigator.credentials.create({
    publicKey: decodeCreationOptions(unwrap(options)),
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("Passkey registration was cancelled");
  return encodeRegistration(cred);
}

export async function getPasskeyAssertion(options: Record<string, unknown>): Promise<AssertionCredentialJson> {
  const cred = (await navigator.credentials.get({
    publicKey: decodeRequestOptions(unwrap(options)),
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("Passkey verification was cancelled");
  return encodeAssertion(cred);
}
