import { describe, expect, it } from "vitest";
import { base64urlToBuffer, bufferToBase64url, decodeCreationOptions, decodeRequestOptions } from "./webauthn";

describe("webauthn base64url helpers", () => {
  it("round-trips arbitrary bytes without padding or +/ characters", () => {
    const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255, 62, 63]);
    const enc = bufferToBase64url(bytes);
    expect(enc).not.toMatch(/[+/=]/);
    expect(new Uint8Array(base64urlToBuffer(enc))).toEqual(bytes);
  });

  it("decodes binary fields in creation and request options", () => {
    const challenge = bufferToBase64url(new Uint8Array([9, 8, 7]));
    const userId = bufferToBase64url(new Uint8Array([1, 2]));
    const create = decodeCreationOptions({
      challenge,
      rp: { name: "MAST" },
      user: { id: userId, name: "ada", displayName: "Ada" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [{ id: userId, type: "public-key" }],
    });
    expect(new Uint8Array(create.challenge as ArrayBuffer)).toEqual(new Uint8Array([9, 8, 7]));
    expect(new Uint8Array(create.user.id as ArrayBuffer)).toEqual(new Uint8Array([1, 2]));
    expect(create.excludeCredentials?.[0]?.id).toBeInstanceOf(ArrayBuffer);

    const req = decodeRequestOptions({ challenge, allowCredentials: [{ id: userId, type: "public-key" }] });
    expect(new Uint8Array(req.allowCredentials![0]!.id as ArrayBuffer)).toEqual(new Uint8Array([1, 2]));
  });
});
