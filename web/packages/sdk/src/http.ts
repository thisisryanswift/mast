import { MastSdkError } from "./errors.js";

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export type HttpOptions = {
  /** Origin of the MAST server, e.g. `https://mast.example.com`. Empty string = same origin. */
  baseUrl: string;
  /** Override `fetch` (tests, custom agents). Defaults to `globalThis.fetch`. */
  fetch?: FetchLike;
};

export function normalizeBaseUrl(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, "");
}

export function resolveFetch(f?: FetchLike): FetchLike {
  if (f) return f;
  if (typeof globalThis.fetch !== "function") {
    throw new Error("@mast/sdk requires a global fetch (Node 18+, Deno, Bun, or a browser) or an explicit `fetch` option");
  }
  return (input, init) => globalThis.fetch(input, init);
}

export const enc = encodeURIComponent;

/** Parse a JSON 2xx body (204/empty → undefined) or throw `MastSdkError` for non-2xx. */
export async function readJson<R>(res: Response): Promise<R> {
  if (!res.ok) throw await MastSdkError.fromResponse(res);
  if (res.status === 204) return undefined as R;
  const text = await res.text();
  if (!text) return undefined as R;
  try {
    return JSON.parse(text) as R;
  } catch {
    throw new MastSdkError(res.status, "invalid_response", "Server returned a non-JSON response");
  }
}

export function query(params: Record<string, string | number | boolean | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}
