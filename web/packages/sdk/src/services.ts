import type { PatchServiceRequest, ServiceEditPreviewRequest } from "./types.js";

/** The body of `POST /services/:id/edit-preview` for an edit, without its `client_secret`. */
export function serviceEditPreviewRequest(edit: PatchServiceRequest): ServiceEditPreviewRequest {
  const { oauth_client, ...rest } = edit;
  if (!oauth_client) return rest;
  const { client_secret, ...client } = oauth_client;
  return { ...rest, oauth_client: { ...client, ...(client_secret ? { client_secret_withheld: true } : {}) } };
}
