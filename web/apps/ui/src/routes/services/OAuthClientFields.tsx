import type { ReactNode } from "react";
import { Field, Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { splitList } from "@/lib/format";
import type { OAuthClientInput } from "@/lib/types";

/** A pre-registered OAuth client as typed. */
export type OAuthClientForm = {
  client_id: string;
  client_secret: string;
  scopes: string;
  token_auth_method: "post" | "basic";
  authorize_url: string;
  token_url: string;
  issuer: string;
};

/** The request for `form`. What was left blank is omitted, so that the server's default applies. */
export function oauthClientInput(form: OAuthClientForm): OAuthClientInput {
  const scopes = splitList(form.scopes);
  const [authorize_url, token_url, issuer] = [form.authorize_url.trim(), form.token_url.trim(), form.issuer.trim()];
  return {
    client_id: form.client_id.trim(),
    ...(form.client_secret ? { client_secret: form.client_secret } : {}),
    ...(scopes.length ? { scopes } : {}),
    ...(authorize_url ? { authorize_url } : {}),
    ...(token_url ? { token_url } : {}),
    ...(issuer ? { issuer } : {}),
    ...(form.token_auth_method === "basic" ? { token_auth_method: "basic" as const } : {}),
  };
}

/** Fields of a pre-registered OAuth client, for a two-column grid. */
export function OAuthClientFields({
  value,
  onChange,
  clientIdLabel = "Client ID",
  clientIdRequired,
  secret,
}: {
  value: OAuthClientForm;
  onChange: (change: Partial<OAuthClientForm>) => void;
  clientIdLabel?: string;
  clientIdRequired?: boolean;
  /** Replaces the plain secret field, for a client that may already have one stored. */
  secret?: ReactNode;
}) {
  return (
    <>
      <Field label={clientIdLabel}>
        {(id) => <Input id={id} required={clientIdRequired} value={value.client_id} onChange={(e) => onChange({ client_id: e.target.value })} />}
      </Field>
      {secret ?? (
        <Field label="Client secret (optional)">
          {(id) => <Input id={id} type="password" autoComplete="off" value={value.client_secret} onChange={(e) => onChange({ client_secret: e.target.value })} />}
        </Field>
      )}
      <Field label="Scopes" hint="Space or comma separated">
        {(id) => <Input id={id} value={value.scopes} onChange={(e) => onChange({ scopes: e.target.value })} />}
      </Field>
      <Field label="Token auth method">
        {(id) => (
          <Select id={id} value={value.token_auth_method} onChange={(e) => onChange({ token_auth_method: e.target.value as "post" | "basic" })}>
            <option value="post">POST body (default)</option>
            <option value="basic">HTTP Basic</option>
          </Select>
        )}
      </Field>
      <Field label="Authorize URL (optional)">
        {(id) => <Input id={id} type="url" value={value.authorize_url} onChange={(e) => onChange({ authorize_url: e.target.value })} />}
      </Field>
      <Field label="Token URL (optional)">
        {(id) => <Input id={id} type="url" value={value.token_url} onChange={(e) => onChange({ token_url: e.target.value })} />}
      </Field>
      <Field label="Expected issuer (optional)" className="sm:col-span-2">
        {(id) => <Input id={id} type="url" placeholder="https://accounts.example.com" value={value.issuer} onChange={(e) => onChange({ issuer: e.target.value })} />}
      </Field>
    </>
  );
}
