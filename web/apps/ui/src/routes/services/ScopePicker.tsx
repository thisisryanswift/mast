import { useEffect, useId, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Loader2, ShieldAlert } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { useApi } from "@/app/ApiContext";
import { ApiError, errorMessage } from "@/lib/api";
import type { OAuthMetadataResponse, ServiceDto } from "@/lib/types";

/** RFC 6749 scope-token, as the server checks it. */
const SCOPE = /^[\x21\x23-\x5B\x5D-\x7E]{1,256}$/;
/** The server's limits for one request. The second is for the space-separated list. */
const MAX_SCOPES = 256;
const MAX_BYTES = 8192;

type Mode = "default" | "custom";

const NONE: ReadonlySet<string> = new Set();

const splitScopes = (text: string) => text.split(/[\s,]+/).filter(Boolean);

const plural = (n: number) => `${n} scope${n === 1 ? "" : "s"}`;

/**
 * Which scopes to request for one Service. Mount it per Service (`key={service.id}`): the choice
 * and the provider's scopes belong to that Service, and unmounting drops a pending request.
 * `onReload` receives the Service again after someone else changed it.
 */
export function useScopeSelection(service: ServiceDto, onReload: (service: ServiceDto) => void) {
  const api = useApi();
  const [mode, setMode] = useState<Mode>("default");
  // `null` until the User chooses anything: the starting choice then follows the metadata.
  const [picked, setPicked] = useState<ReadonlySet<string> | null>(null);
  const [extra, setExtra] = useState("");
  const [metadata, setMetadata] = useState<OAuthMetadataResponse | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  // Set once the server says that the Service changed under this dialog, until all is reloaded.
  const [conflict, setConflict] = useState<string | null>(null);
  // Chosen before Custom was last entered, while it was unknown which scopes are sensitive.
  const [unreviewed, setUnreviewed] = useState<ReadonlySet<string>>(NONE);
  // `null` until the section is first opened, so that plain connections contact no provider early.
  const [request, setRequest] = useState<{ reload: boolean } | null>(null);

  useEffect(() => {
    if (!request) return;
    const controller = new AbortController();
    const { signal } = controller;
    setMetadata(null);
    setLoadError(null);
    const load = async () => {
      const fresh = request.reload ? (await api.getService(service.id)).service : null;
      if (signal.aborted) return;
      const found = await api.oauthMetadata(service.id, signal);
      if (signal.aborted) return;
      if (fresh) onReload(fresh);
      setConflict(null);
      setMetadata(found);
    };
    load().catch((e: unknown) => {
      if (signal.aborted) return;
      setLoadError(errorMessage(e));
      if (e instanceof ApiError && e.status === 409) {
        // Whatever was chosen was meant for the Service as it was.
        setConflict(errorMessage(e));
        setPicked(null);
        setExtra("");
        setUnreviewed(NONE);
      }
    });
    return () => controller.abort();
  }, [api, service.id, request, onReload]);

  const truncated = metadata?.configured_scopes_truncated ?? false;
  const configured = useMemo(
    () => metadata?.configured_scopes ?? service.oauth_client?.scopes ?? [],
    [metadata, service.oauth_client],
  );
  const sensitive = useMemo(() => new Set(metadata?.sensitive_scopes), [metadata]);
  const supported = useMemo(() => new Set(metadata?.scopes_supported), [metadata]);
  const listed = useMemo(
    () => (metadata ? [...new Set([...metadata.scopes_supported, ...metadata.configured_scopes])] : []),
    [metadata],
  );
  // Sensitive scopes, and scopes the server could not classify, start unchecked. A static client
  // that already names its scopes starts from those, not from everything the provider has.
  const checked = useMemo(() => {
    if (picked) return picked;
    const own = new Set(metadata?.configured_scopes);
    const unconfigured = own.size === 0 && !truncated;
    return new Set([...supported].filter((s) => !sensitive.has(s) && (unconfigured || own.has(s))));
  }, [picked, metadata, truncated, supported, sensitive]);

  const typed = useMemo(() => new Set(splitScopes(extra)), [extra]);
  /** Unselects listed scopes, however they were selected. */
  const remove = (gone: ReadonlySet<string>) => {
    if ([...typed].some((s) => gone.has(s))) setExtra([...typed].filter((s) => !gone.has(s)).join(" "));
    return new Set([...checked].filter((s) => !gone.has(s)));
  };

  // The answer that says which scopes are sensitive also applies to what was chosen before
  // Custom was entered again. Done while rendering, so that they are never shown selected.
  const classified = !!metadata && !metadata.discovery_error;
  if (classified && unreviewed.size) {
    setPicked(remove(new Set([...unreviewed].filter((s) => sensitive.has(s)))));
    setUnreviewed(NONE);
  }
  const invalid = [...typed].filter((s) => !SCOPE.test(s));
  // A listed scope counts as selected whether it was checked or typed, and every control below
  // changes both, so none of them can leave it behind.
  const selected = new Set(listed.filter((s) => checked.has(s) || typed.has(s)));
  const added = [...typed].filter((s) => !listed.includes(s));
  const chosen = [...selected, ...added];
  const bytes = chosen.join(" ").length;
  const loading = !!request && !metadata && !loadError;

  let problem: string | null = null;
  if (conflict) problem = loading ? "Reloading the Service…" : "Reload the Service before starting.";
  else if (mode === "custom") {
    // The checklist is about to change, and with it what would be requested.
    if (loading) problem = "Loading the provider’s scopes…";
    else if (invalid.length) problem = `Not a valid scope: ${invalid[0]}`;
    else if (!chosen.length) problem = "Choose at least one scope, or use the provider default.";
    else if (chosen.length > MAX_SCOPES)
      problem = `Choose at most ${MAX_SCOPES} scopes. ${chosen.length} are chosen.`;
    else if (bytes > MAX_BYTES)
      problem = `The chosen scopes are too long together: ${bytes} of ${MAX_BYTES} characters.`;
  }

  let summary: string;
  if (conflict) {
    summary = "Nothing can be requested yet";
  } else if (mode === "default") {
    summary = truncated
      ? "Requesting every scope configured on this OAuth client, including some that cannot be shown"
      : configured.length
        ? `Requesting the ${plural(configured.length)} configured on this OAuth client`
        : "Requesting the provider’s default scopes";
  } else {
    const risky = chosen.filter((s) => sensitive.has(s)).length;
    summary = [
      listed.length
        ? `Requesting ${selected.size} of ${plural(listed.length)}${added.length ? ` + ${added.length} added` : ""}`
        : `Requesting ${plural(chosen.length)}`,
      ...(risky ? [`${risky} sensitive included`] : []),
      ...(sensitive.size > risky ? [`${sensitive.size - risky} sensitive excluded`] : []),
    ].join(" · ");
  }

  return {
    mode,
    /** Custom always starts without sensitive scopes, also the second time. */
    setMode: (next: Mode) => {
      if (next === "custom" && mode !== "custom" && picked) {
        if (classified) setPicked(remove(sensitive));
        else setUnreviewed(new Set([...checked, ...typed]));
      }
      setMode(next);
    },
    metadata,
    loading,
    loadError,
    conflict,
    load: () => setRequest((r) => r ?? { reload: false }),
    retry: () => setRequest({ reload: false }),
    /** After a `conflict`: fetches the Service again too. */
    reload: () => setRequest({ reload: true }),
    configured,
    truncated,
    listed,
    supported,
    sensitive,
    selected,
    /** Checks or unchecks some of the listed scopes and leaves the others alone. */
    pick: (scopes: string[], on: (scope: string) => boolean) => {
      const next = remove(new Set(scopes.filter((s) => !on(s))));
      for (const s of scopes) if (on(s)) next.add(s);
      setPicked(next);
      setUnreviewed(new Set([...unreviewed].filter((s) => !scopes.includes(s))));
    },
    extra,
    /** Typing is a choice too: scopes that arrive later must not be added to it. */
    setExtra: (text: string) => {
      setPicked(checked);
      setExtra(text);
      // A name that is removed and typed again was chosen just now.
      const kept = new Set([...checked, ...splitScopes(text)]);
      setUnreviewed(new Set([...unreviewed].filter((s) => kept.has(s))));
    },
    invalid,
    summary,
    problem,
    /** `undefined` asks for the default. Never empty: `problem` is set instead. */
    scopes: mode === "custom" ? chosen : undefined,
  };
}

export type ScopeSelection = ReturnType<typeof useScopeSelection>;

const MODES: { key: Mode; label: string }[] = [
  { key: "default", label: "Provider default" },
  { key: "custom", label: "Custom scopes" },
];

export function ScopePicker({ selection: s }: { selection: ScopeSelection }) {
  const [open, setOpen] = useState(false);
  const panelId = useId();
  const Chevron = open ? ChevronDown : ChevronRight;
  const hints: Record<Mode, string> = {
    default: s.configured.length
      ? `Requests the scopes configured on this OAuth client${s.truncated ? ", including some not shown" : ""}: ${s.configured.join(", ")}`
      : s.truncated
        ? "Requests the scopes configured on this OAuth client, which cannot be shown."
        : "Names no scopes, so the provider decides what to offer or grant.",
    custom: "Requests only the scopes you choose. Sensitive ones start unchecked.",
  };

  return (
    <div className="rounded-sm border border-border/80 bg-bg/50">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        onClick={() => {
          setOpen(!open);
          s.load();
        }}
        className="flex w-full items-center gap-2 px-3 py-2.5 text-left text-sm font-medium text-fg hover:bg-surface/60"
      >
        <Chevron className="h-4 w-4 shrink-0 text-muted" aria-hidden />
        <span>Scope selection</span>
        <span className="ml-auto text-xs font-normal text-muted">
          {s.mode === "custom" ? "Custom scopes" : "Optional"}
        </span>
      </button>
      {open && (
        <div id={panelId} className="flex flex-col gap-3 border-t border-border/80 p-3">
          <fieldset className="flex flex-col gap-2">
            <legend className="sr-only">Scopes to request</legend>
            {MODES.map(({ key, label }) => (
              <label key={key} className="flex items-start gap-2 text-sm">
                <input
                  type="radio"
                  name={`${panelId}-mode`}
                  className="mt-1"
                  checked={s.mode === key}
                  onChange={() => s.setMode(key)}
                  aria-labelledby={`${panelId}-${key}-label`}
                  aria-describedby={`${panelId}-${key}`}
                />
                <span className="flex min-w-0 flex-col">
                  <span id={`${panelId}-${key}-label`} className="font-medium">
                    {label}
                  </span>
                  <span id={`${panelId}-${key}`} className="break-words text-[13px] text-muted">
                    {hints[key]}
                  </span>
                </span>
              </label>
            ))}
          </fieldset>
          {s.truncated && (
            <Alert tone="warning" title="Some configured scopes are not shown">
              They are invalid or beyond the limit of {MAX_SCOPES} scopes. The default still includes them. Choose
              custom scopes, or correct the list by editing the Service.
            </Alert>
          )}
          {s.mode === "custom" && <CustomScopes selection={s} />}
        </div>
      )}
    </div>
  );
}

function CustomScopes({ selection: s }: { selection: ScopeSelection }) {
  const [search, setSearch] = useState("");
  const term = search.trim().toLowerCase();
  const shown = term ? s.listed.filter((scope) => scope.toLowerCase().includes(term)) : s.listed;
  const safe = (scope: string) => s.supported.has(scope) && !s.sensitive.has(scope);
  // The dialog itself reports a conflict, and scopes entered by hand do not get around it.
  const failure = s.conflict ? null : (s.loadError ?? s.metadata?.discovery_error);

  return (
    <>
      {s.loading && (
        <p role="status" className="flex items-center gap-2 text-sm text-muted">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading the provider’s scopes…
        </p>
      )}
      {failure && (
        <Alert tone="warning" title="The provider’s scopes could not be loaded">
          <p>{failure}. You can still enter scopes below.</p>
          <Button size="sm" variant="ghost" className="-ml-3" onClick={s.retry}>
            Try again
          </Button>
        </Alert>
      )}
      {s.metadata && !failure && !s.metadata.scopes_supported.length && (
        <p className="text-sm text-muted">This provider does not list its scopes. Enter the ones you need below.</p>
      )}
      {s.listed.length > 0 && (
        <div className="flex flex-col gap-2">
          <Input
            type="search"
            aria-label="Search scopes"
            placeholder="Search scopes"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          {/* Only the scopes in view change, so a search never checks something unseen. */}
          <div className="flex flex-wrap gap-1.5">
            {s.supported.size > 0 && (
              <Button size="sm" onClick={() => s.pick(shown, safe)}>
                Select non-sensitive
              </Button>
            )}
            <Button size="sm" onClick={() => s.pick(shown, () => true)}>
              Select all
            </Button>
            <Button size="sm" variant="ghost" onClick={() => s.pick(shown, () => false)}>
              Clear
            </Button>
            {term && <span className="self-center text-xs text-muted">Applies to the scopes shown</span>}
          </div>
          <ul aria-label="Scopes" className="max-h-56 divide-y divide-border overflow-y-auto rounded-sm border border-border">
            {shown.map((scope) => (
              <li key={scope}>
                <label className="flex items-center gap-2 px-3 py-2 text-sm">
                  <input
                    type="checkbox"
                    checked={s.selected.has(scope)}
                    onChange={(e) => s.pick([scope], () => e.target.checked)}
                  />
                  <code className="min-w-0 flex-1 break-all font-mono text-[13px]">{scope}</code>{" "}
                  {s.sensitive.has(scope) && (
                    <Badge tone="ask">
                      <ShieldAlert className="h-3 w-3" aria-hidden /> Sensitive
                    </Badge>
                  )}
                  {!s.supported.has(scope) && <Badge>Configured, not listed</Badge>}
                </label>
              </li>
            ))}
            {!shown.length && <li className="px-3 py-2 text-sm text-muted">No scopes match.</li>}
          </ul>
          {s.sensitive.size > 0 && (
            <p className="text-[13px] text-muted">
              “Sensitive” is a hint based on the scope’s name. Check the provider’s documentation if unsure.
            </p>
          )}
        </div>
      )}
      <Field label="Additional scopes" hint="Space or comma separated, for scopes the provider does not list">
        {(id) => (
          <Input
            id={id}
            className="font-mono"
            placeholder="offline_access"
            autoComplete="off"
            spellCheck={false}
            value={s.extra}
            onChange={(e) => s.setExtra(e.target.value)}
            aria-invalid={s.invalid.length > 0 || undefined}
          />
        )}
      </Field>
    </>
  );
}
