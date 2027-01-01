import { useEffect, useId, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { useApi } from "@/app/ApiContext";
import { ApiError, errorMessage } from "@/lib/api";
import type { PatchUserRequest, UserDto } from "@/lib/types";
import { useDialogWrite } from "@/lib/useDialogWrite";
import { nameOf } from "./userMeta";

/** Inline profile editor mirroring `UserDetail` inside the right pane (matching Vaults, Bundles & Agents). */
export function EditUserPane({
  user: u,
  isMe,
  onDirtyChange,
  onCancel,
  onSaved,
  onMissing,
}: {
  user: UserDto;
  isMe: boolean;
  onDirtyChange: (dirty: boolean) => void;
  onCancel: () => void;
  onSaved: (user: UserDto) => void;
  onMissing: (label: string, message: string) => void;
}) {
  const api = useApi();
  const sectionRef = useRef<HTMLElement>(null);
  const nameErrId = useId();
  const initialServer = useRef({ display_name: u.display_name, email: u.email ?? "" });

  const [displayName, setDisplayName] = useState(u.display_name);
  const [email, setEmail] = useState(u.email ?? "");
  const [nameTouched, setNameTouched] = useState(false);

  const trimmedName = displayName.trim();
  const trimmedEmail = email.trim();
  const nameChanged = trimmedName !== u.display_name;
  const emailChanged = trimmedEmail !== (u.email ?? "");
  const dirty = nameChanged || emailChanged;
  const nameBlankError = nameTouched && !trimmedName;
  const serverChangedConcurrently =
    dirty && (u.display_name !== initialServer.current.display_name || (u.email ?? "") !== initialServer.current.email);

  useEffect(() => {
    onDirtyChange(dirty);
  }, [dirty, onDirtyChange]);

  const save = useDialogWrite(
    async (signal) => {
      const patch: Record<string, unknown> = {};
      if (nameChanged) patch.display_name = trimmedName;
      if (emailChanged) patch.email = trimmedEmail || null;
      try {
        const res = await api.patchUser(u.id, patch as PatchUserRequest, signal);
        return res.user;
      } catch (e) {
        if (!signal.aborted && e instanceof ApiError && e.status === 404) {
          onMissing(nameOf(u), errorMessage(e));
        }
        throw e;
      }
    },
    {
      onDone: (saved) => onSaved(saved),
    },
  );

  const cancel = () => {
    save.cancel();
    onCancel();
  };

  const cancelRef = useRef(cancel);
  cancelRef.current = cancel;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector('[role="dialog"]')) return;
      const target = e.target;
      if (
        target instanceof Node &&
        target !== document.body &&
        target !== document.documentElement &&
        !sectionRef.current?.contains(target)
      ) {
        return;
      }
      e.stopPropagation();
      cancelRef.current();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  return (
    <section ref={sectionRef} aria-label={`Edit ${u.display_name}`} className="flex flex-col gap-5 p-5 sm:p-6">
      <div className="min-w-0">
        <h3 className="break-words font-display text-[30px] font-normal leading-tight text-fg">
          Edit {u.display_name}
        </h3>
        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted">
          <code className="break-all font-mono">@{u.username}</code>
          <span aria-hidden className="text-border-strong">·</span>
          <span>Username cannot be changed.</span>
        </div>
      </div>

      <form
        aria-label={`Edit profile for ${nameOf(u)}`}
        className="flex flex-col gap-4 border-t border-border/70 pt-4"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          setNameTouched(true);
          if (!trimmedName || !dirty) return;
          void save.run();
        }}
      >
        {save.error && <Alert tone="danger">{save.error}</Alert>}
        {serverChangedConcurrently && (
          <Alert tone="warning">
            This User was updated elsewhere while you were editing. Saving will overwrite those changes.
          </Alert>
        )}

        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Display name">
            {(id) => (
              <>
                <Input
                  id={id}
                  value={displayName}
                  onChange={(e) => {
                    setNameTouched(true);
                    setDisplayName(e.target.value);
                  }}
                  maxLength={128}
                  required
                  autoFocus
                  aria-invalid={nameBlankError || undefined}
                  aria-describedby={nameBlankError ? nameErrId : undefined}
                />
                {nameBlankError && (
                  <p id={nameErrId} role="alert" className="text-xs font-medium text-deny-ink">
                    Display name is required.
                  </p>
                )}
              </>
            )}
          </Field>
          <Field label="Email (optional)" hint="Leave blank to remove.">
            {(id) => (
              <Input
                id={id}
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@example.com"
              />
            )}
          </Field>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border/70 pt-4">
          {isMe ? (
            <p className="text-xs text-muted">
              Manage 2FA, Passkeys, password, and appearance in{" "}
              <Link to="/account" className="font-medium text-fg underline underline-offset-2 hover:text-accent">
                Account &amp; Security
              </Link>
              .
            </p>
          ) : (
            <span className="text-xs text-muted">Changes take effect immediately.</span>
          )}
          <div className="flex items-center gap-2">
            <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-8" onClick={cancel}>
              Cancel
            </Button>
            <Button
              size="sm"
              variant="primary"
              type="submit"
              className="min-h-11 sm:min-h-8"
              disabled={!dirty || !trimmedName}
              loading={save.pending}
            >
              Save changes
            </Button>
          </div>
        </div>
      </form>
    </section>
  );
}
