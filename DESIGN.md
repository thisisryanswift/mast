# MAST UI Design System (Admiralty Ledger)

Consult this guide when building or polishing screens in `web/apps/ui`. All color and typography tokens are defined in [index.css](web/apps/ui/src/index.css) and contrast-verified by `src/theme.contrast.test.ts`.

## 1. Visual Direction & Surfaces

- **Palettes:** **Vellum** (default light paper ledger, `#f3ede0` bg / `#faf6ec` surface / `#24425c` accent) and **Slate** (`:root[data-theme="slate"]`, `#0d0f12` bg / `#1d2128` surface / `#f0ede6` accent).
- **Hairline ledger chrome:** use crisp `1px` `border-border` hairlines and `--radius-sm` (`2px`) corners. Reserve the engraved `.plate` utility (hairline + 3px gutter + corner registration ticks) for auth/standing plates and primary focal surfaces—avoid heavy drop shadows, noisy rounded pill stacks, or dashed empty-state boxes.
- **Typography:**
  - `h1` page titles use `font-display` (`Instrument Serif`, normal weight, balanced wrap).
  - `h2`/`h3` headings and body use `font-sans` (`IBM Plex Sans`).
  - IDs, URLs, slugs, hashes, timestamps, and counts use `font-mono` (`IBM Plex Mono` with `tabular-nums`).
- **Semantic status colors:** use `allow` / `ask` / `deny` tokens strictly with their paired `*-ink` (for text) or `*-fill` + `on-*-fill` (for solid buttons) to guarantee WCAG AA contrast in both themes. Prefer quiet inline tinted typography over standalone status dots or loud pill badges.

## 2. Layout & Workbench Geometry

- **Consistent width & shell:** all primary workbenches (`Services`, `Vaults`, `Agents`, `Grants`, `Bundles`, `Users`, `Audit Log`) share the `AppShell` sidebar (`--mast-sidebar-w: 14rem` on desktop) and a unified container width (`max-w-5xl` unless explicitly justified).
- **Two-pane master-detail workbenches:** left index rail + right detail/edit pane bounded cleanly to the viewport height (`calc(100dvh - 5rem)` on desktop) so scrolling happens inside panes rather than overflowing the whole document.
- **Inline creation & editing:** favor inline right-pane creation and display-mirroring inline editing over pop-up modals (modals are reserved for destructive confirmation via `ConfirmDialog` and one-time secret reveal via `ShownOnceDialog`).
- **Terminology:** follow [GLOSSARY.md](GLOSSARY.md) verbatim in every label, button, and empty state (`User`, `Agent`, `Vault`, `Service`, `Credential`, `Grant`, `Policy Rule`, `Approval Request`, `Lease`, `Bundle`, `Audit Event`, `Panic Lock`, `Recovery Kit`). Never mix `Grant` and `Policy` as synonyms in nav or button labels.

## 3. Interaction, Accessibility & Error Discipline

- **Touch targets:** interactive controls must meet **>=44px** hit target on mobile (`<768px`) and **>=24px** on desktop (WCAG 2.2 SC 2.5.8).
- **Focus & sticky chrome:** preserve `:focus-visible` outlines (`outline-accent`) and mobile `scroll-margin-top`/`scroll-margin-bottom` so `Tab` navigation never hides focused controls behind the sticky header or mobile bottom bar.
- **Dialogs & async writes:**
  - Use `ConfirmDialog` ([ConfirmDialog.tsx](web/apps/ui/src/components/ConfirmDialog.tsx)) and let failed promises **reject** into the dialog so errors render inline for retry—never catch and swallow errors to silently close the dialog.
  - Use `useDialogWrite` ([useDialogWrite.ts](web/apps/ui/src/lib/useDialogWrite.ts)) / `AbortController` for cancellable writes and `Loaded` ([Loaded.tsx](web/apps/ui/src/components/Loaded.tsx)) for explicit loading/error/empty states.
  - Disambiguate Users by showing `@username` alongside `display_name` in action buttons and destructive confirmations.
- **Long text & metadata:** wrap long URLs, descriptions, and `JsonBlock` metadata values cleanly (`break-words` / `overflow-wrap: anywhere`) so neither desktop panes nor `375px` mobile viewports ever trigger horizontal overflow (`scrollWidth > innerWidth`).
