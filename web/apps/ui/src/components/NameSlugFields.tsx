import { useState, type ReactNode } from "react";
import { Field, Input } from "./ui/input";
import { slugify } from "@/lib/format";

type NameSlug = { display_name: string; slug: string };

/**
 * Display name and slug. The slug follows the name until the User edits it. That is remembered
 * for as long as the fields are mounted, so render them only while their form is open.
 */
export function NameSlugFields({
  value,
  onChange,
  slugHint,
  slugFixed = false,
}: {
  value: NameSlug;
  onChange: (change: Partial<NameSlug>) => void;
  slugHint?: ReactNode;
  /** The slug already exists and cannot be changed. */
  slugFixed?: boolean;
}) {
  const [slugEdited, setSlugEdited] = useState(false);
  const follows = !slugFixed && !slugEdited;
  return (
    <>
      <Field label="Display name">
        {(id) => (
          <Input
            id={id}
            required
            value={value.display_name}
            onChange={(e) => {
              const display_name = e.target.value;
              onChange(follows ? { display_name, slug: slugify(display_name) } : { display_name });
            }}
          />
        )}
      </Field>
      <Field label="Slug" hint={slugHint}>
        {(id) => (
          <Input
            id={id}
            className="font-mono"
            required
            disabled={slugFixed}
            pattern="[a-z0-9][a-z0-9-]{0,62}"
            value={value.slug}
            onChange={(e) => {
              setSlugEdited(true);
              onChange({ slug: e.target.value });
            }}
          />
        )}
      </Field>
    </>
  );
}
