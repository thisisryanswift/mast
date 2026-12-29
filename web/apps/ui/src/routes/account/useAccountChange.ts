import { useState } from "react";
import { errorMessage } from "@/lib/api";

/**
 * Runs changes to how the User signs in, one at a time from the User's view: they share one
 * pending state, one error and one notice, and starting another clears the last outcome.
 */
export function useAccountChange() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const attempt = async (change: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await change();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return { busy, error, notice, setError, setNotice, attempt };
}
