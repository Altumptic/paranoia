import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { useStore, type Toast } from "../store";

/**
 * Notices in the bottom-right corner. Information and success notes come and go on their own (the store
 * removes them). Errors stay until they are dismissed, in an alert region, so a slow reader or a
 * screen-magnifier user does not lose them.
 */
export function Toasts() {
  const toasts = useStore((s) => s.toasts);
  const [errors, setErrors] = useState<Toast[]>([]);
  const seen = useRef(new Set<number>());

  useEffect(() => {
    const fresh = toasts.filter((t) => t.kind === "error" && !seen.current.has(t.id));
    if (!fresh.length) return;
    for (const t of fresh) seen.current.add(t.id);
    setErrors((e) => [...e, ...fresh].slice(-5));
  }, [toasts]);

  const notes = toasts.filter((t) => t.kind !== "error");
  return (
    <div className="toasts">
      <div className="toast-stack" role="alert">
        {errors.map((t) => (
          <div key={t.id} className="toast toast-error">
            <AlertTriangle size={15} aria-hidden="true" />
            <span className="toast-text">{t.text}</span>
            <button className="icon-btn toast-close" aria-label="Dismiss" title="Dismiss" onClick={() => setErrors((e) => e.filter((x) => x.id !== t.id))}>
              <X size={13} />
            </button>
          </div>
        ))}
      </div>
      <div className="toast-stack" role="status" aria-live="polite">
        {notes.map((t) => (
          <div key={t.id} className={`toast toast-${t.kind}`}>
            {t.kind === "success" ? <CheckCircle2 size={15} aria-hidden="true" /> : <Info size={15} aria-hidden="true" />}
            <span className="toast-text">{t.text}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
