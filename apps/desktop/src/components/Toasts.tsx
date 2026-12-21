import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { useT } from "../i18n";
import { useStore, type Toast } from "../store";

/**
 * Notices in the bottom-right corner. Information and success notes come and go on their own (the store
 * removes them). Errors stay until they are dismissed, in an alert region, so a slow reader or a
 * screen-magnifier user does not lose them.
 */
export function Toasts() {
  const t = useT();
  const toasts = useStore((s) => s.toasts);
  const [errors, setErrors] = useState<Toast[]>([]);
  const seen = useRef(new Set<number>());

  useEffect(() => {
    const fresh = toasts.filter((n) => n.kind === "error" && !seen.current.has(n.id));
    if (!fresh.length) return;
    for (const n of fresh) seen.current.add(n.id);
    setErrors((e) => [...e, ...fresh].slice(-5));
  }, [toasts]);

  const notes = toasts.filter((n) => n.kind !== "error");
  return (
    <div className="toasts">
      <div className="toast-stack" role="alert">
        {errors.map((n) => (
          <div key={n.id} className="toast toast-error">
            <AlertTriangle size={15} aria-hidden="true" />
            <span className="toast-text">{n.text}</span>
            <button className="icon-btn toast-close" aria-label={t("common.dismiss")} title={t("common.dismiss")} onClick={() => setErrors((e) => e.filter((x) => x.id !== n.id))}>
              <X size={13} aria-hidden="true" />
            </button>
          </div>
        ))}
      </div>
      <div className="toast-stack" role="status" aria-live="polite">
        {notes.map((n) => (
          <div key={n.id} className={`toast toast-${n.kind}`}>
            {n.kind === "success" ? <CheckCircle2 size={15} aria-hidden="true" /> : <Info size={15} aria-hidden="true" />}
            <span className="toast-text">{n.text}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
