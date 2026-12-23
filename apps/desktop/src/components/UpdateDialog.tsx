import { useEffect, useRef, useState } from "react";

import { desktop, type UpdateResult } from "../engine/client";
import { useT } from "../i18n";
import { useStore } from "../store";
import { useModal } from "./useModal";

/**
 * Help → Check for updates. Nothing leaves the machine until "Check now" is pressed; then the app
 * asks GitHub's public release list once and shows the answer. It never downloads or installs:
 * the release page opens in the browser, and the download is verified like any other (VERIFY.md).
 */
export function UpdateDialog() {
  const t = useT();
  const open = useStore((s) => s.updateOpen);
  const [state, setState] = useState<{ kind: "idle" } | { kind: "busy" } | { kind: "done"; r: UpdateResult } | { kind: "error"; message: string }>({ kind: "idle" });
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open && !!desktop);

  useEffect(() => {
    if (!open) return;
    setState({ kind: "idle" });
    const key = (e: KeyboardEvent) => e.key === "Escape" && useStore.getState().set("updateOpen", false);
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [open]);

  if (!open || !desktop) return null;
  const close = () => useStore.getState().set("updateOpen", false);
  const check = () => {
    setState({ kind: "busy" });
    desktop!
      .checkForUpdates()
      .then((r) => setState({ kind: "done", r }))
      .catch((e: unknown) => setState({ kind: "error", message: String((e as Error)?.message ?? e).replace(/^Error invoking remote method '[^']+': (Error: )?/, "") }));
  };

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal update" role="dialog" aria-modal="true" aria-labelledby="update-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="update-title">
          {t("dlg.update.title")}
        </h2>
        <p className="muted small">
          {t("dlg.update.intro", { version: __APP_VERSION__ })}
        </p>
        <div className="update-result" aria-live="polite">
          {state.kind === "busy" && <span className="muted">{t("dlg.update.busy")}</span>}
          {state.kind === "error" && <span className="update-bad">{state.message}</span>}
          {state.kind === "done" && state.r.status === "newer" && (
            <>
              <strong>
                {t("dlg.update.available", { version: state.r.version })}
              </strong>
              {state.r.published && <span className="muted small"> {t("dlg.update.published", { date: state.r.published })}</span>}
              <div>
                <a href={state.r.url} target="_blank" rel="noreferrer">
                  {t("dlg.update.open")}
                </a>
                <span className="muted small"> {t("dlg.update.verify")}</span>
              </div>
            </>
          )}
          {state.kind === "done" && state.r.status === "current" && (
            <strong>
              {t("dlg.update.current", { version: state.r.version })}
            </strong>
          )}
          {state.kind === "done" && state.r.status === "ahead" && (
            <span>
              {t("dlg.update.ahead", { current: state.r.current, version: state.r.version })}
            </span>
          )}
        </div>
        <div className="modal-actions">
          <span className="muted small">{t("dlg.escClose")}</span>
          <button className="btn sm" onClick={close}>
            {t("common.close")}
          </button>
          <button className="btn sm primary" onClick={check} disabled={state.kind === "busy"}>
            {state.kind === "done" || state.kind === "error" ? t("dlg.update.again") : t("dlg.update.now")}
          </button>
        </div>
      </div>
    </div>
  );
}
