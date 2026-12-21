import { useEffect, useRef, useState } from "react";

import { useT } from "../i18n";
import { useStore } from "../store";
import { useModal } from "./useModal";

const hex = (v: number) => v.toString(16).toUpperCase();
const NAME = /^[A-Za-z_.$@?][\w.$@?:<>~-]*$/;

/**
 * Assistant → Name many functions…: asks the model for a name for each of the most-referenced functions
 * that still have an automatic one, then lets you pick which suggestions to keep and edit them before
 * anything is renamed. One request per function; each is recorded in the disclosure ledger, and for a
 * model that is not on this computer the main process asks you to approve the whole batch first.
 */
export function BatchNameDialog() {
  const t = useT();
  const b = useStore((s) => s.batchName);
  const [count, setCount] = useState(20);

  useEffect(() => {
    if (b?.phase === "setup") setCount(b.count);
  }, [b?.phase]);

  useEffect(() => {
    if (!b) return;
    const key = (e: KeyboardEvent) => e.key === "Escape" && useStore.getState().cancelBatchName();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [b]);

  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, b != null);
  if (!b) return null;
  const st = useStore.getState;
  const set = (va: number, patch: Partial<{ suggestion: string; picked: boolean }>) =>
    useStore.setState({ batchName: { ...b, items: b.items.map((it) => (it.va === va ? { ...it, ...patch } : it)) } });
  const done = b.items.filter((i) => i.status === "done");
  const picked = done.filter((i) => i.picked && NAME.test(i.suggestion));
  const where = b.local ? t("dlg.batch.localModel") : b.host;

  return (
    <div className="modal-veil" onMouseDown={() => b.phase !== "running" && st().cancelBatchName()}>
      <div ref={ref} className="modal batch-modal" role="dialog" aria-modal="true" aria-labelledby="batch-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="batch-title">
          {t("dlg.batch.title")}
        </h2>
        {b.phase === "setup" && (
          <>
            <p className="muted small">
              {t(b.local ? "dlg.batch.introLocal" : "dlg.batch.introRemote", { count: b.items.length, where })}
            </p>
            <label className="ai-field">
              <span>{t("dlg.batch.howMany", { max: Math.min(100, b.items.length) })}</span>
              <input className="input mono" type="number" min={1} max={Math.min(100, b.items.length)} value={count} onChange={(e) => setCount(Math.max(1, Math.min(Number(e.target.value) || 1, b.items.length, 100)))} />
            </label>
          </>
        )}
        {b.phase !== "setup" && (
          <>
            <div className="muted small">
              {b.phase === "running"
                ? t("dlg.batch.running", { where, done: done.length + b.items.filter((i) => i.status === "error" || (i.status === "skipped" && i.note !== "not asked")).length, total: b.count })
                : t("dlg.batch.review", { count: done.length, where })}
            </div>
            <div className="batch-list">
              {b.items
                .filter((i) => i.status !== "waiting" || b.phase === "running")
                .slice(0, b.count)
                .map((i) => (
                  <div key={i.va} className="batch-row">
                    <input type="checkbox" checked={i.picked} disabled={i.status !== "done"} onChange={(e) => set(i.va, { picked: e.target.checked })} aria-label={t("dlg.batch.keep", { name: i.name })} />
                    <span className="mono" title={`0x${hex(i.va)}`}>
                      {i.name}
                    </span>
                    {i.status === "done" ? (
                      <input
                        className={`input mono ${NAME.test(i.suggestion) ? "" : "invalid"}`}
                        value={i.suggestion}
                        title={i.reason}
                        onChange={(e) => set(i.va, { suggestion: e.target.value })}
                        disabled={b.phase === "running"}
                      />
                    ) : (
                      <span className="muted small">{i.status === "busy" ? t("dlg.batch.asking") : i.status === "waiting" ? t("dlg.batch.waiting") : (i.note ?? i.status)}</span>
                    )}
                  </div>
                ))}
            </div>
          </>
        )}
        <div className="modal-actions">
          <span className="muted small">{t(b.phase === "running" ? "dlg.batch.escStop" : "dlg.escClose")}</span>
          <button className="btn sm" onClick={() => useStore.setState({ batchName: null })} disabled={b.phase === "running"}>
            {t("common.close")}
          </button>
          {b.phase === "setup" && (
            <button className="btn sm primary" onClick={() => void st().runBatchName(count)}>
              {t("dlg.batch.ask", { count })}
            </button>
          )}
          {b.phase === "running" && (
            <button className="btn sm" onClick={() => st().cancelBatchName()}>
              {t("dlg.stop")}
            </button>
          )}
          {b.phase === "review" && (
            <button className="btn sm primary" disabled={picked.length === 0} onClick={() => void st().applyBatchName()}>
              {t("dlg.batch.apply", { count: picked.length })}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
