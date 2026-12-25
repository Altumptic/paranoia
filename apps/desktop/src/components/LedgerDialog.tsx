import { AlertTriangle, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";

import { desktop, type LedgerReport } from "../engine/client";
import { getLang, useT } from "../i18n";
import { useStore } from "../store";
import { useModal } from "./useModal";

function fmtTime(unixSec: number): string {
  if (!unixSec) return "—";
  try {
    return new Date(unixSec * 1000).toLocaleString();
  } catch {
    return String(unixSec);
  }
}

/** Assistant → Disclosure ledger…: verifies and displays the SHA-256 chained request ledger. */
export function LedgerDialog() {
  const t = useT();
  const open = useStore((s) => s.ledgerOpen);
  const toast = useStore((s) => s.toast);
  const close = () => useStore.getState().set("ledgerOpen", false);

  const [report, setReport] = useState<LedgerReport | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open);

  const load = useCallback(async () => {
    if (!desktop?.ai?.ledger) return;
    setBusy(true);
    setErr(null);
    try {
      setReport(await desktop.ai.ledger());
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    void load();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, load]);

  if (!open) return null;

  const clear = async () => {
    if (!desktop?.ai?.clearLedger) return;
    try {
      const cleared = await desktop.ai.clearLedger(getLang());
      if (cleared) {
        toast(t("dlg.ledger.cleared"), "info");
        await load();
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div
        ref={ref}
        className="modal ledger-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="ledger-title"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="agent-head">
          <h2 className="modal-title" id="ledger-title">
            {t("dlg.ledger.title")}
          </h2>
          <button type="button" className="btn sm" disabled={busy} onClick={() => void load()}>
            <RefreshCw size={13} aria-hidden="true" /> {t("dlg.refresh")}
          </button>
        </div>

        <p className="muted small">
          {t("dlg.ledger.intro")} <code>assistant-ledger.jsonl</code>
        </p>

        {err && <div className="search-error">{err}</div>}

        {report && (
          <>
            <div className={`ledger-banner ${report.ok ? "ok" : "bad"}`} role="status">
              {report.ok ? <ShieldCheck size={15} aria-hidden="true" /> : <AlertTriangle size={15} aria-hidden="true" />}
              <span>
                {report.summary.total === 0
                  ? t("dlg.ledger.empty")
                  : report.ok
                    ? t("dlg.ledger.ok", { count: report.summary.total })
                    : t("dlg.ledger.broken", { line: report.brokenAt ?? 0, error: report.errorCode ? t(`dlg.ledger.err.${report.errorCode}`) : (report.error ?? "") })}
              </span>
            </div>

            <div className="ledger-stats">
              <div className="ledger-stat">
                <b>{report.summary.requests}</b>
                <span>{t("dlg.ledger.requests")}</span>
              </div>
              <div className="ledger-stat">
                <b>{report.summary.local}</b>
                <span>{t("dlg.ledger.local")}</span>
              </div>
              <div className="ledger-stat">
                <b>{report.summary.remote}</b>
                <span>{t("dlg.ledger.remote")}</span>
              </div>
              <div className="ledger-stat">
                <b>{report.summary.redactedStrings}</b>
                <span>{t("dlg.ledger.strings")}</span>
              </div>
              <div className="ledger-stat">
                <b>{report.summary.redactedIps}</b>
                <span>{t("dlg.ledger.ips")}</span>
              </div>
            </div>

            {report.entries.length > 0 && (
              <div className="ledger-table-wrap">
                <table className="sec-table ledger-table">
                  <thead>
                    <tr>
                      <th scope="col">#</th>
                      <th scope="col">{t("dlg.ledger.col.time")}</th>
                      <th scope="col">{t("dlg.ledger.col.event")}</th>
                      <th scope="col">{t("dlg.ledger.col.task")}</th>
                      <th scope="col">{t("dlg.ledger.col.host")}</th>
                      <th scope="col">{t("dlg.ledger.col.hidden")}</th>
                      <th scope="col">{t("dlg.ledger.col.hash")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.entries.map((e) => (
                      <tr key={`${e.line}-${e.hash}`}>
                        <td className="mono">{e.line}</td>
                        <td className="small">{fmtTime(e.time)}</td>
                        <td className="mono">{e.event}</td>
                        <td className="mono">{e.task || "—"}</td>
                        <td className="mono">
                          {e.host || "—"} {e.local ? `(${t("dlg.ledger.here")})` : ""}
                        </td>
                        <td className="mono">
                          {e.event === "request" ? `s:${e.redactions.strings} ip:${e.redactions.ips}` : `${e.responseChars}`}
                        </td>
                        <td className="mono muted">{e.hash}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}

        <div className="modal-actions">
          <button
            type="button"
            className="btn sm"
            disabled={busy || !report || report.summary.total === 0}
            onClick={() => void clear()}
          >
            <Trash2 size={13} aria-hidden="true" /> {t("dlg.ledger.clear")}
          </button>
          <span className="muted small">{t("dlg.escClose")}</span>
          <button type="button" className="btn sm primary" onClick={close}>
            {t("dlg.done")}
          </button>
        </div>
      </div>
    </div>
  );
}
