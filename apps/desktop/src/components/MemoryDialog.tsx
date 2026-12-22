import { AlertTriangle } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import { memory, type KnowledgeStats, type Recall } from "../engine/memory";
import { useT } from "../i18n";
import { useStore } from "../store";
import { useModal } from "./useModal";

const hex = (v: number) => `0x${v.toString(16)}`;
const pct = (v: number) => `${Math.round(v * 100)}%`;
const message = (e: unknown) => (e instanceof Error ? e.message : String(e)).replace(/^Error invoking remote method '[^']+': (Error: )?/, "");

/** Recalls at or above this score are ticked by default. */
const PRESELECT = 0.85;

/** Analysis → Function memory: teach the local knowledge base this file's names, or
 *  recognise functions it already knows from other files. */
export function MemoryDialog() {
  const t = useT();
  const open = useStore((s) => s.memoryOpen);
  const session = useStore((s) => s.session);
  const info = useStore((s) => s.info);
  const userNames = useStore((s) => Object.keys(s.annotations.names ?? {}).length);
  const [stats, setStats] = useState<KnowledgeStats | null>(null);
  const [recalls, setRecalls] = useState<Recall[] | null>(null);
  const [picked, setPicked] = useState<Set<number>>(new Set());
  const [symbols, setSymbols] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [sourcesOpen, setSourcesOpen] = useState(false);
  const [forgetting, setForgetting] = useState<string | null>(null);
  const close = () => useStore.getState().set("memoryOpen", false);
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, !!(open && session && info));

  const refresh = () =>
    memory
      .stats()
      .then(setStats)
      .catch((e) => setErr(message(e)));

  useEffect(() => {
    if (!open) return;
    setErr(null);
    setNote(null);
    setRecalls(null);
    refresh();
    const key = (e: KeyboardEvent) => e.key === "Escape" && close();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [open]);

  const chosen = useMemo(() => (recalls ?? []).filter((r) => picked.has(r.address)), [recalls, picked]);
  if (!open || !session || !info) return null;

  const run = async (label: string, f: () => Promise<void>) => {
    setBusy(label);
    setErr(null);
    setNote(null);
    try {
      await f();
    } catch (e) {
      setErr(message(e));
    } finally {
      setBusy(null);
    }
  };

  const learn = () =>
    run("learn", async () => {
      const r = await memory.learn(session, symbols);
      const n = r.added + r.updated;
      setNote(n ? t("dlg.mem.remembered", { count: n, added: r.added, updated: r.updated }) : t("dlg.mem.nothing"));
      await refresh();
    });

  const recall = () =>
    run("recall", async () => {
      const r = await memory.recall(session);
      r.sort((a, b) => b.score - a.score || a.address - b.address);
      setRecalls(r);
      setPicked(new Set(r.filter((x) => x.exact || x.score >= PRESELECT).map((x) => x.address)));
      if (!r.length) setNote(t("dlg.mem.noneFound"));
    });

  const apply = () =>
    run("apply", async () => {
      const r = await memory.apply(session, chosen);
      const st = useStore.getState();
      await st.afterEdit(false);
      useStore.setState({ functions: await session.functions() });
      setRecalls((list) => (list ?? []).filter((x) => !picked.has(x.address)));
      setPicked(new Set());
      st.toast(t("dlg.mem.applied", { count: r.renamed, comments: r.comments, variables: r.variables }), "success");
    });

  const forget = (sha: string) =>
    run("forget", async () => {
      if (forgetting !== sha) {
        setForgetting(sha);
        return;
      }
      setForgetting(null);
      const n = await memory.forget(sha);
      setNote(t("dlg.mem.forgot", { count: n }));
      await refresh();
    });

  const toggle = (va: number) =>
    setPicked((p) => {
      const n = new Set(p);
      if (n.has(va)) n.delete(va);
      else n.add(va);
      return n;
    });
  const allPicked = recalls != null && recalls.length > 0 && picked.size === recalls.length;

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal mem-modal" role="dialog" aria-modal="true" aria-labelledby="mem-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="mem-title">
          {t("dlg.mem.title")}
        </h2>
        <p className="muted small">
          {t("dlg.mem.intro")}
        </p>

        <div className="mem-stats small">
          {stats ? (
            <>
              <span>
                {t("dlg.mem.stats", { functions: stats.functions.toLocaleString(), count: stats.sources.length })}
              </span>
              {stats.sources.length > 0 && (
                <button className="btn sm ghost" onClick={() => setSourcesOpen(!sourcesOpen)}>
                  {sourcesOpen ? t("dlg.mem.hideFiles") : t("dlg.mem.showFiles")}
                </button>
              )}
            </>
          ) : (
            <span className="muted">{t("common.loading")}</span>
          )}
        </div>
        {sourcesOpen && stats && (
          <div className="mem-sources">
            {stats.sources.map((s) => (
              <div key={s.sha256} className="mem-source">
                <span className="mem-file" title={s.sha256}>
                  {s.file}
                </span>
                <span className="muted small">{t("dlg.mem.fnCount", { count: s.functions })}</span>
                <span className="muted small">{new Date(s.time * 1000).toLocaleDateString()}</span>
                <button className="btn sm ghost danger" disabled={busy != null} onClick={() => forget(s.sha256)}>
                  {forgetting === s.sha256 ? t("dlg.mem.forgetSure") : t("dlg.mem.forget")}
                </button>
              </div>
            ))}
          </div>
        )}

        <div className="mem-section">
          <div>
            <div className="mem-head">{t("dlg.mem.learnFrom", { name: info.file_name })}</div>
            <div className="muted small">
              {t("dlg.mem.userNames", { count: userNames })}
            </div>
            <label className="mem-check small">
              <input type="checkbox" checked={symbols} onChange={(e) => setSymbols(e.target.checked)} /> {t("dlg.mem.symbols")}
            </label>
          </div>
          <button className="btn" disabled={busy != null} onClick={learn}>
            {busy === "learn" ? t("dlg.mem.learning") : t("dlg.mem.learn")}
          </button>
        </div>

        <div className="mem-section">
          <div>
            <div className="mem-head">{t("dlg.mem.recogniseHead")}</div>
            <div className="muted small">{t("dlg.mem.recogniseText")}</div>
          </div>
          <button className={`btn${recalls && recalls.length > 0 ? "" : " primary"}`} disabled={busy != null || !stats?.functions} onClick={recall}>
            {busy === "recall" ? t("dlg.mem.searching") : t("dlg.mem.recognise")}
          </button>
        </div>

        {recalls && recalls.length > 0 && (
          <>
            <div className="mem-row mem-row-head small">
              <input type="checkbox" aria-label={t("dlg.mem.selectAll")} checked={allPicked} onChange={() => setPicked(allPicked ? new Set() : new Set(recalls.map((r) => r.address)))} />
              <span>{t("dlg.mem.colAddress")}</span>
              <span>{t("dlg.mem.colNow")}</span>
              <span>{t("dlg.mem.colKnown")}</span>
              <span>{t("dlg.mem.colMatch")}</span>
              <span>{t("dlg.mem.colFrom")}</span>
            </div>
            <div className="mem-list">
              {recalls.map((r) => (
                <label key={r.address} className="mem-row small">
                  <input type="checkbox" checked={picked.has(r.address)} onChange={() => toggle(r.address)} />
                  <button
                    className="link mono"
                    onClick={(e) => {
                      e.preventDefault();
                      useStore.getState().goto(r.address, { tab: "pseudo" });
                    }}
                  >
                    {hex(r.address)}
                  </button>
                  <span className="mono muted ellipsis">{r.current}</span>
                  <span className="mono ellipsis" title={r.known.comment ?? r.known.name}>
                    {r.known.name}
                  </span>
                  <span className={r.exact ? "mem-score exact" : "mem-score"} title={r.exact ? t("dlg.mem.exactTip") : t("dlg.mem.similarTip")}>
                    {r.exact ? t("dlg.mem.exact") : pct(r.score)}
                  </span>
                  <span className="muted ellipsis" title={r.known.source_sha256}>
                    {r.known.source}
                  </span>
                </label>
              ))}
            </div>
          </>
        )}

        {note && <div className="muted small mem-note">{note}</div>}
        {err && (
          <div className="ai-warn" role="alert">
            <AlertTriangle size={14} aria-hidden="true" />
            <span>{err}</span>
          </div>
        )}

        <div className="modal-actions">
          <span className="muted small">{recalls && recalls.length > 0 ? t("dlg.mem.selected", { picked: picked.size, total: recalls.length }) : ""}</span>
          <button className="btn" onClick={close}>
            {t("common.close")}
          </button>
          {recalls && recalls.length > 0 && (
            <button className="btn primary" disabled={busy != null || chosen.length === 0} onClick={apply}>
              {busy === "apply" ? t("dlg.mem.applying") : t("dlg.mem.apply", { count: chosen.length })}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
