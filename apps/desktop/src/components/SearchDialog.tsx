import { Binary, Hash, Loader2, Type } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import type { Hit, SearchKind } from "../engine/types";
import { fmtAddr, hex, useStore } from "../store";
import { useT, type Key } from "../i18n";
import { useModal } from "./useModal";

const MODES: { id: SearchKind; label: Key; icon: typeof Hash; hint: Key; key: string }[] = [
  { id: "bytes", label: "dlg.search.bytes", icon: Binary, hint: "dlg.search.bytes.hint", key: "Alt B" },
  { id: "text", label: "dlg.search.text", icon: Type, hint: "dlg.search.text.hint", key: "Alt T" },
  { id: "immediate", label: "dlg.search.imm", icon: Hash, hint: "dlg.search.imm.hint", key: "Alt I" },
];

export function SearchDialog() {
  const t = useT();
  const mode = useStore((s) => s.search);
  const session = useStore((s) => s.session);
  const info = useStore((s) => s.info);
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<Hit[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, !!(mode && session));

  useEffect(() => {
    if (mode) {
      setHits(null);
      setError(null);
      setTimeout(() => input.current?.select(), 0);
    }
  }, [mode]);

  if (!mode || !session) return null;
  const close = () => useStore.getState().set("search", null);
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setHits(await session.searchAdvanced(mode, q));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setHits(null);
    } finally {
      setBusy(false);
    }
  };
  const m = MODES.find((x) => x.id === mode)!;

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal search-modal" role="dialog" aria-modal="true" aria-labelledby="search-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="search-title">
          {t("dlg.search.title")}
        </h2>
        <div className="seg">
          {MODES.map((x) => (
            <button key={x.id} className={`seg-btn ${x.id === mode ? "on" : ""}`} aria-pressed={x.id === mode} onClick={() => useStore.getState().set("search", x.id)}>
              <x.icon size={13} /> {t(x.label)} <span className="kbd">{x.key}</span>
            </button>
          ))}
        </div>
        <div className="search-row">
          <input
            ref={input}
            aria-label={t(m.hint)}
            autoFocus
            className="input mono"
            value={q}
            placeholder={t(m.hint)}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") run();
              if (e.key === "Escape") close();
            }}
          />
          <button className="btn primary" onClick={run} disabled={busy}>
            {busy ? <Loader2 size={14} className="spin" /> : t("dlg.search.run")}
          </button>
        </div>
        {error && <div className="search-error">{error}</div>}
        {hits && (
          <div className="search-results">
            <div className="muted small search-count">
              {hits.length === 0 ? t("dlg.search.none") : t(hits.length >= 2000 ? "dlg.search.countCapped" : "dlg.search.count", { count: hits.length })}
            </div>
            <ul>
              {hits.map((h, i) => (
                <li key={i}>
                  <button
                    className="hit"
                    onClick={() => {
                      close();
                      if (h.address != null) useStore.getState().goto(h.address, mode === "immediate" ? { tab: "disasm" } : undefined);
                      else useStore.getState().toast(t("dlg.search.unmapped", { offset: hex(h.offset) }));
                    }}
                  >
                    <span className="mono hit-addr">{h.address != null ? fmtAddr(h.address, info) : `+${hex(h.offset)}`}</span>
                    <span className="hit-fn">{h.function ?? "—"}</span>
                    <span className="mono hit-prev">{h.preview}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}
