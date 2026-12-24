import { ArrowDown, ArrowUp } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import type { Xref } from "../engine/types";
import { useT, type Key } from "../i18n";
import { fmtAddr, useStore } from "../store";
import { useModal } from "./useModal";

const KIND_KEY: Record<Xref["kind"], Key> = { call: "xref.call", jump: "xref.jump", data: "xref.data" };
/** IDA's type letters, kept beside the word for people who know them. */
const LETTER: Record<Xref["kind"], string> = { call: "p", jump: "j", data: "o" };

/** IDA's "xrefs to" dialog: direction, type, location and the referencing instruction. */
export function XrefsDialog() {
  const t = useT();
  const va = useStore((s) => s.xrefsFor);
  const session = useStore((s) => s.session);
  const info = useStore((s) => s.info);
  const [rows, setRows] = useState<Xref[] | null>(null);
  const [name, setName] = useState<string | null>(null);
  const [sel, setSel] = useState(0);
  const list = useRef<HTMLDivElement>(null);
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, va != null);

  useEffect(() => {
    if (va == null || !session) return;
    let live = true;
    setRows(null);
    setSel(0);
    Promise.all([session.xrefs(va), session.addressInfo(va)]).then(([x, a]) => {
      if (!live) return;
      setRows(x);
      setName(a.name);
    });
    return () => {
      live = false;
    };
  }, [va, session]);

  useEffect(() => {
    list.current?.querySelector(`[data-i="${sel}"]`)?.scrollIntoView({ block: "nearest" });
  }, [sel]);

  if (va == null) return null;
  const close = () => useStore.getState().set("xrefsFor", null);
  const go = (x: Xref | undefined) => {
    if (!x) return;
    close();
    useStore.getState().goto(x.from, { tab: "disasm" });
  };

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div
        className="modal xrefs-modal"
        onMouseDown={(e) => e.stopPropagation()}
        tabIndex={-1}
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby="xrefs-title"
        onKeyDown={(e) => {
          if (e.key === "Escape") close();
          else if (e.key === "ArrowDown") setSel((s) => Math.min(s + 1, (rows?.length ?? 1) - 1));
          else if (e.key === "ArrowUp") setSel((s) => Math.max(s - 1, 0));
          else if (e.key === "Enter") {
            // Closing gives focus back at once: without this, the same key press would click what gets it.
            e.preventDefault();
            go(rows?.[sel]);
          }
        }}
      >
        <h2 className="modal-title" id="xrefs-title">
          {t("dlg.xrefs.title")} <span className="mono xr-name">{name ?? fmtAddr(va, info)}</span>
          {rows && <span className="count">{rows.length}</span>}
        </h2>
        <div className="xr-head mono">
          <span>{t("dlg.xrefs.dir")}</span>
          <span>{t("dlg.xrefs.type")}</span>
          <span>{t("dlg.xrefs.address")}</span>
          <span>{t("dlg.xrefs.text")}</span>
        </div>
        <div className="xr-list" ref={list} role="listbox" aria-label={t("dlg.xrefs.list")}>
          {rows == null && <div className="muted small xr-empty">{t("common.loading")}</div>}
          {rows?.length === 0 && <div className="muted small xr-empty">{t("dlg.xrefs.none")}</div>}
          {rows?.map((x, i) => (
            <div key={`${x.from}-${i}`} data-i={i} role="option" aria-selected={i === sel} tabIndex={-1} className={`xr-row mono ${i === sel ? "sel" : ""}`} onMouseMove={() => setSel(i)} onClick={() => go(x)}>
              <span className="xr-dir">{x.from < va ? <ArrowUp size={12} /> : <ArrowDown size={12} />}</span>
              <span className={`xr-type xk-${x.kind}`}>
                {t(KIND_KEY[x.kind])} <span className="xr-letter">{LETTER[x.kind]}</span>
              </span>
              <span className="xr-addr">
                {x.function_name ? `${x.function_name}+${(x.from - (x.function ?? x.from)).toString(16).toUpperCase()}` : fmtAddr(x.from, info)}
              </span>
              <span className="xr-text">{x.text ?? ""}</span>
            </div>
          ))}
        </div>
        <div className="modal-actions">
          <span className="muted small">{t("dlg.xrefs.hint")}</span>
        </div>
      </div>
    </div>
  );
}
