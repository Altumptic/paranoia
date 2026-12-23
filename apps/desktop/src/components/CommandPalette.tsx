import { Braces, Code2, Command, CornerDownLeft, FileOutput, FolderOpen, Hash, Import, Quote, Search, type LucideIcon } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import type { SearchHit } from "../engine/types";
import { useT } from "../i18n";
import { pickFile } from "../files";
import { fmtAddr, parseAddress, useStore } from "../store";
import { useMenus } from "./MenuBar";
import { useModal } from "./useModal";

interface Item {
  key: string;
  icon: LucideIcon;
  label: string;
  detail?: string;
  hint?: string;
  run(): void;
}

const KIND_ICON: Record<SearchHit["kind"], LucideIcon> = {
  address: Hash,
  function: Braces,
  import: Import,
  export: FileOutput,
  string: Quote,
  name: Hash,
};

export function CommandPalette() {
  const t = useT();
  const menus = useMenus();
  const open = useStore((s) => s.paletteOpen);
  const session = useStore((s) => s.session);
  const info = useStore((s) => s.info);
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<SearchHit[]>([]);
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const box = useRef<HTMLDivElement>(null);
  useModal(box, open);

  const close = () => useStore.getState().set("paletteOpen", false);

  // Reset on close (not on open) so keystrokes typed right after opening are never lost.
  useEffect(() => {
    if (!open) {
      setQ("");
      setHits([]);
      setSel(0);
    }
  }, [open]);

  // Debounced engine search.
  useEffect(() => {
    if (!open || !session || q.trim().length < 2) return setHits([]);
    let live = true;
    const t = setTimeout(() => session.search(q, 120).then((h) => live && setHits(h)), 90);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [q, open, session]);

  /** The engine words its search-hit details in English; the two fixed forms are shown in the interface language. */
  const hitDetail = (d: string): string => {
    const m = /^(\d+) instructions$/.exec(d);
    return m ? t("pal.detail.insns", { count: Number(m[1]) }) : d === "export" ? t("pal.detail.export") : d;
  };

  const items = useMemo<Item[]>(() => {
    const st = useStore.getState();
    const out: Item[] = [];
    const addr = parseAddress(q);
    if (session && addr != null) {
      out.push({ key: "goto", icon: CornerDownLeft, label: t("pal.goto", { addr: fmtAddr(addr, info) }), hint: t("pal.address"), run: () => st.goto(addr) });
    }
    for (const h of hits) {
      if (h.kind === "address" && addr != null) continue;
      out.push({
        key: `${h.kind}:${h.address}:${h.label}`,
        icon: KIND_ICON[h.kind],
        label: h.label,
        detail: hitDetail(h.detail),
        hint: fmtAddr(h.address, info),
        run: () => st.goto(h.address),
      });
    }
    const commands: Item[] = [
      { key: "c-open", icon: FolderOpen, label: t("m.open"), hint: "Ctrl O", run: async () => { const s = await pickFile(); if (s) st.open(s); } },
    ];
    if (session && info) {
      commands.push(
        { key: "c-entry", icon: Code2, label: t("pal.entry"), hint: fmtAddr(info.entry, info), run: () => st.goto(info.entry) },
        { key: "c-funcs", icon: Braces, label: t("pal.showFunctions"), run: () => { st.set("sidebarOpen", true); st.set("sidebarTab", "functions"); } },
        { key: "c-strings", icon: Quote, label: t("pal.showStrings"), run: () => { st.set("sidebarOpen", true); st.set("sidebarTab", "strings"); } },
        { key: "c-imports", icon: Import, label: t("pal.showImports"), run: () => { st.set("sidebarOpen", true); st.set("sidebarTab", "imports"); } },
        { key: "c-bytes", icon: Hash, label: st.showBytes ? t("pal.hideBytes") : t("pal.showBytes"), run: () => st.set("showBytes", !st.showBytes) },
      );
    }
    // Every command of the settings menu is also here, so nothing depends on finding the right menu group.
    const have = new Set(commands.map((c) => c.label));
    for (const g of menus) {
      for (const it of g.items) {
        if (it.sep || it.note || !it.label || !it.run || it.disabled || have.has(it.label)) continue;
        have.add(it.label);
        commands.push({ key: `m-${g.id}-${it.label}`, icon: Command, label: it.label, detail: g.label, hint: it.keys, run: () => void it.run!() });
      }
    }
    const ql = q.trim().toLowerCase();
    out.push(...commands.filter((c) => !ql || c.label.toLowerCase().includes(ql) || (c.detail ?? "").toLowerCase().includes(ql)));
    return out;
  }, [q, hits, session, info, t, menus]);

  useEffect(() => setSel(0), [items.length]);
  useEffect(() => {
    list.current?.querySelector(`[data-i="${sel}"]`)?.scrollIntoView({ block: "nearest" });
  }, [sel]);

  if (!open) return null;

  const run = (i: Item | undefined) => {
    if (!i) return;
    close();
    i.run();
  };

  return (
    <div className="modal-veil palette-veil" onMouseDown={close}>
      <div ref={box} className="palette" role="dialog" aria-modal="true" aria-label={t("pal.title")} onMouseDown={(e) => e.stopPropagation()}>
        <div className="palette-input">
          <Search size={16} />
          <input
            ref={input}
            aria-label={t("pal.search")}
            role="combobox"
            aria-expanded={items.length > 0}
            aria-controls="palette-list"
            aria-activedescendant={items[sel] ? `palette-opt-${sel}` : undefined}
            autoFocus
            value={q}
            placeholder={session ? t("pal.placeholder") : t("pal.placeholder.noFile")}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setSel((s) => Math.min(s + 1, items.length - 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setSel((s) => Math.max(s - 1, 0));
              } else if (e.key === "Enter") {
                // Closing gives focus back at once: without this, the same key press would click what gets it.
                e.preventDefault();
                run(items[sel]);
              } else if (e.key === "Escape") {
                close();
              }
            }}
          />
          <span className="kbd">Esc</span>
        </div>
        <div className="palette-list" id="palette-list" ref={list} role="listbox" aria-label={t("pal.results")}>
          {items.length === 0 && <div className="palette-empty">{t("pal.none")}</div>}
          {items.map((it, i) => (
            <div
              key={it.key}
              data-i={i}
              id={`palette-opt-${i}`}
              role="option"
              aria-selected={i === sel}
              tabIndex={-1}
              className={`palette-item ${i === sel ? "sel" : ""}`}
              onMouseMove={() => setSel(i)}
              onClick={() => run(it)}
            >
              <it.icon size={15} className="palette-icon" />
              <span className="palette-label">{it.label}</span>
              {it.detail && <span className="palette-detail">{it.detail}</span>}
              {it.hint && <span className="palette-hint mono">{it.hint}</span>}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
