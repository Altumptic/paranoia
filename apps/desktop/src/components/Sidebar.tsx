import { ArrowDownAZ, ArrowDownWideNarrow, ArrowLeft, Bookmark, ChevronDown, ChevronRight, Link2, Search, Trash2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import type { CppClass, FunctionSource, FunctionSummary, NameEntry, StringEntry, StructDef, Symbol, TypeHit } from "../engine/types";
import { isAutoName } from "../explain";
import { useT, type Key, type TFunction } from "../i18n";
import { fmtAddr, fmtSize, hex, useStore, type SidebarTab } from "../store";
import { VirtualList } from "./VirtualList";

/** How a function was found, in words (row tooltip). */
const SOURCE_LABEL: Record<FunctionSource, Key> = {
  entry: "src.entry",
  export: "src.export",
  symbol: "src.symbol",
  exceptiontable: "src.unwind",
  call: "src.call",
  scan: "src.scan",
  user: "src.user",
  vtable: "src.vtable",
};

/** The three lists of the segment; every other list is reached from the settings menu. */
const MAIN: { id: SidebarTab; label: Key }[] = [
  { id: "functions", label: "seg.functions" },
  { id: "strings", label: "seg.strings" },
  { id: "imports", label: "seg.imports" },
];

function useFilter(): [string, (v: string) => void, (s: string) => boolean] {
  const [q, setQ] = useState("");
  const ql = q.trim().toLowerCase();
  return [q, setQ, (s: string) => !ql || s.toLowerCase().includes(ql)];
}

function Title({ title, count, children }: { title: string; count: number; children?: React.ReactNode }) {
  return (
    <div className="side-head">
      <h2 className="side-title">{title}</h2>
      <span className="count">{count.toLocaleString()}</span>
      <span className="side-head-spacer" />
      {children}
    </div>
  );
}

function FilterBox({ value, onChange, placeholder, children }: { value: string; onChange(v: string): void; placeholder: string; children?: React.ReactNode }) {
  return (
    <div className="side-filter">
      <div className="side-filter-field">
        <Search size={14} aria-hidden="true" />
        <input className="input" aria-label={placeholder} value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} spellCheck={false} />
      </div>
      {children}
    </div>
  );
}

export function Sidebar() {
  const t = useT();
  const tab = useStore((s) => s.sidebarTab);
  const list = useRef<HTMLDivElement>(null);
  const isMain = MAIN.some((m) => m.id === tab);

  const onKey = (e: React.KeyboardEvent) => {
    const i = MAIN.findIndex((m) => m.id === tab);
    let n = -1;
    if (e.key === "ArrowRight") n = (i + 1) % MAIN.length;
    else if (e.key === "ArrowLeft") n = (i - 1 + MAIN.length) % MAIN.length;
    else if (e.key === "Home") n = 0;
    else if (e.key === "End") n = MAIN.length - 1;
    if (n < 0) return;
    e.preventDefault();
    useStore.getState().set("sidebarTab", MAIN[n].id);
    requestAnimationFrame(() => list.current?.querySelector<HTMLElement>('[role="tab"][tabindex="0"]')?.focus());
  };

  return (
    <aside className="side" aria-label={t("side.label")}>
      <div className="segment" role="tablist" aria-label={t("seg.label")} ref={list} onKeyDown={onKey}>
        {MAIN.map((m) => (
          <button
            key={m.id}
            role="tab"
            id={`seg-${m.id}`}
            aria-selected={tab === m.id}
            aria-controls="side-panel"
            tabIndex={tab === m.id || (!isMain && m.id === "functions") ? 0 : -1}
            className={`side-seg ${tab === m.id ? "on" : ""}`}
            onClick={() => useStore.getState().set("sidebarTab", m.id)}
          >
            {t(m.label)}
          </button>
        ))}
      </div>
      {!isMain && (
        <button className="side-back" onClick={() => useStore.getState().set("sidebarTab", "functions")}>
          <ArrowLeft size={14} aria-hidden="true" /> {t("side.backToFunctions")}
        </button>
      )}
      <div className="side-body" id="side-panel" role={isMain ? "tabpanel" : undefined} aria-labelledby={isMain ? `seg-${tab}` : undefined}>
        {tab === "functions" && <FunctionsPanel />}
        {tab === "names" && <NamesPanel />}
        {tab === "imports" && <ImportsPanel />}
        {tab === "exports" && <ExportsPanel />}
        {tab === "strings" && <StringsPanel />}
        {tab === "sections" && <SectionsPanel />}
        {tab === "symbols" && <SymbolsPanel />}
        {tab === "classes" && <ClassesPanel />}
        {tab === "bookmarks" && <BookmarksPanel />}
        {tab === "types" && <TypesPanel />}
      </div>
    </aside>
  );
}

// ------------------------------------------------------------------------------------------------

type FnSort = "address" | "name" | "size" | "xrefs";
type FnRow = { kind: "head"; label: string } | { kind: "fn"; f: FunctionSummary; at: number };

function FunctionsPanel() {
  const t = useT();
  const functions = useStore((s) => s.functions);
  const info = useStore((s) => s.info);
  const cursor = useStore((s) => s.cursor);
  const goto = useStore((s) => s.goto);
  const [q, setQ, match] = useFilter();
  const [sort, setSort] = useState<FnSort>("address");

  const rows = useMemo(() => {
    const cmp: Record<FnSort, (a: FunctionSummary, b: FunctionSummary) => number> = {
      address: (a, b) => a.address - b.address,
      name: (a, b) => a.name.localeCompare(b.name),
      size: (a, b) => b.size - a.size,
      xrefs: (a, b) => b.xrefs - a.xrefs,
    };
    const r = functions.filter((f) => match(f.name) || match(hex(f.address))).sort(cmp[sort]);
    const known = r.filter((f) => !isAutoName(f.name));
    const unnamed = r.filter((f) => isAutoName(f.name));
    const out: FnRow[] = [];
    if (known.length) {
      out.push({ kind: "head", label: t("group.known", { count: known.length }) });
      for (const f of known) out.push({ kind: "fn", f, at: 0 });
    }
    if (unnamed.length) {
      out.push({ kind: "head", label: t("group.unnamed", { count: unnamed.length }) });
      for (const f of unnamed) out.push({ kind: "fn", f, at: 0 });
    }
    return out;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [functions, q, sort, t]);

  // The function containing the cursor.
  const current = useMemo(() => {
    if (cursor == null) return -1;
    let best = -1;
    let bestAddr = -1;
    rows.forEach((r, i) => {
      if (r.kind !== "fn") return;
      const f = r.f;
      if (f.address <= cursor && cursor < f.address + Math.max(f.size, 1) && f.address > bestAddr) {
        best = i;
        bestAddr = f.address;
      }
    });
    return best;
  }, [rows, cursor]);

  const nextSort: Record<FnSort, FnSort> = { address: "name", name: "size", size: "xrefs", xrefs: "address" };
  const sortLabel = t(`sort.${sort}` as Key);
  return (
    <>
      <FilterBox value={q} onChange={setQ} placeholder={t("side.filter.functions")}>
        <button className="icon-btn" onClick={() => setSort(nextSort[sort])} title={`${t("side.sort")}: ${sortLabel}`} aria-label={`${t("side.sort")}: ${sortLabel}`}>
          {sort === "name" ? <ArrowDownAZ size={15} aria-hidden="true" /> : <ArrowDownWideNarrow size={15} aria-hidden="true" />}
        </button>
      </FilterBox>
      {functions.length === 0 ? (
        <div className="empty small">{info?.disassembly_supported ? t("side.noFunctions") : t("side.noDisasm")}</div>
      ) : rows.length === 0 ? (
        <div className="empty small">{t("side.noMatches")}</div>
      ) : (
        <VirtualList
          items={rows}
          activeIndex={current}
          rowHeight={36}
          render={(r, i) =>
            r.kind === "head" ? (
              <div className="grp-head">{r.label}</div>
            ) : (
              <button
                className={`row fn-row ${i === current ? "active" : ""} ${r.f.is_import_thunk ? "thunk" : ""}`}
                aria-current={i === current ? "true" : undefined}
                onClick={() => goto(r.f.address)}
                title={t("side.fnTitle", {
                  name: r.f.name,
                  instructions: r.f.instructions,
                  blocks: r.f.blocks,
                  xrefs: r.f.xrefs,
                  source: t(SOURCE_LABEL[r.f.source]),
                  extra: `${r.f.library ? ` · ${t("side.library")}` : ""}${r.f.is_import_thunk ? ` · ${t("side.thunk")}` : ""}`,
                })}
              >
                <span className={`row-main ${isAutoName(r.f.name) ? "mono auto" : ""}`}>{r.f.name}</span>
                <span className="row-addr mono">{hex(r.f.address)}</span>
              </button>
            )
          }
        />
      )}
    </>
  );
}

// ------------------------------------------------------------------------------------------------

function ImportsPanel() {
  const t = useT();
  const info = useStore((s) => s.info)!;
  const goto = useStore((s) => s.goto);
  const [q, setQ, match] = useFilter();
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());

  type Row = { kind: "lib"; lib: string; count: number } | { kind: "imp"; name: string; lib: string; address: number; ordinal: number | null };
  const rows = useMemo(() => {
    const groups = new Map<string, typeof info.imports>();
    for (const i of info.imports) {
      if (!match(i.name) && !match(i.library)) continue;
      const k = i.library || t("side.unknownLib");
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k)!.push(i);
    }
    const out: Row[] = [];
    for (const [lib, items] of [...groups.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      out.push({ kind: "lib", lib, count: items.length });
      if (!collapsed.has(lib)) for (const i of items) out.push({ kind: "imp", name: i.name, lib, address: i.address, ordinal: i.ordinal });
    }
    return out;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [info, q, collapsed, t]);

  return (
    <>
      <FilterBox value={q} onChange={setQ} placeholder={t("side.filter.imports")} />
      {info.imports.length === 0 ? (
        <div className="empty small">{t("side.noImports")}</div>
      ) : (
        <VirtualList
          items={rows}
          rowHeight={36}
          render={(r) =>
            r.kind === "lib" ? (
              <button
                className="row lib-row"
                aria-expanded={!collapsed.has(r.lib)}
                onClick={() => {
                  const s = new Set(collapsed);
                  if (s.has(r.lib)) s.delete(r.lib);
                  else s.add(r.lib);
                  setCollapsed(s);
                }}
              >
                {collapsed.has(r.lib) ? <ChevronRight size={13} aria-hidden="true" /> : <ChevronDown size={13} aria-hidden="true" />}
                <span className="row-main">{r.lib}</span>
                <span className="count">{r.count}</span>
              </button>
            ) : (
              <button className="row imp-row" onClick={() => r.address && goto(r.address)} title={t("side.importTitle", { lib: r.lib, name: r.name, slot: fmtAddr(r.address, info) })}>
                <span className="row-main">{r.name}</span>
                {r.ordinal != null && <span className="badge">#{r.ordinal}</span>}
                <span className="row-addr mono">{fmtAddr(r.address, info)}</span>
              </button>
            )
          }
        />
      )}
    </>
  );
}

function ExportsPanel() {
  const t = useT();
  const info = useStore((s) => s.info)!;
  const goto = useStore((s) => s.goto);
  const [q, setQ, match] = useFilter();
  const rows = useMemo(() => info.exports.filter((e) => match(e.name) || (e.forward != null && match(e.forward))), [info, q]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <>
      <Title title={t("side.exports")} count={info.exports.length} />
      <FilterBox value={q} onChange={setQ} placeholder={t("side.filter.exports")} />
      {info.exports.length === 0 ? (
        <div className="empty small">{t("side.noExports")}</div>
      ) : (
        <VirtualList
          items={rows}
          rowHeight={36}
          render={(e) => (
            <button className="row" disabled={!e.address} onClick={() => goto(e.address)} title={e.forward ? t("side.forwardedTo", { target: e.forward }) : e.name}>
              {e.ordinal != null && <span className="row-ord mono">{e.ordinal}</span>}
              <span className="row-main">{e.name}</span>
              {e.forward ? (
                <span className="row-fwd">
                  <Link2 size={11} aria-hidden="true" /> {e.forward}
                </span>
              ) : (
                <span className="row-addr mono">{fmtAddr(e.address, info)}</span>
              )}
            </button>
          )}
        />
      )}
    </>
  );
}

function StringsPanel() {
  const t = useT();
  const session = useStore((s) => s.session)!;
  const info = useStore((s) => s.info);
  const st = useStore();
  const stats = useStore((s) => s.stats);
  const [strings, setStrings] = useState<StringEntry[] | null>(null);
  const [q, setQ, match] = useFilter();
  const [refOnly, setRefOnly] = useState(false);

  useEffect(() => {
    let live = true;
    session.strings().then((s) => live && setStrings(s));
    return () => {
      live = false;
    };
  }, [session, stats]);

  const rows = useMemo(() => (strings ?? []).filter((s) => (!refOnly || s.xrefs > 0) && match(s.value)), [strings, q, refOnly]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <FilterBox value={q} onChange={setQ} placeholder={t("side.filter.strings")}>
        <button className={`icon-btn ${refOnly ? "active" : ""}`} aria-pressed={refOnly} onClick={() => setRefOnly(!refOnly)} title={t("side.referencedOnly")} aria-label={t("side.referencedOnly")}>
          <Link2 size={15} aria-hidden="true" />
        </button>
      </FilterBox>
      {strings == null ? (
        <div className="empty">
          <div className="spinner" />
        </div>
      ) : rows.length === 0 ? (
        <div className="empty small">{t("side.noMatches")}</div>
      ) : (
        <VirtualList
          items={rows}
          rowHeight={52}
          render={(s) => (
            <button
              className="row str-row"
              onClick={() => {
                if (s.address != null) {
                  st.goto(s.address, { tab: "hex" });
                  st.set("inspectorOpen", true);
                } else st.toast(t("side.stringUnmapped"));
              }}
              title={s.value}
            >
              <span className="str-value">
                {s.encoding === "utf16" && <span className="str-enc">L</span>}
                {s.value}
              </span>
              <span className="str-meta">
                <span className="mono">{s.address != null ? fmtAddr(s.address, info) : `+${hex(s.offset)}`}</span>
                {s.section && <span>{s.section}</span>}
                {s.xrefs > 0 && <span className="str-xrefs">{t("side.xrefs", { count: s.xrefs })}</span>}
              </span>
            </button>
          )}
        />
      )}
    </>
  );
}

function entropyColor(e: number) {
  if (e > 7.2) return "var(--ent-high)";
  if (e > 6.5) return "var(--ent-mid)";
  return "var(--ent-low)";
}

function permsText(p: { r: boolean; w: boolean; x: boolean }, t: TFunction) {
  return [p.r && t("perm.read"), p.w && t("perm.write"), p.x && t("perm.exec")].filter(Boolean).join(", ") || t("perm.none");
}

function SectionsPanel() {
  const t = useT();
  const info = useStore((s) => s.info)!;
  const goto = useStore((s) => s.goto);
  return (
    <>
      <Title title={t("side.sections")} count={info.sections.length} />
      <div className="sections-list">
        {info.sections.map((s, i) => (
          <button
            key={i}
            className="section-card"
            onClick={() => s.vaddr && goto(s.vaddr, { tab: s.perms.x ? "disasm" : "hex" })}
            title={`${s.name}\n${permsText(s.perms, t)}\n${t("side.entropy", { value: s.entropy.toFixed(3) })}`}
          >
            <div className="section-top">
              <span className="section-name mono">{s.segment ? `${s.segment},${s.name}` : s.name}</span>
              <span className="perms mono">
                <b className={s.perms.r ? "on" : ""}>{s.perms.r ? "r" : "-"}</b>
                <b className={s.perms.w ? "on w" : ""}>{s.perms.w ? "w" : "-"}</b>
                <b className={s.perms.x ? "on x" : ""}>{s.perms.x ? "x" : "-"}</b>
              </span>
            </div>
            <div className="section-meta mono">
              <span>{fmtAddr(s.vaddr, info)}</span>
              <span>{fmtSize(s.vsize)}</span>
            </div>
            <div className="entropy-bar" title={t("side.entropyOf8", { value: s.entropy.toFixed(2) })}>
              <i style={{ width: `${(s.entropy / 8) * 100}%`, background: entropyColor(s.entropy) }} />
            </div>
          </button>
        ))}
      </div>
    </>
  );
}

function SymbolsPanel() {
  const t = useT();
  const session = useStore((s) => s.session)!;
  const info = useStore((s) => s.info);
  const goto = useStore((s) => s.goto);
  const [symbols, setSymbols] = useState<Symbol[] | null>(null);
  const [q, setQ, match] = useFilter();
  useEffect(() => {
    let live = true;
    session.symbols().then((s) => live && setSymbols(s.sort((a, b) => a.address - b.address)));
    return () => {
      live = false;
    };
  }, [session]);
  const rows = useMemo(() => (symbols ?? []).filter((s) => match(s.name)), [symbols, q]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <>
      <Title title={t("side.symbols")} count={rows.length} />
      <FilterBox value={q} onChange={setQ} placeholder={t("side.filter.symbols")} />
      {symbols == null ? (
        <div className="empty">
          <div className="spinner" />
        </div>
      ) : symbols.length === 0 ? (
        <div className="empty small">{t("side.noSymbols")}</div>
      ) : (
        <VirtualList
          items={rows}
          rowHeight={36}
          render={(s) => (
            <button className="row" onClick={() => goto(s.address)} title={`${s.name}\n${s.kind}${s.size ? ` · ${t("fn.size", { count: s.size })}` : ""}`}>
              <span className={`sym-kind sym-${s.kind}`} aria-hidden="true">
                {s.kind === "function" ? "f" : s.kind === "object" ? "d" : "·"}
              </span>
              <span className="row-main">{s.name}</span>
              <span className="row-addr mono">{fmtAddr(s.address, info)}</span>
            </button>
          )}
        />
      )}
    </>
  );
}

/** C++ classes: a class opens to its virtual tables, a table lists the functions in its slots. */
function ClassesPanel() {
  const t = useT();
  const session = useStore((s) => s.session)!;
  const info = useStore((s) => s.info);
  const stats = useStore((s) => s.stats);
  const functions = useStore((s) => s.functions);
  const goto = useStore((s) => s.goto);
  const [classes, setClasses] = useState<CppClass[] | null>(null);
  const [q, setQ, match] = useFilter();
  const [open, setOpen] = useState<Set<string>>(new Set());
  useEffect(() => {
    let live = true;
    session.classes().then((c) => live && setClasses(c.sort((a, b) => a.name.localeCompare(b.name))));
    return () => {
      live = false;
    };
  }, [session, stats]);

  type Row = { kind: "class"; id: string; c: CppClass } | { kind: "table"; address: number; offset: number } | { kind: "method"; slot: number; address: number };
  const names = useMemo(() => new Map(functions.map((f) => [f.address, f.name])), [functions]);
  const rows = useMemo(() => {
    const out: Row[] = [];
    for (const c of classes ?? []) {
      if (!match(c.name) && !c.bases.some(match)) continue;
      const id = `${c.type_info} ${c.name}`;
      out.push({ kind: "class", id, c });
      if (!open.has(id)) continue;
      for (const v of c.vtables) {
        out.push({ kind: "table", address: v.address, offset: v.offset });
        v.methods.forEach((address, slot) => out.push({ kind: "method", slot, address }));
      }
    }
    return out;
  }, [classes, q, open]); // eslint-disable-line react-hooks/exhaustive-deps

  const toggle = (id: string) => {
    const s = new Set(open);
    if (!s.delete(id)) s.add(id);
    setOpen(s);
  };

  return (
    <>
      <Title title={t("side.classes")} count={classes?.length ?? 0} />
      <FilterBox value={q} onChange={setQ} placeholder={t("side.filter.classes")} />
      {classes == null ? (
        <div className="empty">
          <div className="spinner" />
        </div>
      ) : classes.length === 0 ? (
        <div className="empty small">{t("side.noClasses")}</div>
      ) : rows.length === 0 ? (
        <div className="empty small">{t("side.noMatches")}</div>
      ) : (
        <VirtualList
          items={rows}
          rowHeight={36}
          render={(r) => {
            if (r.kind === "class") {
              const title = r.c.bases.length ? `${r.c.name} : ${r.c.bases.join(", ")}` : r.c.name;
              return (
                <button className="row lib-row" aria-expanded={open.has(r.id)} onClick={() => toggle(r.id)} title={title}>
                  {open.has(r.id) ? <ChevronDown size={13} aria-hidden="true" /> : <ChevronRight size={13} aria-hidden="true" />}
                  <span className="row-main">{title}</span>
                </button>
              );
            }
            const name = r.kind === "method" ? (names.get(r.address) ?? fmtAddr(r.address, info)) : r.offset ? t("side.vtableAt", { offset: `0x${hex(r.offset)}` }) : t("side.vtable");
            return (
              <button className="row" onClick={() => goto(r.address)} title={name}>
                <span className="row-ord mono">{r.kind === "method" ? r.slot : ""}</span>
                <span className={r.kind === "method" ? "row-main" : "row-main auto"}>{name}</span>
                <span className="row-addr mono">{fmtAddr(r.address, info)}</span>
              </button>
            );
          }}
        />
      )}
    </>
  );
}

function BookmarksPanel() {
  const t = useT();
  const marks = useStore((s) => s.annotations.bookmarks ?? {});
  const info = useStore((s) => s.info);
  const st = useStore();
  const rows = Object.entries(marks)
    .map(([k, v]) => ({ va: Number(k), text: v }))
    .sort((a, b) => a.va - b.va);
  return (
    <>
      <Title title={t("side.bookmarks")} count={rows.length} />
      {rows.length === 0 ? (
        <div className="empty small">
          <div>
            <Bookmark size={18} aria-hidden="true" />
            <p>
              {t("side.bookmarkHint")} <span className="kbd">Alt M</span>
            </p>
          </div>
        </div>
      ) : (
        <div className="bookmarks">
          {rows.map((b) => (
            <div key={b.va} className="bookmark">
              <button className="bookmark-main" onClick={() => st.goto(b.va)}>
                <span className="bookmark-text">{b.text}</span>
                <span className="mono row-addr">{fmtAddr(b.va, info)}</span>
              </button>
              <button className="icon-btn" title={t("side.removeBookmark")} aria-label={t("side.removeBookmark")} onClick={() => st.bookmark(b.va, null)}>
                <Trash2 size={13} aria-hidden="true" />
              </button>
            </div>
          ))}
        </div>
      )}
    </>
  );
}

const NAME_KIND: Record<NameEntry["kind"], string> = { function: "F", import: "I", export: "E", label: "L", data: "D", string: "A", user: "U" };

function NamesPanel() {
  const t = useT();
  const session = useStore((s) => s.session)!;
  const info = useStore((s) => s.info);
  const revision = useStore((s) => s.revision);
  const goto = useStore((s) => s.goto);
  const [names, setNames] = useState<NameEntry[] | null>(null);
  const [q, setQ, match] = useFilter();
  useEffect(() => {
    let live = true;
    session.names().then((n) => live && setNames(n));
    return () => {
      live = false;
    };
  }, [session, revision]);
  const rows = useMemo(() => (names ?? []).filter((n) => match(n.name) || match(hex(n.address))), [names, q]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <>
      <Title title={t("side.names")} count={rows.length} />
      <FilterBox value={q} onChange={setQ} placeholder={t("side.filter.names")} />
      {names == null ? (
        <div className="empty">
          <div className="spinner" />
        </div>
      ) : (
        <VirtualList
          items={rows}
          rowHeight={36}
          render={(n) => (
            <button className="row" onClick={() => goto(n.address)} title={`${n.name}\n${n.kind}`}>
              <span className={`name-kind nk-${n.kind}`} aria-hidden="true">
                {NAME_KIND[n.kind]}
              </span>
              <span className="row-main">{n.name}</span>
              <span className="row-addr mono">{fmtAddr(n.address, info)}</span>
            </button>
          )}
        />
      )}
    </>
  );
}

const TYPE_EXAMPLE = `// Local types: C declarations, like IDA's Local Types window.
typedef struct _POINT {
  LONG x;
  LONG y;
} POINT;

struct Header {
  DWORD magic;
  WORD  version;
  WORD  flags;
  char *name;
  POINT origin;
};

enum Mode { MODE_READ = 1, MODE_WRITE = 2 };
`;

function TypesPanel() {
  const t = useT();
  const session = useStore((s) => s.session)!;
  const lib = useStore((s) => s.annotations.types);
  const cursor = useStore((s) => s.cursor);
  const [text, setText] = useState(lib?.source || TYPE_EXAMPLE);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const st = useStore.getState;
  const structs = Object.values(lib?.structs ?? {});
  const [debugCount, setDebugCount] = useState<[number, number]>([0, 0]);
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<TypeHit[]>([]);
  const [defs, setDefs] = useState<Record<string, StructDef | null>>({});
  const revision = useStore((s) => s.revision);
  useEffect(() => {
    session.debugTypeCounts().then(setDebugCount).catch(() => {});
  }, [session, revision]);
  useEffect(() => {
    if (!debugCount[0] && !debugCount[1]) return setHits([]);
    const timer = setTimeout(() => {
      session.findTypes(query, 60).then((h) => setHits(h.filter((x) => x.origin === "debug"))).catch(() => {});
    }, 120);
    return () => clearTimeout(timer);
  }, [session, query, debugCount]);
  const openDebug = (name: string) => {
    setOpen(open === name ? null : name);
    if (!(name in defs)) session.structDef(name).then((d) => setDefs((m) => ({ ...m, [name]: d }))).catch(() => {});
  };
  const save = async () => {
    try {
      const n = await session.setTypes(text);
      setErr(null);
      await st().afterEdit(false);
      st().toast(t("types.defined", { count: n }), "success");
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };
  const fieldRows = (def: StructDef) => (
    <table className="frame-table mono">
      <tbody>
        {def.fields.map((f, i) => (
          <tr key={`${f.name}-${i}`}>
            <td className="fr-off">{f.offset.toString(16).toUpperCase()}</td>
            <td className="fr-name">{f.name}</td>
            <td className="fr-size">
              {f.ty}
              {f.count > 1 ? `[${f.count}]` : ""}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
  return (
    <>
      <Title title={t("side.types")} count={structs.length} />
      <div className="types-editor">
        <textarea className="mono" aria-label={t("types.editor")} value={text} spellCheck={false} onChange={(e) => setText(e.target.value)} onKeyDown={(e) => (e.ctrlKey || e.metaKey) && e.key === "Enter" && save()} />
        {err && <div className="search-error" role="alert">{err}</div>}
        <button className="btn sm primary" onClick={save}>
          {t("types.save")} <span className="kbd on-accent">Ctrl Enter</span>
        </button>
      </div>
      <div className="types-list">
        {structs.map((sd) => (
          <div key={sd.name} className="type-card">
            <button className="type-head" aria-expanded={open === sd.name} onClick={() => setOpen(open === sd.name ? null : sd.name)}>
              {open === sd.name ? <ChevronDown size={13} aria-hidden="true" /> : <ChevronRight size={13} aria-hidden="true" />}
              <span className="mono type-name">{sd.name}</span>
              <span className="muted small">{t("types.bytes", { size: sd.size.toString(16).toUpperCase() })}</span>
              <span className="side-head-spacer" />
              <span
                className="link small"
                onClick={(e) => {
                  e.stopPropagation();
                  if (cursor != null) st().set("dialog", { kind: "struct", va: cursor, initial: sd.name });
                }}
              >
                {t("types.apply")}
              </span>
            </button>
            {open === sd.name && fieldRows(sd as unknown as StructDef)}
          </div>
        ))}
        {(debugCount[0] > 0 || debugCount[1] > 0) && (
          <>
            <div className="types-sub">
              <span>{t("types.debugInfo")}</span>
              <span className="muted small">{t("types.debugCounts", { structs: debugCount[0].toLocaleString(), enums: debugCount[1].toLocaleString() })}</span>
            </div>
            <input className="input sm" aria-label={t("types.filterDebug")} value={query} placeholder={t("types.filterDebug")} spellCheck={false} onChange={(e) => setQuery(e.target.value)} />
            {hits.map((h) => (
              <div key={h.name} className="type-card">
                <button className="type-head" aria-expanded={h.kind === "struct" ? open === h.name : undefined} onClick={() => (h.kind === "struct" ? openDebug(h.name) : undefined)}>
                  {h.kind === "struct" ? open === h.name ? <ChevronDown size={13} aria-hidden="true" /> : <ChevronRight size={13} aria-hidden="true" /> : <span style={{ width: 13 }} />}
                  <span className="mono type-name">{h.name}</span>
                  <span className="muted small" title={h.kind === "enum" ? undefined : t("fn.size", { count: h.size })}>
                    {h.kind === "enum" ? t("types.enum") : `${h.size.toString(16).toUpperCase()}h`}
                  </span>
                  <span className="side-head-spacer" />
                  {h.kind === "struct" && (
                    <span
                      className="link small"
                      onClick={(e) => {
                        e.stopPropagation();
                        if (cursor != null) st().set("dialog", { kind: "struct", va: cursor, initial: h.name });
                      }}
                    >
                      {t("types.apply")}
                    </span>
                  )}
                </button>
                {open === h.name && defs[h.name] && fieldRows(defs[h.name]!)}
              </div>
            ))}
            {hits.length === 0 && <div className="muted small">{t("types.noMatch")}</div>}
          </>
        )}
      </div>
    </>
  );
}
