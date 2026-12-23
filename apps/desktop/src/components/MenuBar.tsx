import { Check, ChevronDown, ChevronRight, SlidersHorizontal } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { LINKS } from "../about";
import { desktop } from "../engine/client";
import { debug } from "../debug";
import { useT, type Key, type TFunction } from "../i18n";
import { pickFile } from "../files";
import { readPrefs, savePrefs } from "../prefs";
import { useStore, type CenterTab } from "../store";
import { useTheme, type ThemePref } from "../theme";

/** Opens a project page: the desktop app hands allow-listed https links to the system browser. */
function openLink(url: string): void {
  window.open(url, "_blank", "noopener");
}

/** One row of the menu. */
export interface MenuItem {
  label?: string;
  keys?: string;
  run?: () => void | Promise<void>;
  disabled?: boolean;
  /** Defined for items that are switched on or off (a check mark shows the state). */
  checked?: boolean;
  danger?: boolean;
  /** A thin separator instead of an item. */
  sep?: boolean;
  /** A line of text, not a command (plugin names and errors). */
  note?: boolean;
}

export interface MenuGroup {
  id: string;
  label: string;
  items: MenuItem[];
}

const sep: MenuItem = { sep: true };

const TAB_KEY: Record<CenterTab, Key> = {
  overview: "tab.about",
  disasm: "tab.code",
  graph: "tab.graph",
  pseudo: "tab.pseudo",
  calls: "tab.calls",
  hex: "tab.bytes",
};

/** Builds every command of the app from the current state: items that cannot act yet are disabled, not hidden. */
export function useMenus(): MenuGroup[] {
  const t = useT();
  const session = useStore((s) => s.session);
  const cursor = useStore((s) => s.cursor);
  const undoDepth = useStore((s) => s.undoDepth);
  const patches = useStore((s) => Object.keys(s.annotations.patches ?? {}).length);
  const sidebarOpen = useStore((s) => s.sidebarOpen);
  const sidebarTab = useStore((s) => s.sidebarTab);
  const inspectorOpen = useStore((s) => s.inspectorOpen);
  const consoleOpen = useStore((s) => s.consoleOpen);
  const debugOpen = useStore((s) => s.debugOpen);
  const showBytes = useStore((s) => s.showBytes);
  const centerTab = useStore((s) => s.centerTab);
  const dbg = useStore((s) => s.debug);
  const plugins = useStore((s) => s.plugins);
  const history = useStore((s) => s.history);
  const historyIndex = useStore((s) => s.historyIndex);
  const [theme, setTheme] = useTheme();
  const st = useStore.getState;

  return useMemo(() => buildMenus(t), [t, session, cursor, undoDepth, patches, sidebarOpen, sidebarTab, inspectorOpen, consoleOpen, debugOpen, showBytes, centerTab, dbg, plugins, history, historyIndex, theme]); // eslint-disable-line react-hooks/exhaustive-deps

  function buildMenus(t: TFunction): MenuGroup[] {
    const noFile = !session;
    const noCursor = !session || cursor == null;
    const paused = dbg?.state === "paused";
    const live = dbg?.state === "paused" || dbg?.state === "running";
    const at = () => cursor as number;

    const rename = async () => {
      const a = await st().session!.addressInfo(at());
      const va = a.function ?? at();
      st().set("dialog", { kind: "rename", va, initial: (a.function != null ? a.function_name : a.name) ?? "" });
    };
    const tab = (id: CenterTab, key: string): MenuItem => ({ label: t(TAB_KEY[id]), keys: key, checked: centerTab === id, disabled: noFile, run: () => st().set("centerTab", id) });
    const themeItem = (id: ThemePref, label: string): MenuItem => ({ label, checked: theme === id, run: () => setTheme(id) });
    const langItem = (l: "uk" | "en", label: string): MenuItem => ({ label, checked: readPrefs().lang === l, run: () => savePrefs({ ...readPrefs(), lang: l }) });
    const panel = (id: "names" | "exports" | "symbols" | "classes" | "types" | "bookmarks" | "sections", label: string): MenuItem => ({
      label,
      checked: sidebarOpen && sidebarTab === id,
      disabled: noFile,
      run: () => {
        st().set("sidebarOpen", true);
        st().set("sidebarTab", id);
      },
    });

    const groups: MenuGroup[] = [
      {
        id: "file",
        label: t("menu.file"),
        items: [
          {
            label: t("m.open"),
            keys: "Ctrl+O",
            run: async () => {
              const s = await pickFile();
              if (s) st().open(s);
            },
          },
          ...(desktop ? [{ label: t("m.openRaw"), run: () => st().openRaw() } as MenuItem] : []),
          { label: t("m.close"), disabled: noFile, run: () => st().close() },
          sep,
          { label: patches ? t("m.savePatched", { count: patches }) : t("m.saveCopy"), disabled: noFile, run: () => st().savePatched() },
          { label: t("m.exportIdc"), disabled: noFile, run: () => st().exportIdc() },
          { label: t("m.exportCsv"), disabled: noFile, run: () => st().exportFunctionsCsv() },
          { label: t("m.exportPseudo"), disabled: noFile, run: () => st().exportAllPseudocode() },
          sep,
          { label: t("m.applySig"), disabled: noFile, run: () => st().applySignatures() },
          { label: t("m.makeSig"), disabled: noFile, run: () => st().makeSignatures() },
        ],
      },
      {
        id: "edit",
        label: t("menu.edit"),
        items: [
          { label: t("m.undo"), keys: "Ctrl+Z", disabled: noFile || undoDepth[0] === 0, run: () => st().undo() },
          { label: t("m.redo"), keys: "Ctrl+Y", disabled: noFile || undoDepth[1] === 0, run: () => st().redo() },
          sep,
          { label: t("m.rename"), keys: "N", disabled: noCursor, run: rename },
          {
            label: t("m.comment"),
            keys: ";",
            disabled: noCursor,
            run: () => st().set("dialog", { kind: "comment", va: at(), initial: st().annotations.comments?.[String(at())] ?? "" }),
          },
          {
            label: t("m.bookmark"),
            keys: "Alt+M",
            disabled: noCursor,
            run: () => st().set("dialog", { kind: "bookmark", va: at(), initial: st().annotations.bookmarks?.[String(at())] ?? "" }),
          },
          { label: t("m.assemble"), disabled: noCursor || !["x86", "x86_64"].includes(st().info?.arch ?? ""), run: () => st().set("dialog", { kind: "assemble", va: at(), initial: "" }) },
          sep,
          { label: t("m.asCode"), keys: "C", disabled: noCursor, run: () => st().item("code", at()) },
          { label: t("m.asData"), keys: "D", disabled: noCursor, run: () => st().item("data", at()) },
          { label: t("m.asString"), keys: "A", disabled: noCursor, run: () => st().item("string", at()) },
          { label: t("m.undefine"), keys: "U", disabled: noCursor, run: () => st().item("undefine", at()) },
          { label: t("m.makeFunction"), keys: "P", disabled: noCursor, run: () => st().makeFunction(at()) },
          { label: t("m.nameRegion"), disabled: noFile, run: () => st().set("dialog", { kind: "region", va: at(), initial: "" }) },
          { label: t("m.prototype"), keys: "Y", disabled: noCursor, run: () => void st().editPrototype(at()) },
          { label: t("m.applyStruct"), keys: "Alt+Q", disabled: noCursor, run: () => st().set("dialog", { kind: "struct", va: at(), initial: "" }) },
          sep,
          { label: t("m.xrefs"), keys: "X", disabled: noCursor, run: () => st().set("xrefsFor", at()) },
        ],
      },
      {
        id: "view",
        label: t("menu.view"),
        items: [
          { label: t("m.palette"), keys: "Ctrl+K", run: () => st().set("paletteOpen", true) },
          sep,
          tab("overview", "1"),
          tab("disasm", "2"),
          tab("graph", "3"),
          tab("pseudo", "4"),
          tab("calls", "5"),
          tab("hex", "6"),
          sep,
          { label: t("m.back"), keys: "Alt+←", disabled: historyIndex <= 0, run: () => st().back() },
          { label: t("m.forward"), keys: "Alt+→", disabled: historyIndex >= history.length - 1, run: () => st().forward() },
          sep,
          { label: t("m.sidebar"), keys: "Ctrl+B", checked: sidebarOpen, disabled: noFile, run: () => st().set("sidebarOpen", !sidebarOpen) },
          { label: t("m.inspector"), keys: "Ctrl+J", checked: inspectorOpen, disabled: noFile, run: () => st().set("inspectorOpen", !inspectorOpen) },
          { label: t("m.console"), keys: "Ctrl+`", checked: consoleOpen, disabled: noFile, run: () => st().set("consoleOpen", !consoleOpen) },
          ...(desktop ? [{ label: t("m.debugPanel"), checked: debugOpen, disabled: noFile, run: () => st().set("debugOpen", !debugOpen) }] : []),
          { label: t("m.opcodeBytes"), checked: showBytes, disabled: noFile, run: () => st().set("showBytes", !showBytes) },
          sep,
          panel("names", t("m.listNames")),
          panel("exports", t("m.listExports")),
          panel("sections", t("m.listSections")),
          panel("symbols", t("m.listSymbols")),
          panel("classes", t("m.listClasses")),
          panel("types", t("m.listTypes")),
          panel("bookmarks", t("m.listBookmarks")),
        ],
      },
      {
        id: "analysis",
        label: t("menu.analysis"),
        items: [
          { label: t("m.reanalyze"), disabled: noFile, run: () => st().reanalyze() },
          { label: t("m.loadPdb"), disabled: noFile, run: () => st().loadPdb() },
          { label: t("m.loadSvd"), disabled: noFile, run: () => st().loadSvd() },
          ...(desktop
            ? [
                sep,
                { label: t("m.memory"), disabled: noFile, run: () => st().set("memoryOpen", true) } as MenuItem,
                { label: t("m.compare"), disabled: noFile, run: () => st().compareWith() } as MenuItem,
              ]
            : []),
          sep,
          { label: t("m.searchBytes"), keys: "Alt+B", disabled: noFile, run: () => st().set("search", "bytes") },
          { label: t("m.searchText"), keys: "Alt+T", disabled: noFile, run: () => st().set("search", "text") },
          { label: t("m.searchImmediate"), keys: "Alt+I", disabled: noFile, run: () => st().set("search", "immediate") },
          sep,
          { label: t("m.bookmarks"), keys: "Ctrl+M", disabled: noFile, run: () => (st().set("sidebarOpen", true), st().set("sidebarTab", "bookmarks")) },
          { label: t("m.revertPatches"), disabled: noFile || patches === 0, danger: true, run: () => st().revertPatches() },
        ],
      },
      ...(desktop
        ? [
            {
              id: "debug",
              label: t("menu.debug"),
              items: [
                {
                  label: live ? t("m.dbgContinue") : t("m.dbgStart"),
                  keys: "F9",
                  disabled: noFile || dbg?.state === "running",
                  run: () => {
                    st().set("debugOpen", true);
                    return debug.cmd("continue");
                  },
                },
                { label: t("m.dbgGdb"), disabled: noFile || live, run: () => st().set("dialog", { kind: "gdb", va: 0, initial: "127.0.0.1:1234" }) },
                { label: t("m.dbgPause"), disabled: dbg?.state !== "running", run: () => debug.cmd("pause") },
                { label: t("m.dbgStop"), keys: "Shift+F5", disabled: !live, run: () => debug.cmd("stop") },
                sep,
                { label: t("m.dbgInto"), keys: "F7", disabled: !paused, run: () => debug.cmd("step_into") },
                { label: t("m.dbgOver"), keys: "F8", disabled: !paused, run: () => debug.cmd("step_over") },
                { label: t("m.dbgRunTo"), keys: "F4", disabled: !paused || noCursor, run: () => debug.runTo(at()) },
                sep,
                { label: t("m.dbgBreakpoint"), keys: "F2", disabled: noCursor, run: () => debug.toggleBreakpoint(at()) },
              ] as MenuItem[],
            },
            {
              id: "plugins",
              label: t("menu.plugins"),
              items: [
                ...(plugins.list.length === 0
                  ? [{ label: t("m.noPlugins"), note: true } as MenuItem]
                  : plugins.list.flatMap((p, i) => [
                      ...(i > 0 ? [sep] : []),
                      { label: `${p.name} ${p.version}${p.language === "py" ? " · Python" : ""}`, note: true } as MenuItem,
                      ...p.commands.map((c) => ({ label: c.title, keys: c.key ?? undefined, disabled: noFile, run: () => st().runPlugin(p.id, c.id) }) as MenuItem),
                    ])),
                ...plugins.errors.map((e) => ({ label: `${e.id}: ${e.error}`.slice(0, 90), note: true, danger: true }) as MenuItem),
                sep,
                { label: t("m.reloadPlugins"), run: () => st().loadPlugins() },
                { label: t("m.pluginsFolder"), run: () => void desktop?.plugins.folder() },
              ] as MenuItem[],
            },
            {
              id: "assistant",
              label: t("menu.assistant"),
              items: [
                { label: t("m.aiTriage"), disabled: noFile, run: () => st().askAssistant("triage") },
                { label: t("m.aiExplain"), disabled: noCursor, run: () => st().askAssistant("explain") },
                { label: t("m.aiName"), disabled: noCursor, run: () => st().askAssistant("name") },
                { label: t("m.aiSuspicious"), disabled: noCursor, run: () => st().askAssistant("suspicious") },
                { label: t("m.aiBatch"), disabled: noFile, run: () => st().openBatchName() },
                sep,
                { label: t("m.aiConnect"), run: () => st().set("agentConnectOpen", true) },
                { label: t("m.aiLedger"), run: () => st().set("ledgerOpen", true) },
                { label: t("m.aiSettings"), run: () => st().set("aiSettingsOpen", true) },
              ] as MenuItem[],
            },
          ]
        : []),
      {
        id: "help",
        label: t("menu.help"),
        items: [
          { label: t("m.shortcuts"), run: () => st().set("shortcutsOpen", true) },
          { label: t("m.docs"), run: () => openLink(LINKS.docs) },
          { label: t("m.standards"), run: () => openLink(LINKS.standards) },
          { label: t("m.reportVuln"), run: () => openLink(LINKS.security) },
          { label: t("m.reportBug"), run: () => openLink(LINKS.issues) },
          { label: t("m.releaseNotes"), run: () => openLink(LINKS.changelog) },
          sep,
          ...(desktop ? [{ label: t("m.updates"), run: () => st().set("updateOpen", true) }] : []),
          { label: t("m.about"), run: () => st().set("aboutOpen", true) },
        ],
      },
      {
        id: "settings",
        label: t("menu.settings"),
        items: [
          { label: t("m.prefs"), run: () => st().set("prefsOpen", true) },
          sep,
          langItem("uk", t("lang.uk")),
          langItem("en", t("lang.en")),
          sep,
          themeItem("system", t("m.themeSystem")),
          themeItem("light", t("m.themeLight")),
          themeItem("dark", t("m.themeDark")),
        ],
      },
    ];
    // Preferences, language and theme come first: they are what most people look for in a settings menu.
    return [...groups.filter((g) => g.id === "settings"), ...groups.filter((g) => g.id !== "settings")];
  }
}

const FOCUSABLE = '[role="menuitem"]:not(:disabled), [role="menuitemcheckbox"]:not(:disabled)';

/**
 * The one settings button of the header. It opens a menu with every command of the app in groups (a group
 * opens with Enter or a click), then the preferences, the language and the theme. Esc, a click outside or the
 * window losing focus closes it; the arrow keys move through the items.
 */
export function SettingsMenu({ only, label }: { only?: string[]; label?: string }) {
  const t = useT();
  const all = useMenus();
  const groups = only ? all.filter((m) => only.includes(m.id)) : all;
  const [open, setOpen] = useState(false);
  const [group, setGroup] = useState<string | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  // The global Esc handler ("go back") must not fire while the menu is open.
  useEffect(() => {
    useStore.getState().set("menuOpen", open);
    return () => useStore.getState().set("menuOpen", false);
  }, [open]);

  const close = useCallback((refocus = false) => {
    setOpen(false);
    if (refocus)
      requestAnimationFrame(() => {
        // A command may have opened a dialog that took the focus: do not pull it back behind the dialog.
        if (!document.querySelector('[aria-modal="true"]')) button.current?.focus();
      });
  }, []);

  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => !root.current?.contains(e.target as Node) && close();
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        close(true);
      }
    };
    const blur = () => close();
    window.addEventListener("mousedown", away);
    window.addEventListener("keydown", key, true);
    window.addEventListener("blur", blur);
    return () => {
      window.removeEventListener("mousedown", away);
      window.removeEventListener("keydown", key, true);
      window.removeEventListener("blur", blur);
    };
  }, [open, close]);

  const items = (): HTMLElement[] => [...(root.current?.querySelectorAll<HTMLElement>(FOCUSABLE) ?? [])];
  const move = (dir: 1 | -1 | "first" | "last") => {
    const list = items();
    if (!list.length) return;
    const i = list.indexOf(document.activeElement as HTMLElement);
    const next = dir === "first" ? 0 : dir === "last" ? list.length - 1 : i === -1 ? (dir === 1 ? 0 : list.length - 1) : (i + dir + list.length) % list.length;
    list[next].focus();
  };

  const toggle = () => {
    if (open) return close();
    setGroup((g) => g ?? groups[0]?.id ?? null);
    setOpen(true);
    requestAnimationFrame(() => move("first"));
  };

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      move(e.key === "ArrowDown" ? 1 : -1);
    } else if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      move(e.key === "Home" ? "first" : "last");
    } else if (e.key === "Tab") {
      close();
    } else if ((e.key === "ArrowRight" || e.key === "ArrowLeft") && (e.target as HTMLElement).dataset.group) {
      e.preventDefault();
      const id = (e.target as HTMLElement).dataset.group!;
      setGroup(e.key === "ArrowRight" ? id : null);
    }
  };

  return (
    <div className="settings" ref={root}>
      <button
        ref={button}
        className={`icon-btn settings-btn ${open ? "active" : ""}`}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={label ?? t("header.settings")}
        title={t("header.settings.hint")}
        onClick={toggle}
      >
        <SlidersHorizontal size={17} aria-hidden="true" />
      </button>
      {open && (
        <div className="settings-pop" role="menu" aria-label={t("header.settings")} onKeyDown={onKey}>
          {groups.map((g) => {
            const expanded = group === g.id;
            return (
              <div key={g.id} className="sm-group" role="none">
                <button
                  role="menuitem"
                  className="sm-head"
                  data-group={g.id}
                  aria-haspopup="menu"
                  aria-expanded={expanded}
                  onClick={() => setGroup(expanded ? null : g.id)}
                >
                  {expanded ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />}
                  <span>{g.label}</span>
                </button>
                {expanded && (
                  <div className="sm-items" role="group" aria-label={g.label}>
                    {g.items.map((it, i) =>
                      it.sep ? (
                        <div key={i} className="sm-sep" role="separator" />
                      ) : it.note ? (
                        <div key={i} className={`sm-note ${it.danger ? "danger" : ""}`}>
                          {it.label}
                        </div>
                      ) : (
                        <button
                          key={`${i}-${it.label}`}
                          role={it.checked === undefined ? "menuitem" : "menuitemcheckbox"}
                          aria-checked={it.checked === undefined ? undefined : it.checked}
                          className={`sm-item ${it.danger ? "danger" : ""}`}
                          disabled={it.disabled}
                          onClick={() => {
                            close(true);
                            void it.run?.();
                          }}
                        >
                          <span className="sm-check">{it.checked && <Check size={13} aria-hidden="true" />}</span>
                          <span className="sm-label">{it.label}</span>
                          {it.keys && <span className="sm-keys">{it.keys}</span>}
                        </button>
                      ),
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
