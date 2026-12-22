/**
 * The keyboard shortcuts, grouped as the settings menu groups the commands. Keep in step with
 * components/MenuBar.tsx. The texts are dictionary keys: read them with shortcutGroups(t).
 */
import { translate, type Key, type Lang, type TFunction } from "./i18n";

/** A tooltip with its shortcut: "Назад (Alt+←)". */
export const withKeys = (label: string, keys: string): string => `${label} (${keys})`;

export interface Shortcut {
  keys: string;
  what: string;
}
export interface ShortcutGroup {
  title: string;
  items: Shortcut[];
}

const GROUPS: { title: Key; items: [string, Key][] }[] = [
  {
    title: "sc.general",
    items: [
      ["Ctrl+O", "sc.open"],
      ["Ctrl+K", "sc.palette"],
      ["Ctrl+B", "sc.sidebar"],
      ["Ctrl+J", "sc.inspector"],
      ["Ctrl+`", "sc.console"],
      ["Esc", "sc.esc"],
    ],
  },
  {
    title: "sc.views",
    items: [
      ["1", "sc.v.overview"],
      ["2", "sc.v.disasm"],
      ["3", "sc.v.graph"],
      ["4", "sc.v.pseudo"],
      ["5", "sc.v.calls"],
      ["6", "sc.v.hex"],
      ["Space", "sc.v.space"],
      ["Tab", "sc.v.tab"],
    ],
  },
  {
    title: "sc.navigate",
    items: [
      ["Alt+←", "sc.back"],
      ["Alt+→", "sc.forward"],
      ["X", "sc.xrefs"],
    ],
  },
  {
    title: "sc.edit",
    items: [
      ["N", "sc.rename"],
      [";", "sc.comment"],
      ["C", "sc.code"],
      ["D", "sc.data"],
      ["A", "sc.string"],
      ["U", "sc.undefine"],
      ["P", "sc.function"],
      ["Y", "sc.prototype"],
      ["Alt+Q", "sc.struct"],
      ["Ctrl+Z", "sc.undo"],
      ["Ctrl+Y", "sc.redo"],
    ],
  },
  {
    title: "sc.search",
    items: [
      ["Alt+B", "sc.searchBytes"],
      ["Alt+T", "sc.searchText"],
      ["Alt+I", "sc.searchImmediate"],
      ["Alt+M", "sc.bookmark"],
      ["Ctrl+M", "sc.bookmarks"],
    ],
  },
  {
    title: "sc.debugger",
    items: [
      ["F9", "sc.dbg.start"],
      ["Shift+F5", "sc.dbg.stop"],
      ["F7", "sc.dbg.into"],
      ["F8", "sc.dbg.over"],
      ["F4", "sc.dbg.runTo"],
      ["F2", "sc.dbg.breakpoint"],
    ],
  },
];

/** The shortcut groups in the language of `t` (use with useT()). */
export function shortcutGroups(t: TFunction): ShortcutGroup[] {
  return GROUPS.map((g) => ({ title: t(g.title), items: g.items.map(([keys, what]) => ({ keys, what: t(what) })) }));
}

/** The groups in a fixed language, for code outside React. */
export function shortcutGroupsIn(lang: Lang): ShortcutGroup[] {
  return shortcutGroups((key, params) => translate(lang, key, params));
}
