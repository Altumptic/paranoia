import {
  ArrowRightLeft,
  Binary,
  Bookmark,
  Braces,
  Code2,
  Copy,
  Eraser,
  FileText,
  GitBranch,
  Hash,
  Sigma,
  MessageSquare,
  PenLine,
  CircleDot,
  CornerDownRight,
  Shapes,
  Share2,
  SkipForward,
  Type,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";

import { noreturnTarget } from "../annotate";
import { debug } from "../debug";
import { useT } from "../i18n";
import { hasNumber, openEnumDialog, setOperand, toggleHex } from "../operands";
import { fmtAddr, useStore } from "../store";

interface Entry {
  icon: LucideIcon;
  label: string;
  keys?: string;
  run(): void;
  disabled?: boolean;
}

/** Moves focus between the enabled items of a menu, wrapping around (as the menu bar does). */
function focusItem(menu: HTMLElement | null, dir: 1 | -1 | "first" | "last") {
  const items = [...(menu?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') ?? [])];
  if (!items.length) return;
  const i = items.indexOf(document.activeElement as HTMLButtonElement);
  const next = dir === "first" ? 0 : dir === "last" ? items.length - 1 : (i + dir + items.length) % items.length;
  items[i === -1 && dir === -1 ? items.length - 1 : next].focus();
}

/** Right-click menu for listing and graph lines, with the IDA commands in one place. */
export function ContextMenu() {
  const t = useT();
  const menu = useStore((s) => s.contextMenu);
  const info = useStore((s) => s.info);
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ x: number; y: number; maxHeight: number } | null>(null);
  const st = useStore.getState;
  // The function containing the clicked line, for "Mark as non-returning".
  const [fn, setFn] = useState<{ va: number; start: number } | null>(null);
  useEffect(() => {
    if (!menu) return;
    let live = true;
    st()
      .session?.functionAt(menu.va)
      .then((f) => live && f && setFn({ va: menu.va, start: f.address }))
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [menu, st]);

  useEffect(() => {
    if (!menu) return;
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent ? e.key === "Escape" : !ref.current?.contains(e.target as Node)) st().set("contextMenu", null);
    };
    window.addEventListener("mousedown", close);
    window.addEventListener("keydown", close);
    window.addEventListener("blur", () => st().set("contextMenu", null), { once: true });
    return () => {
      window.removeEventListener("mousedown", close);
      window.removeEventListener("keydown", close);
    };
  }, [menu, st]);

  // Keyboard: focus the first item on open, and give focus back to where it was on close.
  const open = menu != null;
  useEffect(() => {
    if (!open) return;
    const before = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    focusItem(ref.current, "first");
    return () => {
      if (before?.isConnected && (document.activeElement === document.body || document.activeElement === null)) before.focus();
    };
  }, [open]);

  // Keep the menu inside the window; a menu taller than the window scrolls. Measured in the menu's own
  // CSS pixels, so the interface size (root zoom) does not push it off screen.
  useLayoutEffect(() => {
    setPos(null);
    if (!menu || !ref.current) return;
    const el = ref.current;
    const r = el.getBoundingClientRect();
    const z = el.offsetHeight > 0 ? r.height / el.offsetHeight : 1;
    const maxHeight = Math.max(120, (window.innerHeight - 16) / z);
    const h = Math.min(el.offsetHeight, maxHeight);
    setPos({
      x: Math.max(8, Math.min(menu.x, (window.innerWidth - r.width) / z - 8)),
      y: Math.max(8, Math.min(menu.y, window.innerHeight / z - h - 8)),
      maxHeight,
    });
  }, [menu]);

  if (!menu) return null;
  const { va, ins } = menu;
  const isData = ins != null && ["db", "dw", "dd", "dq", "text", "extrn"].includes(ins.mnemonic);
  const isCond = ins?.flow === "condjump";
  const isCode = ins != null && !isData;
  const noreturnVa = noreturnTarget(ins, fn?.va === va ? fn.start : null);
  const isNoreturn = noreturnVa != null && (st().annotations.noreturn_functions ?? []).includes(noreturnVa);
  const noreturnName = st().functions.find((f) => f.address === noreturnVa)?.name ?? (noreturnVa == null ? null : fmtAddr(noreturnVa, info));

  const groups: Entry[][] = [
    [
      { icon: PenLine, label: t("m.rename"), keys: "N", run: () => st().set("dialog", { kind: "rename", va, initial: ins?.label ?? "" }) },
      { icon: MessageSquare, label: t("m.comment"), keys: ";", run: () => st().set("dialog", { kind: "comment", va, initial: ins?.user_comment ?? "" }) },
      { icon: Bookmark, label: t("m.bookmark"), keys: "Alt M", run: () => st().set("dialog", { kind: "bookmark", va, initial: st().annotations.bookmarks?.[String(va)] ?? "" }) },
      { icon: Share2, label: t("m.xrefs"), keys: "X", run: () => st().set("xrefsFor", va) },
      ...(ins?.target != null ? [{ icon: SkipForward, label: t("cx.follow"), keys: "Enter", run: () => st().goto(ins.target!) }] : []),
    ],
    [
      ...(isCode && hasNumber(ins)
        ? [
            { icon: Hash, label: t("cx.opHex"), keys: "H", run: () => toggleHex(ins!) },
            { icon: Type, label: t("cx.opChar"), keys: "R", run: () => setOperand(ins!, "char") },
            { icon: Binary, label: t("cx.opBin"), keys: "B", run: () => setOperand(ins!, "bin") },
            { icon: Sigma, label: t("cx.opEnum"), keys: "M", run: () => openEnumDialog(ins!) },
            { icon: Eraser, label: t("cx.opDefault"), run: () => setOperand(ins!, "default") },
          ]
        : []),
    ],
    [
      { icon: Code2, label: t("m.asCode"), keys: "C", run: () => st().item("code", va) },
      { icon: Hash, label: t("m.asData"), keys: "D", run: () => st().item("data", va) },
      { icon: Type, label: t("m.asString"), keys: "A", run: () => st().item("string", va) },
      { icon: Shapes, label: t("m.applyStruct"), keys: "Alt Q", run: () => st().set("dialog", { kind: "struct", va, initial: "" }) },
      { icon: Eraser, label: t("m.undefine"), keys: "U", run: () => st().item("undefine", va) },
      { icon: Braces, label: t("m.makeFunction"), keys: "P", run: () => st().makeFunction(va), disabled: isData },
      {
        icon: CircleDot,
        label: noreturnName == null ? t("m.markNoreturn") : t(isNoreturn ? "cx.unmarkNoreturn" : "cx.markNoreturn", { name: noreturnName }),
        run: () => void st().setNoreturn(noreturnVa!, !isNoreturn),
        disabled: isData || noreturnVa == null,
      },
    ],
    [
      { icon: Eraser, label: t("cx.patchNop"), run: () => st().patchInsn(va, "nop"), disabled: !isCode },
      { icon: ArrowRightLeft, label: t("cx.patchInvert"), run: () => st().patchInsn(va, "invert"), disabled: !isCond },
      { icon: SkipForward, label: t("cx.patchJmp"), run: () => st().patchInsn(va, "jmp"), disabled: !isCond },
    ],
    [
      { icon: CircleDot, label: st().breakpoints.has(va) ? t("cx.bpRemove") : t("cx.bpAdd"), keys: "F2", run: () => debug.toggleBreakpoint(va), disabled: !isCode },
      { icon: CornerDownRight, label: t("m.dbgRunTo"), keys: "F4", run: () => debug.runTo(va), disabled: st().debug?.state !== "paused" },
    ],
    [
      { icon: GitBranch, label: t("cx.openGraph"), keys: "Space", run: () => st().goto(va, { tab: "graph" }), disabled: !isCode },
      { icon: FileText, label: t("cx.openPseudo"), keys: "Tab", run: () => st().goto(va, { tab: "pseudo" }), disabled: !isCode },
      { icon: Binary, label: t("cx.openHex"), run: () => st().goto(va, { tab: "hex" }) },
      {
        icon: Copy,
        label: t("cx.copyAddr", { addr: fmtAddr(va, info) }),
        run: () => navigator.clipboard.writeText(`0x${va.toString(16).toUpperCase()}`).catch(() => st().toast(t("common.copyFailed"), "error")),
      },
    ],
  ];

  return (
    <div
      ref={ref}
      className="menu ctx-menu"
      style={{ left: (pos ?? menu).x, top: (pos ?? menu).y, maxHeight: pos?.maxHeight, overflowY: "auto" }}
      role="menu"
      aria-label={t("cx.label")}
      onContextMenu={(e) => e.preventDefault()}
      onKeyDown={(e) => {
        if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Home" || e.key === "End") {
          e.preventDefault();
          focusItem(ref.current, e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : e.key === "Home" ? "first" : "last");
        } else if (e.key === "Tab") {
          e.preventDefault();
          st().set("contextMenu", null);
        }
      }}
    >
      {groups.map((g, i) => (
        <div key={i} className="menu-group">
          {g.map((e) => (
            <button
              key={e.label}
              role="menuitem"
              className="menu-item"
              disabled={e.disabled}
              onClick={() => {
                st().set("contextMenu", null);
                e.run();
              }}
            >
              <e.icon size={14} />
              <span>{e.label}</span>
              {e.keys && <span className="menu-keys">{e.keys}</span>}
            </button>
          ))}
        </div>
      ))}
    </div>
  );
}
