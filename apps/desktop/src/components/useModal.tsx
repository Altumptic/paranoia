import { useEffect, type RefObject } from "react";

const FOCUSABLE = 'button:not(:disabled), [href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])';

function focusables(root: HTMLElement): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.offsetParent !== null || el === document.activeElement);
}

/**
 * Keyboard behaviour shared by every modal dialog, while `active`:
 * - focus moves into the dialog (an element that already took focus, e.g. with autoFocus, keeps it;
 *   otherwise the first field, else the primary button, else the dialog itself);
 * - Tab and Shift+Tab stay inside the dialog;
 * - when the dialog closes, focus returns to where it was before it opened.
 * Escape stays with each dialog, which already handles it.
 */
export function useModal(ref: RefObject<HTMLElement | null>, active: boolean) {
  useEffect(() => {
    if (!active) return;
    const root = ref.current;
    if (!root) return;
    const before = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!root.contains(document.activeElement)) {
      const first =
        root.querySelector<HTMLElement>("input:not(:disabled):not([type=checkbox]):not([type=radio]), textarea:not(:disabled), select:not(:disabled)") ??
        root.querySelector<HTMLElement>(".btn.primary:not(:disabled)") ??
        focusables(root)[0] ??
        root;
      if (first === root && !root.hasAttribute("tabindex")) root.setAttribute("tabindex", "-1");
      first.focus();
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Tab") return;
      const items = focusables(root);
      if (items.length === 0) {
        e.preventDefault();
        return;
      }
      const at = document.activeElement;
      const first = items[0];
      const last = items[items.length - 1];
      if (!root.contains(at)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
      } else if (e.shiftKey && (at === first || at === root)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && at === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("keydown", onKey, true);
      // Return focus unless the closing action already moved it somewhere on purpose.
      if (before?.isConnected && (document.activeElement === document.body || document.activeElement === null || root.contains(document.activeElement))) before.focus();
    };
  }, [ref, active]);
}
