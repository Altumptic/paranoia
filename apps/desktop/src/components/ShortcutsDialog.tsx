import { useEffect, useMemo, useRef, useState } from "react";

import { shortcutGroups } from "../shortcuts";
import { useT } from "../i18n";
import { useStore } from "../store";
import { useModal } from "./useModal";

/** Help → Keyboard shortcuts: every shortcut, filterable. */
export function ShortcutsDialog() {
  const t = useT();
  const open = useStore((s) => s.shortcutsOpen);
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (!open) return;
    setQuery("");
    const key = (e: KeyboardEvent) => e.key === "Escape" && useStore.getState().set("shortcutsOpen", false);
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [open]);

  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    return shortcutGroups(t).map((g) => ({
      ...g,
      items: g.items.filter((i) => !q || i.what.toLowerCase().includes(q) || i.keys.toLowerCase().includes(q) || g.title.toLowerCase().includes(q)),
    })).filter((g) => g.items.length > 0);
  }, [query, t]);

  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open);
  if (!open) return null;
  const close = () => useStore.getState().set("shortcutsOpen", false);
  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal shortcuts-dialog" role="dialog" aria-modal="true" aria-labelledby="shortcuts-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="shortcuts-title">
          {t("dlg.shortcuts.title")}
        </h2>
        <input className="input" autoFocus placeholder={t("dlg.shortcuts.filter")} aria-label={t("dlg.shortcuts.filterLabel")} value={query} onChange={(e) => setQuery(e.target.value)} />
        <div className="shortcuts-scroll">
          {groups.length === 0 && <p className="muted small">{t("dlg.shortcuts.none", { query })}</p>}
          {groups.map((g) => (
            <section key={g.title}>
              <div className="section-title">{g.title}</div>
              {g.items.map((i) => (
                <div key={g.title + i.keys} className="shortcut">
                  <span>{i.what}</span>
                  <span className="keys">
                    {i.keys.split("+").map((p) => (
                      <span key={p} className="kbd">
                        {p}
                      </span>
                    ))}
                  </span>
                </div>
              ))}
            </section>
          ))}
        </div>
        <div className="modal-actions">
          <span className="muted small">{t("dlg.escClose")}</span>
          <button className="btn sm primary" onClick={close}>
            {t("dlg.done")}
          </button>
        </div>
      </div>
    </div>
  );
}
