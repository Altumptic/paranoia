import { useEffect, useMemo, useState } from "react";

import { SHORTCUTS } from "../shortcuts";
import { useStore } from "../store";

/** Help → Keyboard shortcuts: every shortcut, filterable. */
export function ShortcutsDialog() {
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
    return SHORTCUTS.map((g) => ({
      ...g,
      items: g.items.filter((i) => !q || i.what.toLowerCase().includes(q) || i.keys.toLowerCase().includes(q) || g.title.toLowerCase().includes(q)),
    })).filter((g) => g.items.length > 0);
  }, [query]);

  if (!open) return null;
  const close = () => useStore.getState().set("shortcutsOpen", false);
  return (
    <div className="modal-veil" onMouseDown={close}>
      <div className="modal shortcuts-dialog" role="dialog" aria-modal="true" aria-label="Keyboard shortcuts" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-title">Keyboard shortcuts</div>
        <input className="input" autoFocus placeholder="Filter: rename, F8, search…" aria-label="Filter shortcuts" value={query} onChange={(e) => setQuery(e.target.value)} />
        <div className="shortcuts-scroll">
          {groups.length === 0 && <p className="muted small">No shortcut matches "{query}".</p>}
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
          <span className="muted small">Esc to close</span>
          <button className="btn sm primary" onClick={close}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
