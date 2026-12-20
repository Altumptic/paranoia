import { Code2, Copy, Loader2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import type { Pseudocode, Token } from "../../engine/types";
import { readPrefs } from "../../prefs";
import { useStore } from "../../store";

const CLASS: Record<Token["k"], string> = {
  text: "t-text",
  register: "t-reg",
  number: "t-num",
  keyword: "t-kw p-kw",
  symbol: "t-sym",
  address: "t-addr",
  punct: "t-punct",
  prefix: "t-kw",
};

export function PseudocodeView() {
  const session = useStore((s) => s.session)!;
  const info = useStore((s) => s.info)!;
  const cursor = useStore((s) => s.cursor);
  const revision = useStore((s) => s.revision);
  const functions = useStore((s) => s.functions);
  const highlight = useStore((s) => s.highlight);
  const st = useStore.getState;
  const [code, setCode] = useState<Pseudocode | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "none">("loading");
  // C generated from the SSA form (the default), the line-based C view, or the SSA form itself.
  const [mode, setMode] = useState<"c" | "cssa" | "ssa">(() => {
    try {
      const m = localStorage.getItem("paranoia.pseudo.mode");
      return m === "ssa" || m === "cssa" || m === "c" ? m : readPrefs().defaultPseudoMode;
    } catch {
      return readPrefs().defaultPseudoMode;
    }
  });
  const fetchView = (va: number) => (mode === "ssa" ? session.ssa(va) : mode === "cssa" ? session.pseudocodeFromSsa(va) : session.pseudocode(va));
  const box = useRef<HTMLDivElement>(null);

  const byName = useMemo(() => new Map(functions.map((f) => [f.name, f.address])), [functions]);
  const varNames = useStore((s) => s.annotations.var_names);
  // User names of this function's variables, and back to the generated names the engine keys by.
  const renamed = (code && varNames?.[String(code.address)]) || {};
  const generated = (shown: string) => Object.entries(renamed).find(([, user]) => user === shown)?.[0] ?? shown;
  // Variables the `Y` (type variable) and `N` (rename) commands apply to.
  const isVar = (t: string) => /^(a\d+|v\d+|var_[0-9A-Fa-f]+|arg_[0-9A-Fa-f]+)$/.test(t) || Object.values(renamed).includes(t);

  const inside = code && cursor != null && functions.some((f) => f.address === code.address && cursor >= f.address && cursor < f.address + Math.max(1, f.size));
  useEffect(() => {
    if (cursor == null) return;
    if (inside && code) return;
    let live = true;
    setState("loading");
    fetchView(cursor).then((p) => {
      if (!live) return;
      setCode(p);
      setState(p ? "ready" : "none");
    });
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cursor, session, mode]);

  useEffect(() => {
    if (!code) return;
    let live = true;
    fetchView(code.address).then((p) => live && p && setCode(p));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [revision]);

  // Highlight the line for the current instruction and keep it visible.
  const activeLine = useMemo(() => {
    if (!code || cursor == null) return -1;
    let best = -1;
    let bestAddr = -1;
    code.lines.forEach((l, i) => {
      if (l.address != null && l.address <= cursor && l.address > bestAddr) {
        best = i;
        bestAddr = l.address;
      }
    });
    return best;
  }, [code, cursor]);
  useEffect(() => {
    box.current?.querySelector(".pl.active")?.scrollIntoView({ block: "nearest" });
  }, [activeLine]);

  if (state === "none")
    return (
      <div className="empty">
        <div>
          <p>No function at this address.</p>
          <button className="btn sm" onClick={() => st().set("centerTab", "disasm")}>
            <Code2 size={13} /> Open listing
          </button>
        </div>
      </div>
    );
  if (!code)
    return (
      <div className="empty">
        <Loader2 className="spin" size={18} />
      </div>
    );

  const copy = async () => {
    const text = code.lines.map((l) => "    ".repeat(l.indent) + l.tokens.map((t) => t.t).join("")).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      st().toast("Pseudocode copied", "success");
    } catch {
      st().toast("Clipboard is not available", "error");
    }
  };

  const typeVar = (shown: string) => {
    const name = generated(shown);
    const current = st().annotations.var_types?.[String(code.address)]?.[name] ?? "";
    st().set("dialog", { kind: "vartype", va: code.address, initial: current, varName: name });
  };
  const renameVar = (shown: string) => {
    st().set("dialog", { kind: "varname", va: code.address, initial: shown === generated(shown) ? "" : shown, varName: generated(shown) });
  };

  return (
    <div className="pseudo-wrap">
      <div className="pseudo-bar">
        <span className="pseudo-title mono">{code.name}</span>
        <span className="badge">
          {info.arch === "arm64"
            ? "AArch64 · AAPCS64 · experimental"
            : info.arch === "thumb"
              ? "Thumb-2 · AAPCS · experimental"
              : info.arch === "x86"
              ? "x86 · cdecl"
              : info.format === "pe"
                ? "x64 · Microsoft ABI"
                : "x64 · System V ABI"}
        </span>
        <span className="muted small">{mode === "ssa" ? (code.note ?? "SSA form") : "Lifted pseudocode — verify against the listing"}</span>
        <span className="flex1" />
        <div className="seg pseudo-seg" role="group" aria-label="View">
          {(["c", "cssa", "ssa"] as const).map((m) => (
            <button
              key={m}
              className={`seg-btn ${mode === m ? "on" : ""}`}
              aria-pressed={mode === m}
              title={
                m === "ssa"
                  ? "SSA form: phi nodes, one definition per value, constants and dead code"
                  : m === "cssa"
                    ? "C generated from the SSA form (the default). On random x86-64 functions it agrees with the processor far more often than the C view (docs/VERIFICATION.md)"
                    : "C-like pseudocode built line by line. On x86 it can compute something else than the code does when 32-bit values or partial registers are involved: check the listing, or use C·SSA"
              }
              onClick={() => {
                if (m === mode) return;
                try {
                  localStorage.setItem("paranoia.pseudo.mode", m);
                } catch {
                  /* not persisted */
                }
                setCode(null);
                setState("loading");
                setMode(m);
              }}
            >
              {m === "c" ? "C" : m === "cssa" ? "C·SSA" : "SSA"}
            </button>
          ))}
        </div>
        <button className="btn sm" onClick={copy}>
          <Copy size={13} /> Copy
        </button>
      </div>
      {code.note && code.lines.length === 0 ? (
        <div className="empty">{code.note}</div>
      ) : (
        <div
          ref={box}
          className="pseudo mono selectable"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Tab" || e.key === "F5") {
              e.preventDefault();
              st().set("centerTab", "disasm");
            } else if ((e.key === "n" || e.key === "N") && mode !== "ssa" && highlight && isVar(highlight)) {
              // A variable is selected: rename it; otherwise N renames the function.
              e.preventDefault();
              renameVar(highlight);
            } else if (e.key === "n" || e.key === "N") {
              e.preventDefault();
              st().set("dialog", { kind: "rename", va: code.address, initial: code.name });
            } else if ((e.key === "y" || e.key === "Y") && highlight && isVar(highlight)) {
              e.preventDefault();
              typeVar(highlight);
            } else if (e.key === "y" || e.key === "Y") {
              // No variable selected: Y sets the prototype of the function.
              e.preventDefault();
              void st().editPrototype(code.address);
            }
          }}
        >
          {code.lines.map((l, i) => (
            <div key={i} className={`pl ${i === activeLine ? "active" : ""}`} onMouseDown={() => l.address != null && st().setCursor(l.address)}>
              <span className="pl-gutter">{l.address != null ? l.address.toString(16).toUpperCase().slice(-6) : ""}</span>
              <span className="pl-code" style={{ paddingLeft: l.indent * 28 }}>
                {l.tokens.map((t, k) => {
                  const target = t.k === "symbol" ? byName.get(t.t) : undefined;
                  const markable = isVar(t.t) || (t.k === "number" && t.t !== "0");
                  return (
                    <span
                      key={k}
                      className={`${CLASS[t.k]} ${target != null ? "link-tok" : ""} ${highlight != null && t.t === highlight && !target ? "hl" : ""}`}
                      onDoubleClick={
                        target != null
                          ? () => st().goto(target, { tab: "pseudo" })
                          : isVar(t.t)
                          ? () => typeVar(t.t)
                          : undefined
                      }
                      onClick={
                        target != null
                          ? (e) => (e.ctrlKey || e.metaKey) && st().goto(target, { tab: "pseudo" })
                          : markable
                          ? () => st().set("highlight", st().highlight === t.t ? null : t.t)
                          : undefined
                      }
                      title={target != null ? "Double-click to open" : isVar(t.t) ? "Click to select · N rename · Double-click or Y to type" : undefined}
                    >
                      {t.t}
                    </span>
                  );
                })}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
