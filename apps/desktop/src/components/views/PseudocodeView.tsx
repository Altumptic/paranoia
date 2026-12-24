import { Code2, Copy, Loader2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import type { Pseudocode, Token } from "../../engine/types";
import { useT } from "../../i18n";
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
  const t = useT();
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
          <p>{t("view.noFunction")}</p>
          <button className="btn sm" onClick={() => st().set("centerTab", "disasm")}>
            <Code2 size={13} /> {t("view.openListing")}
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
      st().toast(t("view.pseudo.copied"), "success");
    } catch {
      st().toast(t("view.pseudo.noClipboard"), "error");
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
        <span className="muted small">{mode === "ssa" ? (code.note ?? t("view.pseudo.ssaNote")) : t("view.pseudo.note")}</span>
        <span className="pseudo-abi">
          {info.arch === "arm64"
            ? t("view.pseudo.abi.arm64")
            : info.arch === "thumb"
              ? t("view.pseudo.abi.thumb")
              : info.arch === "x86"
              ? t("view.pseudo.abi.x86")
              : info.format === "pe"
                ? t("view.pseudo.abi.win64")
                : t("view.pseudo.abi.sysv")}
        </span>
        <span className="flex1" />
        <div className="seg pseudo-seg" role="group" aria-label={t("view.pseudo.mode")}>
          {(["c", "cssa", "ssa"] as const).map((m) => (
            <button
              key={m}
              className={`seg-btn ${mode === m ? "on" : ""}`}
              aria-pressed={mode === m}
              title={m === "ssa" ? t("view.pseudo.hint.ssa") : m === "cssa" ? t("view.pseudo.hint.cssa") : t("view.pseudo.hint.c")}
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
              {m === "c" ? t("view.pseudo.mode.c") : m === "cssa" ? t("view.pseudo.mode.cssa") : t("view.pseudo.mode.ssa")}
            </button>
          ))}
        </div>
        <button className="btn sm" onClick={copy}>
          <Copy size={13} /> {t("common.copy")}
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
                {l.tokens.map((tok, k) => {
                  const target = tok.k === "symbol" ? byName.get(tok.t) : undefined;
                  const markable = isVar(tok.t) || (tok.k === "number" && tok.t !== "0");
                  return (
                    <span
                      key={k}
                      className={`${target != null ? "t-target" : CLASS[tok.k]} ${target != null ? "link-tok" : ""} ${highlight != null && tok.t === highlight && !target ? "hl" : ""}`}
                      onDoubleClick={
                        target != null
                          ? () => st().goto(target, { tab: "pseudo" })
                          : isVar(tok.t)
                          ? () => typeVar(tok.t)
                          : undefined
                      }
                      onClick={
                        target != null
                          ? (e) => (e.ctrlKey || e.metaKey) && st().goto(target, { tab: "pseudo" })
                          : markable
                          ? () => st().set("highlight", st().highlight === tok.t ? null : tok.t)
                          : undefined
                      }
                      title={target != null ? t("view.pseudo.openTip") : isVar(tok.t) ? t("view.pseudo.varTip") : undefined}
                    >
                      {tok.t}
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
