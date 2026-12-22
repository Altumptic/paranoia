import { useEffect, useRef, useState } from "react";

import { desktop, type RawGuess, type RawOpen } from "../engine/client";
import { useT } from "../i18n";
import { useStore } from "../store";
import { useModal } from "./useModal";

/** CPUs a header-less image can be opened as (the names `paranoia --arch` takes). */
const ARCHES: { id: string; label: string }[] = [
  { id: "thumb", label: "ARM Thumb-2 (Cortex-M)" },
  { id: "arm", label: "ARM 32-bit" },
  { id: "arm64", label: "AArch64" },
  { id: "x86", label: "x86 (32-bit)" },
  { id: "x86-64", label: "x86-64" },
  { id: "mips", label: "MIPS (32-bit)" },
  { id: "mips64", label: "MIPS (64-bit)" },
  { id: "ppc", label: "PowerPC (32-bit)" },
  { id: "ppc64", label: "PowerPC (64-bit)" },
  { id: "riscv32", label: "RISC-V (32-bit)" },
  { id: "riscv64", label: "RISC-V (64-bit)" },
];

/** Parses an address typed as hex (`0x08000000` or `08000000`); null when empty, NaN when invalid. */
function parseAddr(s: string): number | null {
  const t = s.trim().replace(/^0x/i, "");
  if (!t) return null;
  return /^[0-9a-f]+$/i.test(t) && t.length <= 13 ? parseInt(t, 16) : NaN;
}

/**
 * File → Open firmware or raw image…, and what appears when a file has no PE / ELF / Mach-O header:
 * the file cannot say which CPU it is for or where it is loaded, so you do. The fields start from the
 * engine's guess (a Cortex-M vector table, or pointers to strings that agree on a base).
 */
export function RawOpenDialog() {
  const t = useT();
  const target = useStore((s) => s.rawOpen);
  const [arch, setArch] = useState("thumb");
  const [base, setBase] = useState("");
  const [entry, setEntry] = useState("");
  const [big, setBig] = useState(false);
  const [guess, setGuess] = useState<RawGuess | null>(null);
  const [asked, setAsked] = useState(false);

  const close = () => useStore.getState().set("rawOpen", null);

  useEffect(() => {
    if (!target || !desktop) return;
    setGuess(null);
    setAsked(false);
    setBase("");
    setEntry("");
    desktop
      .engine({ op: "raw_guess", path: target.path })
      .then((g) => {
        const r = g as RawGuess;
        setGuess(r);
        if (r.arch_name) setArch(r.arch_name);
        setBig(r.big_endian);
        if (r.base != null) setBase(`0x${r.base.toString(16)}`);
      })
      .catch(() => setGuess(null))
      .finally(() => setAsked(true));
  }, [target]);

  useEffect(() => {
    if (!target) return;
    const key = (e: KeyboardEvent) => e.key === "Escape" && close();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [target]);
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, !!target);

  if (!target) return null;
  const hasAddresses = guess?.container != null;
  const baseNum = parseAddr(base);
  const entryNum = parseAddr(entry);
  const invalid = Number.isNaN(baseNum) || Number.isNaN(entryNum);

  const open = () => {
    if (invalid) return;
    const raw: RawOpen = { arch };
    if (!hasAddresses && baseNum != null) raw.base = baseNum;
    if (entryNum != null) raw.entry = entryNum;
    if (big) raw.big_endian = true;
    close();
    void useStore.getState().open({ kind: "path", path: target.path, raw });
  };

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal raw-modal" role="dialog" aria-modal="true" aria-labelledby="raw-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="raw-title">
          {t("dlg.raw.title")}
        </h2>
        <p className="muted small">
          <span className="mono">{target.name}</span> {t("dlg.raw.intro")}
          {guess?.container ? ` ${t("dlg.raw.container", { container: guess.container })}` : ""} {t(hasAddresses ? "dlg.raw.needCpu" : "dlg.raw.needCpuBase")}
        </p>
        <label className="ai-field">
          <span>{t("dlg.raw.arch")}</span>
          <select className="input" value={arch} onChange={(e) => setArch(e.target.value)}>
            {ARCHES.map((a) => (
              <option key={a.id} value={a.id}>
                {a.label}
              </option>
            ))}
          </select>
        </label>
        {!hasAddresses && (
          <label className="ai-field">
            <span>{t("dlg.raw.base")}</span>
            <input className="input mono" value={base} placeholder="0x08000000" spellCheck={false} onChange={(e) => setBase(e.target.value)} />
          </label>
        )}
        <label className="ai-field">
          <span>{t("dlg.raw.entry")}</span>
          <input className="input mono" value={entry} placeholder={t("dlg.raw.entryPh")} spellCheck={false} onChange={(e) => setEntry(e.target.value)} />
        </label>
        <label className="ai-check">
          <input type="checkbox" checked={big} onChange={(e) => setBig(e.target.checked)} />
          <span>{t("dlg.raw.big")}</span>
        </label>
        {asked && guess && guess.notes.length > 0 && (
          <div className="raw-guess small">
            <strong>{t("dlg.raw.suggested")}</strong> {guess.notes.join(" ")} <span className="muted">{t("dlg.raw.guessNote")}</span>
          </div>
        )}
        {asked && guess && guess.notes.length === 0 && !hasAddresses && <div className="muted small">{t("dlg.raw.noSuggestion")}</div>}
        {invalid && <div className="update-bad small">{t("dlg.raw.invalid")}</div>}
        <div className="modal-actions">
          <span className="muted small">{t("dlg.escCancel")}</span>
          <button className="btn sm" onClick={close}>
            {t("common.cancel")}
          </button>
          <button className="btn sm primary" onClick={open} disabled={invalid}>
            {t("dlg.raw.open")}
          </button>
        </div>
      </div>
    </div>
  );
}
