import type { Instruction, Token } from "../../engine/types";
import { hex, useStore } from "../../store";

// Five colours only (see docs/BRAND.md): normal, call (+ target name), jump, operand, address / raw name.
// Class names are kept for the other users of these classes (CompareDialog, pseudocode); views.css maps them.
const TOKEN_CLASS: Record<Token["k"], string> = {
  text: "t-text",
  register: "t-reg",
  number: "t-num",
  keyword: "t-kw",
  symbol: "t-sym",
  address: "t-addr",
  punct: "t-punct",
  prefix: "t-kw",
};

/** Auto-generated names with no meaning of their own: shown grey, as the raw address of a function. */
const RAW_NAME = /^(sub|nullsub|j_sub)_[0-9A-Fa-f]+$/;
/** Local labels read like operands. */
const LABEL_NAME = /^(loc|off|unk|byte|word|dword|qword|stru|flt|dbl|asc|def)_[0-9A-Fa-f]+$/;

export function mnemonicClass(ins: Instruction): string {
  switch (ins.flow) {
    case "call":
      return "m-call";
    case "jump":
    case "condjump":
      return "m-jump";
    case "ret":
    case "interrupt":
      return "m-plain";
    default:
      return ["align", "db", "dw", "dd", "dq", "text", "extrn", ".word"].includes(ins.mnemonic) ? "m-data" : "m-plain";
  }
}

/**
 * The raw address that goes grey next to a readable call target: `strlen  sub_25B0`. Only for a call or a tail
 * jump whose single operand is a name; a bare `sub_xxxx` already is the raw name.
 */
export function rawTarget(ins: Instruction): string | null {
  if ((ins.flow !== "call" && ins.flow !== "jump") || ins.target == null) return null;
  if (ins.operands.length !== 1 || ins.operands[0].k !== "symbol") return null;
  const name = ins.operands[0].t;
  if (RAW_NAME.test(name) || LABEL_NAME.test(name)) return null;
  return `sub_${hex(ins.target)}`;
}

/** `call qword ptr [RtlCaptureContext]`: a call through an import slot, the one name in the brackets is the target. */
function isIndirectImport(ins: Instruction, t: Token): boolean {
  if ((ins.flow !== "call" && ins.flow !== "jump") || t.k !== "symbol") return false;
  const syms = ins.operands.filter((o) => o.k === "symbol");
  return syms.length === 1 && ins.operands.some((o) => o.k === "punct" && o.t === "[") && !ins.operands.some((o) => o.k === "register");
}

function operandClass(ins: Instruction, t: Token): string {
  if (isIndirectImport(ins, t)) return RAW_NAME.test(t.t) || LABEL_NAME.test(t.t) ? "t-raw" : "t-target";
  if (t.k === "symbol" && (ins.flow === "call" || ins.flow === "jump") && ins.operands.length === 1) {
    if (RAW_NAME.test(t.t)) return "t-raw";
    if (!LABEL_NAME.test(t.t)) return "t-target";
  }
  return TOKEN_CLASS[t.k];
}

/** Mnemonic + operands + comments of one instruction. Clicking a symbol / address follows it. */
export function InstructionText({ ins, onFollow }: { ins: Instruction; onFollow?(va: number): void }) {
  const followable = ins.target != null && onFollow;
  const highlight = useStore((s) => s.highlight);
  // Clicking a register / number / name highlights every occurrence (IDA's yellow marker).
  const mark = (text: string) => useStore.getState().set("highlight", useStore.getState().highlight === text ? null : text);
  const raw = rawTarget(ins);
  return (
    <>
      <span className={`mnem ${mnemonicClass(ins)} ${highlight === ins.mnemonic ? "hl" : ""}`} onClick={() => mark(ins.mnemonic)}>
        {ins.mnemonic}
      </span>
      <span className="ops">
        {ins.operands.map((t, i) => {
          const link = followable && (t.k === "symbol" || t.k === "address");
          return (
            <span
              key={i}
              className={`${operandClass(ins, t)} ${link ? "link-tok" : ""} ${highlight != null && t.t === highlight && t.k !== "punct" ? "hl" : ""}`}
              onClick={(e) => {
                if (t.k === "punct") return;
                // Ctrl/Cmd-click or a click on a name follows it; anything else highlights.
                if (link && (e.ctrlKey || e.metaKey || t.k === "symbol")) {
                  e.stopPropagation();
                  onFollow!(ins.target!);
                } else {
                  mark(t.t);
                }
              }}
            >
              {t.t}
            </span>
          );
        })}
        {raw && <span className="t-raw raw-addr">{raw}</span>}
      </span>
      {(ins.user_comment || ins.comment) && (
        <span className="cmt">
          {ins.user_comment && <span className="cmt-user">; {ins.user_comment}</span>}
          {ins.comment && <span className={ins.comment.startsWith('"') || ins.comment.startsWith('L"') ? "cmt-str" : "cmt-auto"}>; {ins.comment}</span>}
        </span>
      )}
    </>
  );
}
