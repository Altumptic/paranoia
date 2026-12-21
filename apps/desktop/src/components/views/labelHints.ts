import type { Instruction } from "../../engine/types";
import { glossOf } from "../../explain";

/**
 * Plain-language hints beside labels, derived from the code and nothing else. A hint exists only when this
 * exact shape is present in the listing: a call to a memory allocator, then a test of its result, then a
 * conditional branch on that test. The branch target and the fall-through are then "no memory" / "memory ok".
 */
export type LabelHint = "memOk" | "memNone";

const RESULT_REG = /^(rax|eax|x0|w0|r0)$/;
/** The branch is taken when the result is zero (null). */
const TAKEN_IF_NULL = /^(je|jz|cbz|b\.eq|beq)$/;
const TAKEN_IF_SET = /^(jne|jnz|cbnz|b\.ne|bne)$/;

function calleeName(ins: Instruction): string | null {
  if (ins.flow !== "call" || ins.operands.length !== 1 || ins.operands[0].k !== "symbol") return null;
  return ins.operands[0].t.replace(/@plt$/i, "").replace(/^(j_|__imp_)/, "").replace(/^_+/, "");
}

export function labelHints(insns: Instruction[]): Map<number, LabelHint> {
  const out = new Map<number, LabelHint>();
  for (let i = 2; i < insns.length; i++) {
    const br = insns[i];
    if (br.flow !== "condjump" || br.target == null) continue;
    const isNull = TAKEN_IF_NULL.test(br.mnemonic);
    if (!isNull && !TAKEN_IF_SET.test(br.mnemonic)) continue;
    // `cbz x0, L` tests the result by itself; x86 needs `test rax, rax` in between.
    let callAt = i - 1;
    const cbz = /^cbn?z$/.test(br.mnemonic);
    if (cbz) {
      if (!RESULT_REG.test(br.operands[0]?.t ?? "")) continue;
    } else {
      const test = insns[i - 1];
      const regs = test.operands.filter((t) => t.k === "register");
      if (test.mnemonic !== "test" || regs.length !== 2 || regs[0].t !== regs[1].t || !RESULT_REG.test(regs[0].t)) continue;
      callAt = i - 2;
    }
    const name = calleeName(insns[callAt]);
    if (!name || glossOf(name) !== "alloc") continue;
    const taken: LabelHint = isNull ? "memNone" : "memOk";
    const fall: LabelHint = isNull ? "memOk" : "memNone";
    if (!out.has(br.target)) out.set(br.target, taken);
    const next = insns[i + 1];
    if (next && !out.has(next.address)) out.set(next.address, fall);
  }
  return out;
}
