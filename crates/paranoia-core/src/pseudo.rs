//! Pseudocode: a lightweight lifter from x86 / x86-64 to readable C-like text.
//!
//! It is simple on purpose and not a full decompiler. Each instruction
//! is translated to a statement, flags are folded into the conditional jump that
//! consumes them, calls receive arguments from the calling convention, strings
//! and names are inlined, and two structuring passes recover `if { }` regions
//! and `do { } while` loops. Anything else falls back to labels and `goto`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use iced_x86::{ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction as Ins, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};

use crate::model::{Arch, Format, StringEncoding, Token, TokenKind};
use crate::Binary;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PseudoLine {
    /// Instruction address this line came from (for listing sync).
    pub address: Option<u64>,
    pub indent: u8,
    pub tokens: Vec<Token>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pseudocode {
    pub address: u64,
    pub name: String,
    pub lines: Vec<PseudoLine>,
    pub note: Option<String>,
}

// ------------------------------------------------------------------------------------------------
// Token building

#[derive(Default)]
struct Line {
    toks: Vec<Token>,
}

impl Line {
    fn push(&mut self, t: impl Into<String>, k: TokenKind) -> &mut Self {
        let t = t.into();
        if let Some(last) = self.toks.last_mut() {
            if last.k == k && matches!(k, TokenKind::Punct | TokenKind::Text) {
                last.t.push_str(&t);
                return self;
            }
        }
        self.toks.push(Token { t, k });
        self
    }
    fn kw(&mut self, t: &str) -> &mut Self {
        self.push(t, TokenKind::Keyword)
    }
    fn p(&mut self, t: &str) -> &mut Self {
        self.push(t, TokenKind::Punct)
    }
    fn sp(&mut self) -> &mut Self {
        self.push(" ", TokenKind::Text)
    }
    fn extend(&mut self, e: Expr) -> &mut Self {
        for t in e.0 {
            self.push(t.t, t.k);
        }
        self
    }
}

/// A rendered expression (token list) plus whether it needs parentheses when nested.
#[derive(Clone, Default)]
struct Expr(Vec<Token>, bool);

impl Expr {
    fn tok(t: impl Into<String>, k: TokenKind) -> Self {
        Expr(vec![Token { t: t.into(), k }], false)
    }
    fn reg(r: &str) -> Self {
        Self::tok(r, TokenKind::Register)
    }
    fn num(v: i128) -> Self {
        let s = if v < 0 {
            if -v < 10 {
                format!("-{}", -v)
            } else {
                format!("-0x{:x}", -v)
            }
        } else if v < 10 {
            v.to_string()
        } else {
            format!("0x{v:x}")
        };
        Self::tok(s, TokenKind::Number)
    }
    fn binop(a: Expr, op: &str, b: Expr) -> Self {
        let mut v = a.wrap().0;
        v.push(Token { t: format!(" {op} "), k: TokenKind::Punct });
        v.extend(b.wrap().0);
        Expr(v, true)
    }
    fn wrap(self) -> Self {
        if !self.1 {
            return self;
        }
        let mut v = vec![Token { t: "(".into(), k: TokenKind::Punct }];
        v.extend(self.0);
        v.push(Token { t: ")".into(), k: TokenKind::Punct });
        Expr(v, false)
    }
    fn text(&self) -> String {
        self.0.iter().map(|t| t.t.as_str()).collect()
    }
}

// ------------------------------------------------------------------------------------------------

/// Registers that can carry arguments into a call. 32-bit code passes most on the stack, but
/// `thiscall` puts `this` in ecx and `fastcall` uses ecx / edx, so those count as read by calls.
/// The decoded blocks of an x86 function by address, with their successors.
type X86Blocks = BTreeMap<u64, (Vec<Ins>, Vec<crate::model::Edge>)>;

/// A function in SSA form and what its C text needs to know.
struct SsaForm {
    f: crate::ssa::SsaFunction,
    /// Argument registers in calling-convention order (empty when arguments are on the stack).
    args: Vec<u8>,
    /// The code before a `ret` writes the result register.
    returns: bool,
    /// Jump tables: jump address, targets in table order.
    switches: HashMap<u64, Vec<u64>>,
}

fn ssa_args(bits: u32, format: Format) -> &'static [Register] {
    use Register as R;
    match (bits, format) {
        (64, Format::Pe) => &[R::RCX, R::RDX, R::R8, R::R9],
        (64, _) => &[R::RDI, R::RSI, R::RDX, R::RCX, R::R8, R::R9],
        _ => &[R::ECX, R::EDX],
    }
}

fn ssa_volatile(bits: u32, format: Format) -> &'static [Register] {
    use Register as R;
    match (bits, format) {
        (32, _) => &[R::EAX, R::ECX, R::EDX],
        (_, Format::Pe) => &[R::RAX, R::RCX, R::RDX, R::R8, R::R9, R::R10, R::R11],
        _ => &[R::RAX, R::RCX, R::RDX, R::RSI, R::RDI, R::R8, R::R9, R::R10, R::R11],
    }
}

/// The SSA view of a function: its lines and a summary note.
fn ssa_page(address: u64, name: String, s: &crate::ssa::SsaFunction) -> Pseudocode {
    let st = &s.stats;
    let note = format!(
        "SSA: {} blocks, {} phi nodes, {} values, {} constants, {} copies, {} dead definitions",
        st.blocks, st.phis, st.values, st.constants, st.copies, st.dead
    );
    let lines = s
        .lines()
        .into_iter()
        .map(|(indent, text, address, dead)| PseudoLine { address, indent, tokens: ssa_tokens(&text, dead) })
        .collect();
    Pseudocode { address, name, lines, note: Some(note) }
}

/// Token kinds for an SSA text line (values, numbers, keywords, block labels).
fn ssa_tokens(text: &str, dead: bool) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    let (code, comment) = match text.find("  //") {
        Some(i) => (&text[..i], Some(&text[i..])),
        None => (text, None),
    };
    let mut word = String::new();
    let flush = |w: &mut String, out: &mut Vec<Token>| {
        if w.is_empty() {
            return;
        }
        let k = if w.starts_with("block_") || w.starts_with("sub_") {
            TokenKind::Symbol
        } else if matches!(w.as_str(), "phi" | "call" | "return" | "branch" | "if" | "jump" | "via") {
            TokenKind::Keyword
        } else if w.starts_with("0x") || w.chars().all(|c| c.is_ascii_digit()) {
            TokenKind::Number
        } else if w.rsplit_once('_').is_some_and(|(r, n)| !r.is_empty() && n.chars().all(|c| c.is_ascii_digit())) {
            TokenKind::Register
        } else {
            TokenKind::Text
        };
        out.push(Token { t: std::mem::take(w), k });
    };
    for c in code.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(Token { t: c.to_string(), k: TokenKind::Punct });
        }
    }
    flush(&mut word, &mut out);
    if let Some(c) = comment {
        out.push(Token { t: c.to_string(), k: TokenKind::Text });
    }
    if dead {
        out.push(Token { t: "  // dead".into(), k: TokenKind::Text });
    }
    crate::pseudo_opt::merge(out)
}

fn reg_name(r: Register) -> String {
    format!("{r:?}").to_lowercase()
}

fn size_type(bytes: usize) -> &'static str {
    match bytes {
        1 => "uint8_t",
        2 => "uint16_t",
        4 => "uint32_t",
        8 => "uint64_t",
        16 => "__m128",
        32 => "__m256",
        _ => "void",
    }
}

fn cond_op(cc: ConditionCode, signed_hint: bool) -> (&'static str, bool) {
    // (operator, is_signed)
    match cc {
        ConditionCode::e => ("==", signed_hint),
        ConditionCode::ne => ("!=", signed_hint),
        ConditionCode::b => ("<", false),
        ConditionCode::ae => (">=", false),
        ConditionCode::be => ("<=", false),
        ConditionCode::a => (">", false),
        ConditionCode::l => ("<", true),
        ConditionCode::ge => (">=", true),
        ConditionCode::le => ("<=", true),
        ConditionCode::g => (">", true),
        _ => ("?", false),
    }
}

fn negate(cc: ConditionCode) -> ConditionCode {
    use ConditionCode::*;
    match cc {
        o => no,
        no => o,
        b => ae,
        ae => b,
        e => ne,
        ne => e,
        be => a,
        a => be,
        s => ns,
        ns => s,
        p => np,
        np => p,
        l => ge,
        ge => l,
        le => g,
        g => le,
        None => None,
    }
}

/// The flag-producing instruction a conditional consumes.
#[derive(Clone)]
enum Flags {
    Cmp(Expr, Expr),
    Test(Expr, Expr),
    /// Result of arithmetic (`dec ecx; jnz`) compared against zero.
    Result(Expr),
}

struct Ctx<'a> {
    bin: &'a Binary,
    bits: u32,
    frame_reg: Option<Register>,
    /// For a stack-pointer copy that is not a classic frame pointer (MSVC's `mov rax, rsp`
    /// before `push`/`sub rsp`): what to add to a displacement off that register to get the
    /// same slot relative to `rsp` after the prologue, so both spellings get one name.
    frame_shift: Option<i128>,
    labels: BTreeSet<u64>,
    /// Registers assigned since the last call, used to guess call arguments.
    written: Vec<Register>,
    pushes: Vec<Expr>,
    /// Callee-saved register spills in the prologue and their reloads before `ret`.
    skip: BTreeSet<u64>,
    /// Block positions and predecessors, built once per function so the structuring below asks
    /// "who jumps here" without rescanning every block (it was quadratic in the block count).
    cfg: std::rc::Rc<BlockIndex>,
}

/// Position of each block in address order, and the edges into each block:
/// (source, kind, the source ends with a conditional branch).
#[derive(Default)]
struct BlockIndex {
    pos: HashMap<u64, usize>,
    preds: HashMap<u64, Vec<(u64, crate::model::EdgeKind, bool)>>,
}

impl BlockIndex {
    fn new(blocks: &BTreeMap<u64, (Vec<Ins>, Vec<crate::model::Edge>)>, order: &[u64]) -> Self {
        let pos = order.iter().enumerate().map(|(i, a)| (*a, i)).collect();
        let mut preds: HashMap<u64, Vec<(u64, crate::model::EdgeKind, bool)>> = HashMap::new();
        for (a, (insns, succs)) in blocks {
            let conditional = insns.last().is_some_and(|l| l.condition_code() != ConditionCode::None);
            for e in succs {
                preds.entry(e.to).or_default().push((*a, e.kind, conditional));
            }
        }
        BlockIndex { pos, preds }
    }

    fn inside(&self, a: u64, from: usize, to: usize) -> bool {
        self.pos.get(&a).is_some_and(|&p| p >= from && p < to)
    }
}

impl Ctx<'_> {
    fn name_or(&self, va: u64, prefix: &str) -> Expr {
        if let Some(text) = self.bin.string_text(va) {
            return Expr::tok(text, TokenKind::Address);
        }
        match self.bin.name_at(va) {
            Some(n) => Expr::tok(n, TokenKind::Symbol),
            None => Expr::tok(format!("{prefix}{va:X}"), TokenKind::Symbol),
        }
    }

    fn mem(&self, ins: &Ins, deref: bool) -> Expr {
        let size = ins.memory_size().size();
        let base = ins.memory_base();
        let seg = ins.memory_segment();
        if matches!(seg, Register::FS | Register::GS) && base == Register::None && ins.memory_index() == Register::None {
            let f = match (seg, size) {
                (Register::GS, 8) => "__readgsqword",
                (Register::GS, 4) => "__readgsdword",
                (Register::FS, 8) => "__readfsqword",
                (Register::FS, 4) => "__readfsdword",
                (Register::GS, _) => "__readgsbyte",
                _ => "__readfsbyte",
            };
            return Expr(vec![Token { t: f.into(), k: TokenKind::Keyword }, Token { t: "(".into(), k: TokenKind::Punct }], false)
                .cat(Expr::num(ins.memory_displacement64() as i128))
                .cat(Expr::tok(")", TokenKind::Punct));
        }
        let index = ins.memory_index();
        let disp = ins.memory_displacement64();
        // Absolute / RIP-relative: a global.
        if base == Register::RIP || base == Register::EIP || (base == Register::None && index == Register::None) {
            let addr = if base == Register::None { disp } else { ins.ip_rel_memory_address() };
            let name = self.name_or(addr, size_prefix(size));
            let literal = name.0.first().is_some_and(|t| t.k == TokenKind::Address);
            return if deref || literal { name } else { Expr(vec![Token { t: "&".into(), k: TokenKind::Punct }], false).cat(name) };
        }
        // Stack slots.
        let mut sdisp = disp as i64 as i128;
        let mut base = base;
        if let (Some(shift), true) = (self.frame_shift, Some(base) == self.frame_reg && index == Register::None) {
            sdisp += shift;
            base = if self.bits == 64 { Register::RSP } else { Register::ESP };
        }
        let below_rsp = matches!(base, Register::RSP | Register::ESP) && sdisp < 0;
        if index == Register::None && !below_rsp && (Some(base) == self.frame_reg || base == Register::RSP || base == Register::ESP) {
            let name = if base == Register::RSP || base == Register::ESP {
                format!("var_{:X}", sdisp)
            } else if sdisp < 0 {
                format!("var_{:X}", -sdisp)
            } else {
                format!("arg_{:X}", sdisp)
            };
            let e = Expr::tok(name, TokenKind::Register);
            return if deref { e } else { Expr(vec![Token { t: "&".into(), k: TokenKind::Punct }], false).cat(e) };
        }
        let mut addr = if base != Register::None { Some(Expr::reg(&reg_name(base))) } else { None };
        if index != Register::None {
            let mut ie = Expr::reg(&reg_name(index));
            let scale = ins.memory_index_scale();
            if scale > 1 {
                ie = Expr::binop(ie, "*", Expr::num(scale as i128));
            }
            addr = Some(match addr {
                Some(a) => Expr::binop(a, "+", ie),
                None => ie,
            });
        }
        let disp_s = if self.bits == 64 { disp as i64 as i128 } else { disp as u32 as i32 as i128 };
        if disp_s != 0 || addr.is_none() {
            addr = Some(match addr {
                Some(a) if disp_s < 0 => Expr::binop(a, "-", Expr::num(-disp_s)),
                Some(a) => Expr::binop(a, "+", Expr::num(disp_s)),
                None => Expr::num(disp_s),
            });
        }
        let addr = addr.unwrap();
        if !deref {
            return addr;
        }
        let mut v = vec![Token { t: format!("*({} *)", size_type(size)), k: TokenKind::Keyword }];
        v.extend(addr.wrap().0);
        Expr(v, false)
    }

    fn op(&self, ins: &Ins, i: u32) -> Expr {
        match ins.op_kind(i) {
            OpKind::Register => Expr::reg(&reg_name(ins.op_register(i))),
            OpKind::Memory => self.mem(ins, true),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => self.name_or(ins.near_branch_target(), "loc_"),
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => {
                let v = ins.immediate(i);
                // Address-like immediates become names (`push offset aText`).
                if v >= 0x1000 && self.bin.range_of(v).is_some() {
                    return self.name_or(v, "off_");
                }
                let signed = match ins.op_kind(i) {
                    OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::Immediate64 => v as i64 as i128,
                    OpKind::Immediate8to32 | OpKind::Immediate32 => v as u32 as i32 as i128,
                    _ => v as i128,
                };
                // Small negatives read better signed; masks read better unsigned.
                if (-4096..0).contains(&signed) {
                    Expr::num(signed)
                } else {
                    Expr::num(v as i128)
                }
            }
            _ => Expr::tok("?", TokenKind::Text),
        }
    }
}

trait Cat {
    fn cat(self, other: Expr) -> Expr;
}
impl Cat for Expr {
    fn cat(mut self, other: Expr) -> Expr {
        self.0.extend(other.0);
        self
    }
}

fn size_prefix(size: usize) -> &'static str {
    match size {
        1 => "byte_",
        2 => "word_",
        4 => "dword_",
        8 => "qword_",
        _ => "unk_",
    }
}

fn is_prologue_noise(ins: &Ins, frame: Option<Register>) -> bool {
    match ins.mnemonic() {
        Mnemonic::Push | Mnemonic::Pop => ins.op_kind(0) == OpKind::Register && is_callee_saved(ins.op_register(0)),
        Mnemonic::Sub | Mnemonic::Add => {
            ins.op_kind(0) == OpKind::Register
                && matches!(ins.op_register(0), Register::RSP | Register::ESP)
                && ins.op_kind(1) != OpKind::Register
        }
        Mnemonic::Mov => {
            ins.op_kind(0) == OpKind::Register
                && (Some(ins.op_register(0)) == frame
                    && ins.op_kind(1) == OpKind::Register
                    && matches!(ins.op_register(1), Register::RSP | Register::ESP)
                    || matches!(ins.op_register(0), Register::RSP | Register::ESP))
        }
        // Stack-pointer restores in epilogues (`mov rsp, r11`, `lea rsp, [rbp+…]`).
        Mnemonic::Lea => ins.op_kind(0) == OpKind::Register && matches!(ins.op_register(0), Register::RSP | Register::ESP),
        Mnemonic::Leave | Mnemonic::Nop | Mnemonic::Int3 | Mnemonic::Endbr64 | Mnemonic::Endbr32 => true,
        _ => false,
    }
}

fn is_callee_saved(r: Register) -> bool {
    matches!(
        r.full_register(),
        Register::RBX | Register::RBP | Register::RSI | Register::RDI | Register::R12 | Register::R13 | Register::R14 | Register::R15
    ) || matches!(r, Register::EBX | Register::EBP | Register::ESI | Register::EDI)
}

/// Decoded AArch64 blocks of a function, for the SSA lifter.
type A64Blocks = crate::ssa::a64::Blocks;

impl Binary {
    /// The string at `va` as a C literal (the first 80 characters).
    pub(crate) fn string_text(&self, va: u64) -> Option<String> {
        let &si = self.string_by_va.get(&va).filter(|_| !self.is_executable(va))?;
        let s = &self.strings[si];
        let mut v: String = s.value.chars().take(80).collect();
        if s.value.chars().count() > 80 {
            v.push('…');
        }
        let p = if s.encoding == StringEncoding::Utf16 { "L" } else { "" };
        Some(format!("{p}\"{}\"", v.escape_debug()))
    }

    /// Decodes every block of an x86 / x86-64 function.
    fn x86_blocks(&self, f: &crate::analysis::Function, bits: u32) -> Option<X86Blocks> {
        let mut blocks: BTreeMap<u64, (Vec<Ins>, Vec<crate::model::Edge>)> = BTreeMap::new();
        for b in &f.blocks {
            let bytes = self.bytes_at(b.start)?;
            let len = ((b.end - b.start) as usize).min(bytes.len());
            let code = crate::disasm::decodable(&bytes[..len]);
            let mut d = Decoder::with_ip(bits, code.as_slice(), b.start, DecoderOptions::NONE);
            let mut v = Vec::new();
            while d.can_decode() {
                let i = d.decode();
                if i.is_invalid() {
                    break;
                }
                v.push(i);
            }
            blocks.insert(b.start, (v, b.succs.clone()));
        }
        Some(blocks)
    }

    /// Decodes every block of the AArch64 function at `index`. Words that do not decode end
    /// their block (the analysis would not have put code there).
    fn a64_blocks(&self, index: usize) -> Option<A64Blocks> {
        use yaxpeax_arch::{Decoder as _, U8Reader};
        let f = &self.analysis.as_ref()?.functions[index];
        let big = self.info.endian == crate::model::Endian::Big;
        let mut out = A64Blocks::new();
        for b in &f.blocks {
            let bytes = self.bytes_at(b.start)?;
            let len = ((b.end.saturating_sub(b.start)) as usize).min(bytes.len());
            let mut v = Vec::new();
            for (k, w) in bytes[..len].as_chunks::<4>().0.iter().enumerate() {
                let word = if big { [w[3], w[2], w[1], w[0]] } else { *w };
                let Ok(i) = yaxpeax_arm::armv8::a64::InstDecoder::default().decode(&mut U8Reader::new(&word)) else { break };
                v.push((b.start + 4 * k as u64, i));
            }
            out.insert(b.start, (v, b.succs.clone()));
        }
        Some(out)
    }

    /// Why a function has no pseudocode on an architecture that has a decompiler.
    fn no_form(&self) -> &'static str {
        match self.info.arch {
            Arch::Arm | Arch::Thumb => "There is no pseudocode for big-endian ARM code; use the listing.",
            _ => "This function jumps in a way the decompiler does not follow (such as into a branch's delay slot); use the listing.",
        }
    }

    /// The SSA form of an ARM (32-bit), RISC-V, MIPS or PowerPC function, with its argument registers. `None` when it has a
    /// shape the lifter does not take: a jump into a delay slot, or big-endian ARM code.
    fn risc_ssa(&self, index: usize) -> Option<(crate::ssa::SsaFunction, &'static [u8])> {
        let f = &self.analysis.as_ref()?.functions[index];
        let (big, wide) = (self.info.endian == crate::model::Endian::Big, self.info.bits == 64);
        let tables = self.risc_tables(index);
        // The instructions of every block, by the architecture's own decoder; a word that does not decode ends its block.
        macro_rules! blocks {
            ($decode:expr, $len:expr) => {{
                let mut out = BTreeMap::new();
                for b in &f.blocks {
                    let bytes = self.bytes_at(b.start)?;
                    let code = &bytes[..(b.end.saturating_sub(b.start) as usize).min(bytes.len())];
                    let (mut at, mut v) = (0usize, Vec::new());
                    while let Some(i) = code.get(at..).filter(|c| !c.is_empty()).and_then(|c| $decode(c, b.start + at as u64)) {
                        let len: usize = $len(&i);
                        v.push((b.start + at as u64, i));
                        at += len;
                    }
                    out.insert(b.start, (v, b.succs.clone()));
                }
                out
            }};
        }
        Some(match self.info.arch {
            Arch::Arm | Arch::Thumb => {
                if big {
                    return None;
                }
                let thumb = self.is_thumb_at(f.address);
                let step = if thumb { 2 } else { 4 };
                let decode = |c: &[u8], _: u64| {
                    let wide = !thumb || c.get(1).is_some_and(|b| matches!(b >> 3, 0b11101..=0b11111));
                    crate::arm::decode(thumb, c.get(..if wide { 4 } else { step })?)
                };
                let b = blocks!(decode, |i: &crate::arm::Insn| i.len(thumb) as usize);
                let literal = |a: u64| {
                    let s = self.info.sections.iter().find(|s| a >= s.vaddr && a - s.vaddr < s.vsize)?;
                    (s.perms.x && !s.perms.w).then(|| self.bytes_at(a)?.first_chunk::<4>().map(|b| u32::from_le_bytes(*b)))?
                };
                (crate::ssa::arm::build(f.address, &b, thumb, &literal, &tables), &crate::ssa::arm::ARGS)
            }
            Arch::RiscV => {
                let xlen = if wide { 64 } else { 32 };
                let b = blocks!(|c, va| crate::riscv::decode(c, va, xlen), |i: &crate::riscv::Insn| usize::from(i.len));
                (crate::ssa::riscv::build(f.address, &b, wide, &tables), &crate::ssa::riscv::ARGS)
            }
            Arch::Mips => {
                let b = blocks!(|c, va| crate::mips::decode(c, va, big, wide), |_: &crate::mips::Insn| 4);
                (crate::ssa::mips::build(f.address, &b, wide, &tables)?, crate::ssa::mips::args(wide))
            }
            Arch::PowerPc => {
                let b = blocks!(|c, va| crate::ppc::decode(c, va, big, wide), |_: &crate::ppc::Insn| 4);
                (crate::ssa::ppc::build(f.address, &b, wide, &tables), &crate::ssa::ppc::ARGS)
            }
            _ => return None,
        })
    }

    /// The jump tables of an ARM, AArch64, RISC-V, MIPS or PowerPC function.
    fn risc_tables(&self, index: usize) -> Vec<crate::switch::Switch> {
        let Some(a) = &self.analysis else { return Vec::new() };
        // the analysis files a table under the instruction that ends its block
        let inside = |va: &u64| a.functions[index].blocks.iter().any(|b| (b.start..b.end).contains(va));
        a.switches.iter().filter(|(va, s)| s.index.is_some() && inside(va)).map(|(_, s)| s.clone()).collect()
    }

    /// The SSA form of any function the decompiler takes, with what its C text needs to know.
    fn ssa_form(&self, index: usize) -> Option<SsaForm> {
        let f = &self.analysis.as_ref()?.functions[index];
        let plain = |f, args: &[u8]| SsaForm { f, args: args.to_vec(), returns: false, switches: HashMap::new() };
        Some(match self.info.arch {
            Arch::Arm64 => {
                let tables = self.risc_tables(index);
                let switches = tables.iter().filter_map(|t| Some((t.index?.jump, t.targets.clone()))).collect();
                let f = crate::ssa::a64::build(f.address, &self.a64_blocks(index)?, &tables);
                SsaForm { f, args: crate::ssa::a64::ARGS.to_vec(), returns: false, switches }
            }
            Arch::X86 | Arch::X86_64 => {
                let bits = if self.info.arch == Arch::X86 { 32 } else { 64 };
                let blocks = self.x86_blocks(f, bits)?;
                let args = ssa_args(bits, self.info.format);
                let (switches, table_index) = self.jump_tables(&blocks);
                let has_ret = blocks.values().flat_map(|(v, _)| v.iter()).any(|i| i.mnemonic() == Mnemonic::Ret);
                SsaForm {
                    f: crate::ssa::build_switches(f.address, &blocks, bits, ssa_volatile(bits, self.info.format), args, &table_index),
                    args: if bits == 64 { args.iter().filter_map(|r| crate::ssa::var_index(*r)).collect() } else { Vec::new() },
                    returns: has_ret && writes_rax_before_ret(&blocks),
                    switches,
                }
            }
            _ => {
                let (f, args) = self.risc_ssa(index)?;
                let tables = self.risc_tables(index);
                let switches = tables.iter().filter_map(|t| Some((t.index?.jump, t.targets.clone()))).collect();
                SsaForm { switches, ..plain(f, args) }
            }
        })
    }

    /// C text of a function, generated from its SSA form.
    pub(crate) fn ssa_c(&self, index: usize, name: &str) -> Option<Vec<PseudoLine>> {
        let entry = self.analysis.as_ref()?.functions[index].address;
        let s = self.ssa_form(index)?;
        let lookup = |a: u64| self.name_at(a);
        let callee = |a: u64| self.callee_shape(a);
        let big = self.info.endian == crate::model::Endian::Big;
        let constant = |a: u64, n: u8| -> Option<u64> {
            let s = self.info.sections.iter().find(|s| a >= s.vaddr && a - s.vaddr < s.vsize)?;
            if s.perms.w {
                return None;
            }
            let bytes = self.bytes_at(a)?.get(..usize::from(n))?.to_vec();
            let mut v = 0u64;
            for b in if big { bytes.clone() } else { bytes.iter().rev().copied().collect() } {
                v = v << 8 | u64::from(b);
            }
            Some(v)
        };
        let o = crate::ssa::COptions {
            name,
            entry,
            returns: s.returns,
            args: s.args,
            names: &lookup,
            callee: &callee,
            switches: s.switches,
            constant: &constant,
        };
        Some(s.f.to_c(&o))
    }

    /// How many arguments the function at `va` takes in registers, and whether it returns a value, as far as its code
    /// tells: the registers it reads before it writes them, and those it hands on unchanged to functions that do (a few
    /// calls deep).
    fn callee_shape(&self, va: u64) -> Option<(usize, bool)> {
        fn walk(b: &Binary, va: u64, depth: u8) -> Option<(usize, bool)> {
            let a = b.analysis.as_ref()?;
            let index = *a.by_start.get(&va)?;
            // The stub of an imported function says nothing about it.
            if a.functions[index].thunk_slot.is_some() {
                return None;
            }
            let known = b.arg_reads.lock().ok()?.get(&va).cloned();
            let reads = match known {
                Some(r) => r,
                None => {
                    let r = std::sync::Arc::new(b.ssa_form(index).map(|s| s.f.argument_reads(&s.args)));
                    b.arg_reads.lock().ok()?.insert(va, r.clone());
                    r
                }
            };
            let reads = (*reads).as_ref()?;
            let (mut n, mut returns) = (reads.direct, reads.returns);
            if depth > 0 {
                let below = |callee: u64| match b.name_at(callee).as_deref().and_then(crate::protos::lookup) {
                    Some(p) => Some((p.params.iter().filter(|q| **q != "...").count(), p.ret != "void")),
                    None => walk(b, callee, depth - 1),
                };
                for (callee, slots) in &reads.passed {
                    let taken = below(*callee).map_or(0, |c| c.0);
                    n = n.max(slots.iter().filter(|k| **k < taken).map(|k| k + 1).max().unwrap_or(0));
                }
                returns = returns || reads.returned.iter().any(|c| below(*c).is_some_and(|c| c.1));
            }
            Some((n, returns))
        }
        walk(self, va, 3)
    }

    /// C-like pseudocode for the function containing `va` (x86 / x86-64).
    /// Rendering also harvests which typed variables flow into internal callees,
    /// so their pseudocode inherits the types (cross-call type propagation).
    /// The function containing `va` in SSA form (x86 / x86-64): phi nodes at joins, one definition
    /// per value, with constants, copies and dead definitions worked out. Lines are tokenised
    /// like pseudocode; dead lines end in a `// dead` comment.
    pub fn ssa(&self, va: u64) -> Option<Pseudocode> {
        let a = self.analysis.as_ref()?;
        let index = self.function_index_containing(va)?;
        let f = &a.functions[index];
        let name = self.function_name(f);
        if self.info.arch == Arch::Arm64 {
            let blocks = self.a64_blocks(index)?;
            let s = crate::ssa::a64::build(f.address, &blocks, &self.risc_tables(index));
            return Some(ssa_page(f.address, name, &s));
        }
        if matches!(self.info.arch, Arch::Arm | Arch::Thumb | Arch::RiscV | Arch::Mips | Arch::PowerPc) {
            return Some(match self.risc_ssa(index) {
                Some((s, _)) => ssa_page(f.address, name, &s),
                None => Pseudocode { address: f.address, name, lines: Vec::new(), note: Some(self.no_form().into()) },
            });
        }
        if !matches!(self.info.arch, Arch::X86 | Arch::X86_64) {
            return Some(Pseudocode {
                address: f.address,
                name,
                lines: Vec::new(),
                note: Some("SSA form is available for x86, x86-64, ARM, AArch64, RISC-V, MIPS and PowerPC code.".into()),
            });
        }
        let bits = if self.info.arch == Arch::X86 { 32 } else { 64 };
        let blocks = self.x86_blocks(f, bits)?;
        use Register as R;
        let volatile: &[Register] = match (bits, self.info.format) {
            (32, _) => &[R::EAX, R::ECX, R::EDX],
            (_, Format::Pe) => &[R::RAX, R::RCX, R::RDX, R::R8, R::R9, R::R10, R::R11],
            _ => &[R::RAX, R::RCX, R::RDX, R::RSI, R::RDI, R::R8, R::R9, R::R10, R::R11],
        };
        let s = crate::ssa::build(f.address, &blocks, bits, volatile, ssa_args(bits, self.info.format));
        Some(ssa_page(f.address, name, &s))
    }

    /// C-like text generated from the function's SSA form (x86 / x86-64): phi classes as
    /// variables, stack slots from the tracked stack pointer, conditions from the flags, `if` and
    /// loops recovered from the branches. An alternative to [`Binary::pseudocode`].
    pub fn pseudocode_from_ssa(&self, va: u64) -> Option<Pseudocode> {
        let a = self.analysis.as_ref()?;
        let index = self.function_index_containing(va)?;
        let f = &a.functions[index];
        let name = self.function_name(f);
        let proto = self.user_proto(f.address);
        if matches!(self.info.arch, Arch::Unknown) {
            return Some(Pseudocode {
                address: f.address,
                name,
                lines: Vec::new(),
                note: Some(format!("There is no pseudocode for {}; use the listing or graph view.", self.info.arch.label())),
            });
        }
        let Some(mut lines) = self.ssa_c(index, &name) else {
            return Some(Pseudocode { address: f.address, name, lines: Vec::new(), note: Some(self.no_form().into()) });
        };
        let proto = proto.filter(|p| p.fits(Self::signature_params(&lines)));
        self.apply_user_view(&mut lines, f.address, proto.as_ref());
        Some(Pseudocode { address: f.address, name, lines, note: None })
    }

    /// The jump tables of a function: for every block that ends in an indirect jump through a recovered
    /// table, the targets in table order and the register that indexes the table.
    fn jump_tables(&self, blocks: &BTreeMap<u64, (Vec<Ins>, Vec<crate::model::Edge>)>) -> (HashMap<u64, Vec<u64>>, HashMap<u64, Register>) {
        let (mut targets, mut index) = (HashMap::new(), HashMap::new());
        let Some(a) = &self.analysis else { return (targets, index) };
        for (insns, _) in blocks.values() {
            let Some(jmp) = insns.last().filter(|i| i.mnemonic() == Mnemonic::Jmp && i.flow_control() == FlowControl::IndirectBranch)
            else {
                continue;
            };
            let Some(sw) = a.switches.get(&jmp.ip()) else { continue };
            // The scaled index of the table load is the switch variable.
            let Some(idx) = insns
                .iter()
                .rev()
                .find(|i| {
                    (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory)
                        && i.memory_index() != Register::None
                        && i.memory_index_scale() >= 4
                })
                .map(|i| i.memory_index().full_register())
            else {
                continue;
            };
            targets.insert(jmp.ip(), sw.targets.clone());
            index.insert(jmp.ip(), idx);
        }
        (targets, index)
    }

    /// How many argument registers the generated signature lists (`a1`, `a2`, …).
    fn signature_params(lines: &[PseudoLine]) -> usize {
        lines.first().map_or(0, |l| l.tokens.iter().filter(|t| t.k == TokenKind::Register).count())
    }

    /// The prototype for the function at `va`: the user's own when set, otherwise the one the
    /// debug info carries (DWARF formal parameters and return type).
    fn user_proto(&self, va: u64) -> Option<crate::user_proto::Proto> {
        if let Some(t) = self.annotations.protos.get(&va) {
            return crate::user_proto::parse(t).ok();
        }
        self.debug_protos.get(&va).cloned()
    }

    /// Applies the user's view of a function to lines from either generator: the prototype (types
    /// and names of the parameters), types set with `Y` (with `->field` access), variable names and
    /// the symbolic names of API constants.
    fn apply_user_view(&self, lines: &mut Vec<PseudoLine>, f_addr: u64, proto: Option<&crate::user_proto::Proto>) {
        let mut user = self.annotations.var_types.get(&f_addr).cloned().unwrap_or_default();
        if let Some(p) = proto {
            for (k, v) in p.types() {
                user.entry(k).or_insert(v);
            }
        }
        let classes = self.class_view(f_addr, lines, &mut user);
        self.name_addresses(f_addr, lines);
        if !user.is_empty() {
            // The C·SSA printer emits `)` inside a punctuation token and `int ` as one keyword;
            // the struct pass expects each parenthesis and each type/name pair split.
            crate::pseudo_structs::split_for_types(lines);
            let view = crate::types::TypeView { classes: Some(&classes), ..self.type_view() };
            crate::pseudo_structs::member_access(lines, &view, &user);
        }
        if let Some(p) = proto {
            crate::user_proto::apply(lines, p);
        }
        if let Some(names) = self.var_names_with_proto(f_addr, proto) {
            crate::pseudo_types::apply_var_names(lines, &names);
        }
        crate::pseudo_opt::symbolize_args(self, lines);
    }

    /// Variable names for the function: the parameter names from its prototype, under the names
    /// the user gave to individual variables.
    fn var_names_with_proto(&self, va: u64, proto: Option<&crate::user_proto::Proto>) -> Option<BTreeMap<String, String>> {
        let mut names = proto.map(|p| p.names()).unwrap_or_default();
        if let Some(own) = self.annotations.var_names.get(&va) {
            names.extend(own.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        (!names.is_empty()).then_some(names)
    }

    pub fn pseudocode(&mut self, va: u64) -> Option<Pseudocode> {
        let a = self.analysis.as_ref()?;
        let idx = self.function_index_containing(va)?;
        let f = &a.functions[idx];
        let f_addr = f.address;
        let name = self.function_name(f);
        // AArch64: the C text comes from the SSA form (the line lifter below is x86 only).
        if matches!(self.info.arch, Arch::Arm64 | Arch::Arm | Arch::Thumb | Arch::RiscV | Arch::Mips | Arch::PowerPc) {
            let Some(mut lines) = self.ssa_c(idx, &name) else {
                return Some(Pseudocode { address: f_addr, name, lines: Vec::new(), note: Some(self.no_form().into()) });
            };
            // Types set with `Y` rewrite the signature, the declarations and member access, the
            // same way as on x86. A prototype the user set supplies the parameter types too, and
            // types flow across calls as on x86: a caller that passes its typed `a1` gives the callee
            // that argument type, and a callee's known result type types the variable that stores it.
            let proto = self.user_proto(f_addr);
            let mut user = self.annotations.var_types.get(&f_addr).cloned().unwrap_or_default();
            if let Some(p) = &proto {
                for (k, v) in p.types() {
                    user.entry(k).or_insert(v);
                }
            }
            crate::pseudo_structs::split_for_types(&mut lines);
            let params = lines.first().map_or(0, |l| l.tokens.iter().filter(|t| t.k == TokenKind::Register).count());
            for edges in self.call_args.iter().filter_map(|(_, e)| e.get(&f_addr)) {
                for (k, ty) in edges.iter().enumerate() {
                    if k < params {
                        if let Some(ty) = ty {
                            user.entry(format!("a{}", k + 1)).or_insert_with(|| ty.clone());
                        }
                    }
                }
            }
            let names: HashMap<String, u64> = self.functions().into_iter().map(|s| (s.name, s.address)).collect();
            let mut writes: HashMap<String, usize> = HashMap::new();
            for l in &lines {
                if let Some((lhs, _)) = crate::pseudo_opt::assignment(l) {
                    *writes.entry(lhs.t.clone()).or_default() += 1;
                }
            }
            for l in &lines {
                if crate::pseudo_opt::call_at(l) != Some(2) || l.tokens[1].t != " = " {
                    continue;
                }
                let Some(&callee) = names.get(&l.tokens[2].t) else { continue };
                if let (Some(ty), Some(1)) = (self.ret_types.get(&callee), writes.get(&l.tokens[0].t).copied()) {
                    user.entry(l.tokens[0].t.clone()).or_insert_with(|| ty.clone());
                }
            }
            let classes = self.class_view(f_addr, &mut lines, &mut user);
            self.name_addresses(f_addr, &mut lines);
            if !user.is_empty() {
                let view = crate::types::TypeView { classes: Some(&classes), ..self.type_view() };
                let types = crate::pseudo_structs::resolved_var_types(&lines, &view, &user);
                crate::pseudo_structs::member_access(&mut lines, &view, &user);
                // Record what this function passes to its callees, so they can adopt the types.
                let mut edges: HashMap<u64, Vec<Option<String>>> = HashMap::new();
                for l in &lines {
                    let Some(c) = crate::pseudo_opt::call_at(l) else { continue };
                    let Some(&callee) = names.get(&l.tokens[c].t) else { continue };
                    edges.insert(callee, call_arg_types(l, c, &types));
                    if c == 2 && l.tokens[1].t == " = " && writes.get(&l.tokens[0].t).copied() == Some(1) {
                        if let Some(ty) = types.get(&l.tokens[0].t) {
                            self.ret_types.entry(callee).or_insert_with(|| ty.clone());
                        }
                    }
                }
                if edges.is_empty() || types.is_empty() {
                    self.call_args.remove(&f_addr);
                } else {
                    self.call_args.insert(f_addr, edges);
                }
            } else {
                self.call_args.remove(&f_addr);
            }
            if let Some(p) = &proto {
                crate::user_proto::apply(&mut lines, p);
            }
            if let Some(names) = self.var_names_with_proto(f_addr, proto.as_ref()) {
                crate::pseudo_types::apply_var_names(&mut lines, &names);
            }
            crate::pseudo_opt::symbolize_args(self, &mut lines);
            return Some(Pseudocode {
                address: f_addr,
                name,
                lines,
                note: Some(format!(
                    "{}, generated from the SSA form (experimental). Check it against the listing.",
                    match self.info.arch {
                        Arch::Arm | Arch::Thumb =>
                            if self.is_thumb_at(f_addr) {
                                "Thumb-2"
                            } else {
                                "ARM"
                            },
                        arch => arch.label(),
                    }
                )),
            });
        }
        if !matches!(self.info.arch, Arch::X86 | Arch::X86_64) {
            return Some(Pseudocode {
                address: f.address,
                name,
                lines: Vec::new(),
                note: Some(format!("Pseudocode for {} is on the roadmap; use the listing or graph view.", self.info.arch.label())),
            });
        }
        let bits = if self.info.arch == Arch::X86 { 32 } else { 64 };

        // Decode every block once.
        let blocks = self.x86_blocks(f, bits)?;
        let all: Vec<&Ins> = blocks.values().flat_map(|(v, _)| v.iter()).collect();

        // Frame pointer: `mov rbp, rsp` in the entry block.
        let frame_reg = blocks.get(&f_addr).and_then(|(v, _)| {
            v.iter().take(8).find_map(|i| {
                (i.mnemonic() == Mnemonic::Mov
                    && i.op_kind(0) == OpKind::Register
                    && i.op_kind(1) == OpKind::Register
                    && matches!(i.op_register(1), Register::RSP | Register::ESP))
                .then(|| i.op_register(0))
            })
        });

        // How far the prologue moves rsp after the copy is taken (pushes and `sub rsp, n`).
        let frame_shift = frame_reg.filter(|r| !matches!(r, Register::RBP | Register::EBP)).and_then(|fr| {
            let (v, _) = blocks.get(&f_addr)?;
            let slot = if bits == 64 { 8 } else { 4 };
            let mut delta: i128 = 0;
            let mut at_copy = None;
            for i in v.iter().take(16) {
                match i.mnemonic() {
                    Mnemonic::Push => delta += slot,
                    Mnemonic::Sub if i.op_kind(0) == OpKind::Register && matches!(i.op_register(0), Register::RSP | Register::ESP) => {
                        if i.op_kind(1) == OpKind::Register {
                            return None; // dynamic allocation: no fixed shift
                        }
                        delta += i.immediate(1) as i64 as i128;
                    }
                    Mnemonic::Mov if i.op_kind(0) == OpKind::Register && i.op_register(0) == fr && at_copy.is_none() => {
                        at_copy = Some(delta)
                    }
                    Mnemonic::Mov | Mnemonic::Lea | Mnemonic::Xor | Mnemonic::Or => {}
                    _ => break,
                }
            }
            at_copy.map(|c| delta - c)
        });

        // Arguments: calling-convention registers read before being written.
        let conv: &[Register] = match (bits, self.info.format) {
            (64, Format::Pe) => &[Register::RCX, Register::RDX, Register::R8, Register::R9],
            (64, _) => &[Register::RDI, Register::RSI, Register::RDX, Register::RCX, Register::R8, Register::R9],
            _ => &[],
        };
        let mut args = Vec::new();
        if !conv.is_empty() {
            let mut written = BTreeSet::new();
            for i in blocks.get(&f_addr).map(|(v, _)| v.as_slice()).unwrap_or(&[]) {
                for o in 0..i.op_count() {
                    if i.op_kind(o) == OpKind::Register {
                        let r = i.op_register(o).full_register();
                        let is_dst = o == 0 && !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push);
                        let self_xor = i.mnemonic() == Mnemonic::Xor && i.op_count() == 2 && i.op_register(0) == i.op_register(1);
                        if !is_dst && !written.contains(&r) && conv.contains(&r) && !self_xor && !args.contains(&r) {
                            args.push(r);
                        }
                        if is_dst {
                            written.insert(r);
                        }
                    }
                    if i.op_kind(o) == OpKind::Memory {
                        for r in [i.memory_base(), i.memory_index()] {
                            let r = r.full_register();
                            if conv.contains(&r) && !written.contains(&r) && !args.contains(&r) {
                                args.push(r);
                            }
                        }
                    }
                }
                if i.mnemonic() == Mnemonic::Call {
                    // A call with a known prototype reads its register arguments.
                    let callee = match i.op_kind(0) {
                        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => self.name_at(i.near_branch_target()),
                        OpKind::Memory if i.is_ip_rel_memory_operand() => self.name_at(i.ip_rel_memory_address()),
                        _ => None,
                    };
                    if let Some(p) = callee.as_deref().and_then(crate::protos::lookup) {
                        let n = p.params.iter().filter(|x| **x != "...").count();
                        for r in conv.iter().take(n) {
                            if !written.contains(r) && !args.contains(r) {
                                args.push(*r);
                            }
                        }
                    }
                    break;
                }
            }
            // Keep the convention's order and fill gaps (an arg 3 implies args 1 and 2).
            let last = conv.iter().rposition(|r| args.contains(r));
            args = last.map(|l| conv[..=l].to_vec()).unwrap_or_default();
        }

        // Labels: every jump target inside the function.
        let mut labels = BTreeSet::new();
        for (_, succs) in blocks.values() {
            for e in succs {
                if e.kind != crate::model::EdgeKind::Fall {
                    labels.insert(e.to);
                }
            }
        }

        let skip = save_restore_noise(&blocks, f_addr);
        let mut ctx = Ctx {
            bin: self,
            bits,
            frame_reg,
            frame_shift,
            labels,
            written: Vec::new(),
            pushes: Vec::new(),
            skip,
            cfg: std::rc::Rc::new(BlockIndex::default()),
        };
        let ret_ty = if all.iter().any(|i| i.mnemonic() == Mnemonic::Ret) && writes_rax_before_ret(&blocks) { "__int64" } else { "void" };

        let mut out: Vec<PseudoLine> = Vec::new();
        // Signature.
        let mut sig = Line::default();
        sig.push(ret_ty, TokenKind::Keyword).sp().push(name.clone(), TokenKind::Symbol).p("(");
        for (n, r) in args.iter().enumerate() {
            if n > 0 {
                sig.p(", ");
            }
            sig.push("__int64", TokenKind::Keyword).sp().push(reg_name(*r), TokenKind::Register);
        }
        sig.p(")");
        out.push(PseudoLine { address: Some(f_addr), indent: 0, tokens: sig.toks });
        out.push(PseudoLine { address: None, indent: 0, tokens: vec![Token { t: "{".into(), k: TokenKind::Punct }] });

        let order: Vec<u64> = blocks.keys().copied().collect();
        ctx.cfg = std::rc::Rc::new(BlockIndex::new(&blocks, &order));
        let mut emitted = BTreeSet::new();
        emit_range(&mut ctx, &blocks, &order, 0, order.len(), 1, &mut out, &mut emitted);
        out.push(PseudoLine { address: None, indent: 0, tokens: vec![Token { t: "}".into(), k: TokenKind::Punct }] });
        // The SSA IR's facts: assignments it proves dead go, and values it proves constant (through
        // joins too) are remembered to be noted on their lines at the end.
        let facts = self.options.ssa_facts.then(|| {
            crate::ssa::build(f_addr, &blocks, bits, ssa_volatile(bits, self.info.format), ssa_args(bits, self.info.format)).facts()
        });
        let mut const_notes: HashMap<u64, i64> = HashMap::new();
        if let Some(facts) = &facts {
            out.retain(|l| {
                let Some(a) = l.address else { return true };
                let Some((lhs, _)) = crate::pseudo_opt::assignment(l) else { return true };
                let Some((fam, w)) = crate::pseudo_opt::family(&lhs.t).filter(|_| lhs.k == TokenKind::Register) else { return true };
                !(w >= 32 && crate::pseudo_opt::call_at(l).is_none() && facts.dead.contains(&(a, fam.as_str())))
            });
        }
        crate::pseudo_opt::optimize(self, &mut out, self.info.format != Format::Pe, bits);
        crate::pseudo_types::recover_goto_loops(&mut out);
        crate::pseudo_types::recover_loops(&mut out);
        let stack = self.frame(f_addr).map(|fr| fr.vars.iter().map(|v| (v.name.clone(), v.size)).collect()).unwrap_or_default();
        let sig = crate::pseudo_types::Signature {
            name: &name,
            ret: ret_ty,
            params: args.iter().map(|r| reg_name(*r)).collect(),
            fastcall: bits == 64 && self.info.format == Format::Pe,
            stack,
            volatile: match (bits, self.info.format) {
                (32, _) => &["rax", "rcx", "rdx"],
                (_, Format::Pe) => &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
                _ => &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
            },
        };
        if let Some(facts) = &facts {
            for l in &out {
                let Some(a) = l.address else { continue };
                let Some((lhs, expr)) = crate::pseudo_opt::assignment(l) else { continue };
                let Some((fam, _)) = crate::pseudo_opt::family(&lhs.t).filter(|_| lhs.k == TokenKind::Register) else { continue };
                // Only computed values earn a note: a literal, a string or a symbol already says what it is.
                if !expr.iter().any(|t| t.k == TokenKind::Register)
                    || expr.iter().any(|t| matches!(t.k, TokenKind::Symbol | TokenKind::Text) && t.t.contains('"'))
                {
                    continue;
                }
                if let Some(c) = facts.consts.get(&(a, fam.as_str())) {
                    const_notes.insert(a, *c);
                }
            }
        }
        crate::pseudo_types::type_variables_with(&mut out, &sig, self.options.ssa_variables);
        // Struct member access (IDA's `->field`): types set with `Y` in this function,
        // plus types inherited from callers (argument types) and callees (return types).
        let mut user = self.annotations.var_types.get(&f_addr).cloned().unwrap_or_default();
        let proto = self.user_proto(f_addr);
        if let Some(p) = &proto {
            for (k, v) in p.types() {
                user.entry(k).or_insert(v);
            }
        }
        let mut inherited: BTreeMap<u64, &Vec<Option<String>>> = BTreeMap::new();
        for (caller, edges) in &self.call_args {
            if let Some(arg_tys) = edges.get(&f_addr) {
                inherited.insert(*caller, arg_tys);
            }
        }
        for arg_tys in inherited.values() {
            for (k, ty) in arg_tys.iter().enumerate() {
                if k < args.len() && ty.is_some() {
                    user.entry(format!("a{}", k + 1)).or_insert_with(|| ty.clone().unwrap());
                }
            }
        }
        let names: HashMap<String, u64> = self.functions().into_iter().map(|s| (s.name, s.address)).collect();
        let mut writes: HashMap<String, usize> = HashMap::new();
        for l in &out {
            if let Some((lhs, _)) = crate::pseudo_opt::assignment(l) {
                *writes.entry(lhs.t.clone()).or_default() += 1;
            }
        }
        // `v2 = G(…);` where G's result type is known: the variable adopts it.
        if bits == 64 {
            for l in &out {
                if crate::pseudo_opt::call_at(l) != Some(2) || l.tokens[1].t != " = " {
                    continue;
                }
                let Some(&callee) = names.get(&l.tokens[2].t) else { continue };
                let Some(ty) = self.ret_types.get(&callee) else { continue };
                if writes.get(&l.tokens[0].t).copied() == Some(1) {
                    user.entry(l.tokens[0].t.clone()).or_insert_with(|| ty.clone());
                }
            }
        }
        let view = self.type_view();
        let types = crate::pseudo_structs::resolved_var_types(&out, &view, &user);
        crate::pseudo_structs::member_access(&mut out, &view, &user);

        // Cross-call propagation: record typed arguments and typed call results, so the
        // callee's pseudocode (and other callers) can adopt the types.
        if bits == 64 {
            if types.is_empty() {
                self.call_args.remove(&f_addr);
            } else {
                let mut edges: HashMap<u64, Vec<Option<String>>> = HashMap::new();
                for l in &out {
                    let Some(c) = crate::pseudo_opt::call_at(l) else { continue };
                    let Some(&callee) = names.get(&l.tokens[c].t) else { continue };
                    edges.insert(callee, call_arg_types(l, c, &types));
                    if c == 2 && l.tokens[1].t == " = " && writes.get(&l.tokens[0].t).copied() == Some(1) {
                        if let Some(ty) = types.get(&l.tokens[0].t) {
                            self.ret_types.entry(callee).or_insert_with(|| ty.clone());
                        }
                    }
                }
                if edges.is_empty() {
                    self.call_args.remove(&f_addr);
                } else {
                    self.call_args.insert(f_addr, edges);
                }
            }
        }

        // Keep only labels that some `goto` still targets.
        let mut used = BTreeSet::new();
        for l in &out {
            if let Some(i) = l.tokens.iter().position(|t| t.k == TokenKind::Keyword && t.t == "goto") {
                if let Some(t) = l.tokens[i + 1..].iter().find(|t| t.k == TokenKind::Symbol) {
                    used.insert(t.t.clone());
                }
            }
        }
        out.retain(|l| {
            let is_label = l.tokens.len() == 2 && l.tokens[1].t == ":" && l.tokens[0].k == TokenKind::Symbol;
            !is_label || used.contains(&l.tokens[0].t)
        });
        // Values the SSA IR proves constant, noted on their (now renamed) assignment lines.
        if !const_notes.is_empty() {
            let mut per_addr: HashMap<u64, usize> = HashMap::new();
            for l in &out {
                if let (Some(a), Some(_)) = (l.address, crate::pseudo_opt::assignment(l)) {
                    *per_addr.entry(a).or_default() += 1;
                }
            }
            for l in out.iter_mut() {
                let Some(a) = l.address else { continue };
                let Some(c) = const_notes.get(&a) else { continue };
                if per_addr.get(&a) == Some(&1) && crate::pseudo_opt::assignment(l).is_some() {
                    let v = if (-9..=9).contains(c) {
                        c.to_string()
                    } else if *c < 0 {
                        format!("-{:#x}", c.unsigned_abs())
                    } else {
                        format!("{c:#x}")
                    };
                    l.tokens.push(Token { t: format!("  // = {v}"), k: TokenKind::Text });
                }
            }
        }
        if let Some(p) = &proto {
            crate::user_proto::apply(&mut out, p);
        }
        if let Some(names) = self.var_names_with_proto(f_addr, proto.as_ref()) {
            crate::pseudo_types::apply_var_names(&mut out, &names);
        }
        Some(Pseudocode { address: f_addr, name, lines: out, note: None })
    }
}

/// Types of a call's arguments by position: `Some` when the whole argument is one
/// variable with a known type, `None` otherwise (expressions, names, numbers).
fn call_arg_types(l: &PseudoLine, c: usize, types: &HashMap<String, String>) -> Vec<Option<String>> {
    let toks = &l.tokens;
    let mut out: Vec<Option<String>> = Vec::new();
    let mut depth = 0i32;
    let mut content: Vec<usize> = Vec::new();
    let mut arg = 0usize;
    let finalize = |out: &mut Vec<Option<String>>, content: &[usize], arg: usize| {
        let ty = match content {
            [k] if toks[*k].k == TokenKind::Register => types.get(&toks[*k].t).cloned(),
            _ => None,
        };
        if out.len() <= arg {
            out.resize(arg + 1, None);
        }
        out[arg] = ty;
    };
    for (k, t) in toks.iter().enumerate().skip(c + 1) {
        if matches!(t.k, TokenKind::Punct | TokenKind::Keyword) {
            let mut end = false;
            for ch in t.t.chars() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = true;
                        }
                    }
                    ',' if depth == 1 => {
                        finalize(&mut out, &content, arg);
                        arg += 1;
                        content.clear();
                    }
                    _ => {}
                }
            }
            if end {
                finalize(&mut out, &content, arg);
                return out;
            }
            continue;
        }
        if depth == 1 {
            content.push(k);
        }
    }
    out
}

/// `mov [rsp+X], rbx` before the frame is set up, and the matching `mov rbx, [rsp+Y]`
/// in blocks that return: MSVC's non-volatile register home slots.
fn save_restore_noise(blocks: &BTreeMap<u64, (Vec<Ins>, Vec<crate::model::Edge>)>, entry: u64) -> BTreeSet<u64> {
    let mut skip = BTreeSet::new();
    let mut saved = BTreeSet::new();
    // MSVC also spills through a copy of the stack pointer: `mov r11, rsp; mov [r11+8], rbx`.
    let mut sp_copies = vec![Register::RSP, Register::RBP];
    if let Some((v, _)) = blocks.get(&entry) {
        for i in v.iter().take(12) {
            if i.mnemonic() == Mnemonic::Mov
                && i.op_count() == 2
                && i.op_kind(0) == OpKind::Register
                && i.op_kind(1) == OpKind::Register
                && i.op_register(1) == Register::RSP
            {
                sp_copies.push(i.op_register(0));
                skip.insert(i.ip());
                continue;
            }
            let spill = i.mnemonic() == Mnemonic::Mov
                && i.op_count() == 2
                && i.op_kind(0) == OpKind::Memory
                && sp_copies.contains(&i.memory_base())
                && i.memory_index() == Register::None
                && i.op_kind(1) == OpKind::Register
                && is_callee_saved(i.op_register(1));
            if spill {
                skip.insert(i.ip());
                saved.insert(i.op_register(1).full_register());
            } else if !matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Sub | Mnemonic::Mov | Mnemonic::Lea) {
                break;
            }
        }
    }
    for (v, _) in blocks.values() {
        if !v.last().is_some_and(|l| l.mnemonic() == Mnemonic::Ret || l.mnemonic() == Mnemonic::Jmp) {
            continue;
        }
        for i in v.iter().rev().take(10) {
            if i.mnemonic() == Mnemonic::Mov
                && i.op_kind(0) == OpKind::Register
                && saved.contains(&i.op_register(0).full_register())
                && i.op_kind(1) == OpKind::Memory
                && matches!(i.memory_base(), Register::RSP | Register::R11 | Register::RBP)
            {
                skip.insert(i.ip());
            }
        }
    }
    skip
}

fn writes_rax_before_ret(blocks: &BTreeMap<u64, (Vec<Ins>, Vec<crate::model::Edge>)>) -> bool {
    blocks.values().any(|(v, _)| {
        v.last().is_some_and(|l| l.mnemonic() == Mnemonic::Ret)
            && v.iter().rev().skip(1).take(6).any(|i| {
                i.op_count() > 0
                    && i.op_kind(0) == OpKind::Register
                    && i.op_register(0).full_register() == Register::RAX
                    && i.mnemonic() != Mnemonic::Push
                    || i.mnemonic() == Mnemonic::Call
            })
    })
}

/// Emits blocks `order[from..to]` with simple structuring.
#[allow(clippy::too_many_arguments)]
fn emit_range(
    ctx: &mut Ctx<'_>,
    blocks: &BTreeMap<u64, (Vec<Ins>, Vec<crate::model::Edge>)>,
    order: &[u64],
    from: usize,
    to: usize,
    indent: u8,
    out: &mut Vec<PseudoLine>,
    emitted: &mut BTreeSet<u64>,
) {
    let cfg = ctx.cfg.clone();
    let pos = &cfg.pos;
    let mut i = from;
    while i < to {
        let start = order[i];
        emitted.insert(start);
        let (insns, succs) = &blocks[&start];

        // do { } while: a later block in range jumps back here and nothing outside jumps into the body.
        let loop_end = cfg
            .preds
            .get(&start)
            .into_iter()
            .flatten()
            .filter(|(src, kind, conditional)| *kind == crate::model::EdgeKind::True && *conditional && cfg.inside(*src, i, to))
            .filter_map(|(src, _, _)| pos.get(src).copied())
            .max();
        if let Some(j) = loop_end.filter(|&j| j > i && single_entry(&cfg, order, i, j + 1)) {
            if ctx.labels.contains(&start) && has_outside_jump_to(&cfg, i, j + 1, start) {
                label(out, start, indent);
            }
            out.push(PseudoLine {
                address: Some(start),
                indent,
                tokens: vec![Token { t: "do".into(), k: TokenKind::Keyword }, Token { t: " {".into(), k: TokenKind::Punct }],
            });
            // Body without the final conditional jump.
            emit_range_tail_cond(ctx, blocks, order, i, j + 1, indent + 1, out, emitted);
            let (last_insns, _) = &blocks[&order[j]];
            let jcc = last_insns.last().unwrap();
            let mut l = Line::default();
            l.p("} ").kw("while").p(" (").extend(condition(ctx, last_insns, jcc.condition_code())).p(");");
            out.push(PseudoLine { address: Some(jcc.ip()), indent, tokens: l.toks });
            i = j + 1;
            continue;
        }

        if ctx.labels.contains(&start) && (i > from || has_outside_jump_to(&cfg, from, to, start)) {
            label(out, start, indent);
        }

        let last = insns.last();
        let is_jcc = last.is_some_and(|l| {
            l.condition_code() != ConditionCode::None
                && matches!(l.op_kind(0), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
        });
        let body_end = if is_jcc { insns.len() - 1 } else { insns.len() };
        emit_insns(ctx, &insns[..body_end], indent, out, pos, order, i);

        if is_jcc {
            let jcc = last.unwrap();
            let target = jcc.near_branch_target();
            // if (!cond) { fallthrough blocks } when the jump skips forward over a single-entry region.
            if let Some(&tj) = pos.get(&target) {
                if tj > i + 1 && tj <= to && single_entry(&cfg, order, i + 1, tj) && !region_escapes(blocks, order, i + 1, tj, target) {
                    let mut l = Line::default();
                    l.kw("if").p(" (").extend(condition(ctx, insns, negate(jcc.condition_code()))).p(") {");
                    out.push(PseudoLine { address: Some(jcc.ip()), indent, tokens: l.toks });
                    emit_range(ctx, blocks, order, i + 1, tj, indent + 1, out, emitted);
                    out.push(PseudoLine { address: None, indent, tokens: vec![Token { t: "}".into(), k: TokenKind::Punct }] });
                    i = tj;
                    continue;
                }
            }
            let mut l = Line::default();
            l.kw("if")
                .p(" (")
                .extend(condition(ctx, insns, jcc.condition_code()))
                .p(") ")
                .kw("goto")
                .sp()
                .extend(ctx.name_or(target, "loc_"))
                .p(";");
            out.push(PseudoLine { address: Some(jcc.ip()), indent, tokens: l.toks });
        } else if let Some(l) = last {
            // Unconditional jump to the block that follows anyway: drop it.
            if matches!(l.mnemonic(), Mnemonic::Jmp)
                && matches!(l.op_kind(0), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
            {
                let t = l.near_branch_target();
                let next = order.get(i + 1).copied();
                if Some(t) != next || i + 1 >= to {
                    let mut line = Line::default();
                    if pos.contains_key(&t) {
                        line.kw("goto").sp().extend(ctx.name_or(t, "loc_")).p(";");
                    } else {
                        // Tail call.
                        line.kw("return").sp().extend(ctx.name_or(t, "sub_")).p("(").extend(args_expr(ctx)).p(");");
                    }
                    out.push(PseudoLine { address: Some(l.ip()), indent, tokens: line.toks });
                }
            }
        }
        let _ = succs;
        i += 1;
    }
}

/// Like `emit_range` but the very last block's terminating jcc is left for the caller (loop condition).
#[allow(clippy::too_many_arguments)]
fn emit_range_tail_cond(
    ctx: &mut Ctx<'_>,
    blocks: &BTreeMap<u64, (Vec<Ins>, Vec<crate::model::Edge>)>,
    order: &[u64],
    from: usize,
    to: usize,
    indent: u8,
    out: &mut Vec<PseudoLine>,
    emitted: &mut BTreeSet<u64>,
) {
    if to - from > 1 {
        // Inner blocks: guard against recursing into the same loop by emitting them as straight code.
        let cfg = ctx.cfg.clone();
        let pos = &cfg.pos;
        for k in from..to - 1 {
            let a = order[k];
            emitted.insert(a);
            if k > from && ctx.labels.contains(&a) {
                label(out, a, indent);
            }
            let (insns, _) = &blocks[&a];
            emit_insns_with_branches(ctx, insns, indent, out, pos, order, k);
        }
    }
    let a = order[to - 1];
    emitted.insert(a);
    if to - 1 > from && ctx.labels.contains(&a) {
        label(out, a, indent);
    }
    let (insns, _) = &blocks[&a];
    let cfg = ctx.cfg.clone();
    emit_insns(ctx, &insns[..insns.len().saturating_sub(1)], indent, out, &cfg.pos, order, to - 1);
}

fn emit_insns_with_branches(
    ctx: &mut Ctx<'_>,
    insns: &[Ins],
    indent: u8,
    out: &mut Vec<PseudoLine>,
    pos: &HashMap<u64, usize>,
    order: &[u64],
    here: usize,
) {
    let last = insns.last();
    let is_jcc = last.is_some_and(|l| {
        l.condition_code() != ConditionCode::None
            && matches!(l.op_kind(0), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
    });
    let end = if is_jcc { insns.len() - 1 } else { insns.len() };
    emit_insns(ctx, &insns[..end], indent, out, pos, order, here);
    if is_jcc {
        let j = last.unwrap();
        let mut l = Line::default();
        l.kw("if")
            .p(" (")
            .extend(condition(ctx, insns, j.condition_code()))
            .p(") ")
            .kw("goto")
            .sp()
            .extend(ctx.name_or(j.near_branch_target(), "loc_"))
            .p(";");
        out.push(PseudoLine { address: Some(j.ip()), indent, tokens: l.toks });
    }
}

fn label(out: &mut Vec<PseudoLine>, at: u64, indent: u8) {
    out.push(PseudoLine {
        address: Some(at),
        indent: indent.saturating_sub(1),
        tokens: vec![Token { t: format!("loc_{at:X}"), k: TokenKind::Symbol }, Token { t: ":".into(), k: TokenKind::Punct }],
    });
}

fn single_entry(cfg: &BlockIndex, order: &[u64], from: usize, to: usize) -> bool {
    // No block outside [from, to) jumps into (from, to).
    order[from + 1..to].iter().all(|b| cfg.preds.get(b).is_none_or(|ps| ps.iter().all(|(src, _, _)| cfg.inside(*src, from, to))))
}

fn region_escapes(blocks: &BTreeMap<u64, (Vec<Ins>, Vec<crate::model::Edge>)>, order: &[u64], from: usize, to: usize, join: u64) -> bool {
    // A region "escapes" if it jumps backwards out of itself; forward exits past the join are fine as gotos.
    let first = order[from];
    order[from..to].iter().any(|a| blocks[a].1.iter().any(|e| e.to < first && e.to != join))
}

fn has_outside_jump_to(cfg: &BlockIndex, from: usize, to: usize, target: u64) -> bool {
    cfg.preds
        .get(&target)
        .is_some_and(|ps| ps.iter().any(|(src, kind, _)| *kind != crate::model::EdgeKind::Fall && !cfg.inside(*src, from, to)))
}

fn args_expr(ctx: &Ctx<'_>) -> Expr {
    let mut e = Expr::default();
    if ctx.bits == 32 {
        for (n, p) in ctx.pushes.iter().rev().enumerate() {
            if n > 0 {
                e = e.cat(Expr::tok(", ", TokenKind::Punct));
            }
            e = e.cat(p.clone());
        }
        return e;
    }
    let conv: &[Register] = if ctx.bin.info.format == Format::Pe {
        &[Register::RCX, Register::RDX, Register::R8, Register::R9]
    } else {
        &[Register::RDI, Register::RSI, Register::RDX, Register::RCX, Register::R8, Register::R9]
    };
    let used = conv.iter().rposition(|r| ctx.written.contains(r)).map(|i| i + 1).unwrap_or(0);
    for (n, r) in conv[..used].iter().enumerate() {
        if n > 0 {
            e = e.cat(Expr::tok(", ", TokenKind::Punct));
        }
        e = e.cat(Expr::reg(&reg_name(*r)));
    }
    e
}

/// Arguments for a call with a known prototype: one per parameter, from the convention.
fn proto_args(ctx: &Ctx<'_>, p: &crate::protos::Proto) -> Expr {
    let n = p.params.iter().filter(|x| **x != "...").count();
    if ctx.bits == 32 {
        return args_expr(ctx);
    }
    let conv: &[Register] = if ctx.bin.info.format == Format::Pe {
        &[Register::RCX, Register::RDX, Register::R8, Register::R9]
    } else {
        &[Register::RDI, Register::RSI, Register::RDX, Register::RCX, Register::R8, Register::R9]
    };
    let mut e = Expr::default();
    for k in 0..n {
        if k > 0 {
            e = e.cat(Expr::tok(", ", TokenKind::Punct));
        }
        match conv.get(k) {
            Some(r) => e = e.cat(Expr::reg(&reg_name(*r))),
            // Win64 passes arguments 5+ at [rsp+0x20], [rsp+0x28], …, the same slots as `var_20`, `var_28`.
            None if ctx.bin.info.format == Format::Pe => e = e.cat(Expr::tok(format!("var_{:X}", 0x20 + 8 * (k - 4)), TokenKind::Register)),
            None => e = e.cat(Expr::tok(format!("stack_arg{}", k + 1), TokenKind::Register)),
        }
    }
    e
}

fn condition(ctx: &Ctx<'_>, insns: &[Ins], cc: ConditionCode) -> Expr {
    // Find the flag producer: the last flag-writing instruction before the jcc.
    let producer = insns.iter().rev().skip(1).find(|i| writes_flags(i));
    let flags = producer.map(|p| match p.mnemonic() {
        Mnemonic::Cmp => Flags::Cmp(ctx.op(p, 0), ctx.op(p, 1)),
        Mnemonic::Test => Flags::Test(ctx.op(p, 0), ctx.op(p, 1)),
        _ => Flags::Result(ctx.op(p, 0)),
    });
    match (flags, cc) {
        (Some(Flags::Cmp(a, b)), cc) if cond_op(cc, false).0 != "?" => {
            let (op, signed) = cond_op(cc, false);
            let a = if signed || op == "==" || op == "!=" {
                a
            } else {
                Expr(vec![Token { t: "(unsigned)".into(), k: TokenKind::Keyword }], false).cat(a.wrap())
            };
            Expr::binop(a, op, b)
        }
        (Some(Flags::Test(a, b)), ConditionCode::e | ConditionCode::ne) => {
            let eq = cc == ConditionCode::e;
            if a.text() == b.text() {
                Expr::binop(a, if eq { "==" } else { "!=" }, Expr::num(0))
            } else {
                Expr::binop(Expr::binop(a, "&", b), if eq { "==" } else { "!=" }, Expr::num(0))
            }
        }
        (
            Some(Flags::Test(a, b)),
            ConditionCode::s | ConditionCode::ns | ConditionCode::l | ConditionCode::ge | ConditionCode::le | ConditionCode::g,
        ) => {
            let v = if a.text() == b.text() { a } else { Expr::binop(a, "&", b) };
            let op = match cc {
                ConditionCode::s | ConditionCode::l => "<",
                ConditionCode::ns | ConditionCode::ge => ">=",
                ConditionCode::le => "<=",
                _ => ">",
            };
            Expr::binop(v, op, Expr::num(0))
        }
        // `cmp a, b` then `js` / `jns`: the sign of the difference, at the width of the comparison
        (Some(Flags::Cmp(a, b)), ConditionCode::s | ConditionCode::ns) => {
            let size =
                producer.map_or(8, |p| if p.op_kind(0) == OpKind::Register { p.op_register(0).size() } else { p.memory_size().size() });
            let diff = Expr::binop(a, "-", b).wrap();
            let signed = Expr(vec![Token { t: format!("(int{}_t)", size * 8), k: TokenKind::Keyword }], false).cat(diff);
            Expr::binop(signed, if cc == ConditionCode::s { "<" } else { ">=" }, Expr::num(0))
        }
        (Some(Flags::Result(r)), ConditionCode::e | ConditionCode::ne | ConditionCode::s | ConditionCode::ns) => {
            let op = match cc {
                ConditionCode::e => "==",
                ConditionCode::ne => "!=",
                ConditionCode::s => "<",
                _ => ">=",
            };
            Expr::binop(r, op, Expr::num(0))
        }
        (_, cc) => Expr::tok(format!("__flags_{:?}", cc), TokenKind::Keyword),
    }
}

fn writes_flags(i: &Ins) -> bool {
    matches!(
        i.mnemonic(),
        Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Neg
            | Mnemonic::Shl
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Bt
            | Mnemonic::Imul
    )
}

fn emit_insns(
    ctx: &mut Ctx<'_>,
    insns: &[Ins],
    indent: u8,
    out: &mut Vec<PseudoLine>,
    _pos: &HashMap<u64, usize>,
    _order: &[u64],
    _here: usize,
) {
    for (n, ins) in insns.iter().enumerate() {
        if is_prologue_noise(ins, ctx.frame_reg) || ctx.skip.contains(&ins.ip()) {
            continue;
        }
        // cmp/test feeding a following jcc/setcc/cmovcc are folded into that consumer.
        if matches!(ins.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
            continue;
        }
        let mut l = Line::default();
        let m = ins.mnemonic();
        let dst = || ctx.op(ins, 0);
        let src = |k: u32| ctx.op(ins, k);
        let dst_reg = (ins.op_count() > 0 && ins.op_kind(0) == OpKind::Register).then(|| ins.op_register(0).full_register());
        match m {
            Mnemonic::Mov => {
                l.extend(dst()).p(" = ").extend(src(1)).p(";");
            }
            Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                let ty = match (m, ins.op_register(0).size()) {
                    (Mnemonic::Movzx, 4) => "(uint32_t)",
                    (Mnemonic::Movzx, _) => "(uint64_t)",
                    (_, 4) => "(int32_t)",
                    _ => "(int64_t)",
                };
                let mut source = src(1);
                if m != Mnemonic::Movzx {
                    // sign extension reads the source as a signed value of its own width
                    let size = if ins.op_kind(1) == OpKind::Register { ins.op_register(1).size() } else { ins.memory_size().size() };
                    let signed = format!("int{}_t", size * 8);
                    match source.0.first_mut() {
                        Some(first) if ins.op_kind(1) == OpKind::Memory && first.t.starts_with("*(uint") => {
                            first.t = format!("*({signed} *)")
                        }
                        _ => source = Expr(vec![Token { t: format!("({signed})"), k: TokenKind::Keyword }], false).cat(source.wrap()),
                    }
                }
                l.extend(dst()).p(" = ").kw(ty).extend(source.wrap()).p(";");
            }
            Mnemonic::Lea => {
                l.extend(dst()).p(" = ").extend(ctx.mem(ins, false)).p(";");
            }
            Mnemonic::Xor | Mnemonic::Sub
                if ins.op_count() == 2
                    && ins.op_kind(0) == OpKind::Register
                    && ins.op_kind(1) == OpKind::Register
                    && ins.op_register(0) == ins.op_register(1) =>
            {
                l.extend(dst()).p(" = ").extend(Expr::num(0)).p(";");
            }
            // `and x, 0` / `or x, -1` are stores of a constant (compilers use them for short encodings).
            Mnemonic::And | Mnemonic::Or
                if ins.op_count() == 2 && ins.op_kind(1) != OpKind::Register && ins.op_kind(1) != OpKind::Memory && {
                    let v = ins.immediate(1) as i64;
                    (m == Mnemonic::And && v == 0)
                        || (m == Mnemonic::Or
                            && (v == -1 || v as u32 == u32::MAX && ins.op0_kind() == OpKind::Memory && ins.memory_size().size() == 4))
                } =>
            {
                let v = if m == Mnemonic::And { 0 } else { -1 };
                l.extend(dst()).p(" = ").extend(Expr::num(v)).p(";");
            }
            Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Shl
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Rol
            | Mnemonic::Ror => {
                // A variable is signed unless something says otherwise, so a logical shift has to name the unsigned
                // type (and an arithmetic one the narrow signed type) or `>>` would compute something else.
                let size = if ins.op_kind(0) == OpKind::Register { ins.op_register(0).size() } else { ins.memory_size().size() };
                let cast = match m {
                    Mnemonic::Shr if ins.op_kind(0) == OpKind::Register => Some(format!("(uint{}_t)", size * 8)),
                    Mnemonic::Sar if size < 8 => Some(format!("(int{}_t)", size * 8)),
                    _ => None,
                };
                if let Some(cast) = cast {
                    l.extend(dst()).p(" = ").kw(&cast).extend(dst().wrap()).p(" >> ").extend(src(1)).p(";");
                } else {
                    let op = match m {
                        Mnemonic::Add => "+=",
                        Mnemonic::Sub => "-=",
                        Mnemonic::And => "&=",
                        Mnemonic::Or => "|=",
                        Mnemonic::Xor => "^=",
                        Mnemonic::Shl => "<<=",
                        Mnemonic::Shr | Mnemonic::Sar => ">>=",
                        Mnemonic::Rol => "= __ROL__",
                        _ => "= __ROR__",
                    };
                    if op.starts_with("= __") {
                        l.extend(dst()).p(" = ").kw(&op[2..]).p("(").extend(dst()).p(", ").extend(src(1)).p(");");
                    } else {
                        l.extend(dst()).p(&format!(" {op} ")).extend(src(1)).p(";");
                    }
                }
            }
            Mnemonic::Inc => {
                l.extend(dst()).p("++;");
            }
            Mnemonic::Dec => {
                l.extend(dst()).p("--;");
            }
            Mnemonic::Neg => {
                l.extend(dst()).p(" = -").extend(dst().wrap()).p(";");
            }
            Mnemonic::Not => {
                l.extend(dst()).p(" = ~").extend(dst().wrap()).p(";");
            }
            Mnemonic::Imul if ins.op_count() >= 2 => {
                if ins.op_count() == 3 {
                    l.extend(dst()).p(" = ").extend(Expr::binop(src(1), "*", src(2))).p(";");
                } else {
                    l.extend(dst()).p(" *= ").extend(src(1)).p(";");
                }
            }
            Mnemonic::Push => {
                ctx.pushes.push(src(0));
                continue;
            }
            Mnemonic::Pop => {
                l.extend(dst()).p(" = ").kw("__pop").p("();");
            }
            Mnemonic::Call => {
                let callee = if matches!(ins.op_kind(0), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                    ctx.name_or(ins.near_branch_target(), "sub_")
                } else {
                    let e = ctx.op(ins, 0);
                    if ins.op_kind(0) == OpKind::Memory && ins.is_ip_rel_memory_operand()
                        || ins.memory_base() == Register::None && ins.op_kind(0) == OpKind::Memory
                    {
                        e
                    } else {
                        Expr(vec![Token { t: "((void (*)())".into(), k: TokenKind::Keyword }], false)
                            .cat(e)
                            .cat(Expr::tok(")", TokenKind::Punct))
                    }
                };
                let reg = if ctx.bits == 64 { "rax" } else { "eax" };
                let proto = callee.0.first().and_then(|t| crate::protos::lookup(&t.t));
                let args = match proto {
                    Some(p) => proto_args(ctx, p),
                    None => args_expr(ctx),
                };
                l.push(reg, TokenKind::Register).p(" = ").extend(callee).p("(").extend(args).p(");");
                ctx.written.clear();
                ctx.pushes.clear();
                out.push(PseudoLine { address: Some(ins.ip()), indent, tokens: l.toks });
                continue;
            }
            Mnemonic::Ret => {
                let returns_value = insns[..n].iter().rev().take(6).any(|i| {
                    i.op_count() > 0 && i.op_kind(0) == OpKind::Register && i.op_register(0).full_register() == Register::RAX
                        || i.mnemonic() == Mnemonic::Call
                });
                if returns_value {
                    l.kw("return").sp().push(if ctx.bits == 64 { "rax" } else { "eax" }, TokenKind::Register).p(";");
                } else {
                    l.kw("return").p(";");
                }
            }
            Mnemonic::Jmp if !matches!(ins.op_kind(0), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) => {
                if let Some(sw) = switch_lines(ctx, insns, ins, indent) {
                    // Drop the table dispatch (base address, entry load, add) after the index is final.
                    let idx_def = insns.iter().rev().skip(1).find(|i| {
                        i.op_count() > 0
                            && i.op_kind(0) == OpKind::Register
                            && matches!(i.mnemonic(), Mnemonic::Movsxd | Mnemonic::Movsx | Mnemonic::Movzx | Mnemonic::Mov)
                            && sw[0].tokens.get(2).is_some_and(|t| reg_name(i.op_register(0).full_register()) == t.t)
                    });
                    if let Some(def) = idx_def {
                        while out.last().and_then(|l| l.address).is_some_and(|a| a > def.ip() && a < ins.ip()) {
                            out.pop();
                        }
                    }
                    out.extend(sw);
                    continue;
                }
                // `jmp [slot]` is a tail call (import thunks); `jmp reg` is a computed jump.
                if ins.op_kind(0) == OpKind::Memory {
                    l.kw("return").sp().extend(ctx.op(ins, 0)).p("(").extend(args_expr(ctx)).p(");");
                } else {
                    l.kw("goto").p(" *").extend(ctx.op(ins, 0)).p(";");
                }
            }
            Mnemonic::Jmp => continue, // direct jumps are handled by the block emitter
            _ if ins.condition_code() != ConditionCode::None && format!("{m:?}").starts_with("Set") => {
                l.extend(dst()).p(" = ").extend(condition(ctx, &insns[..=n], ins.condition_code())).p(";");
            }
            _ if ins.condition_code() != ConditionCode::None && format!("{m:?}").starts_with("Cmov") => {
                l.kw("if")
                    .p(" (")
                    .extend(condition(ctx, &insns[..=n], ins.condition_code()))
                    .p(") ")
                    .extend(dst())
                    .p(" = ")
                    .extend(src(1))
                    .p(";");
            }
            Mnemonic::Cmpxchg => {
                let reg = if ctx.bits == 64 { "rax" } else { "eax" };
                l.push(reg, TokenKind::Register)
                    .p(" = ")
                    .kw("_InterlockedCompareExchange")
                    .p("(&")
                    .extend(dst())
                    .p(", ")
                    .extend(src(1))
                    .p(", ")
                    .push(reg, TokenKind::Register)
                    .p(");");
            }
            Mnemonic::Xchg if ins.op_kind(0) == OpKind::Memory || ins.op_kind(1) == OpKind::Memory => {
                let (m_, r_) = if ins.op_kind(0) == OpKind::Memory { (0, 1) } else { (1, 0) };
                l.extend(src(r_)).p(" = ").kw("_InterlockedExchange").p("(&").extend(src(m_)).p(", ").extend(src(r_)).p(");");
            }
            Mnemonic::Rdtsc => {
                l.push("rax", TokenKind::Register).p(" = ").kw("__rdtsc").p("();");
            }
            Mnemonic::Cpuid => {
                l.kw("__cpuid").p("(").push("eax", TokenKind::Register).p(", ").push("ecx", TokenKind::Register).p(");");
            }
            // `xor edx, edx; div x` and `cdq/cqo; idiv x` divide the accumulator alone: quotient and remainder.
            Mnemonic::Div | Mnemonic::Idiv if dividend_is_accumulator(&insns[..n], ins) => {
                let size = if ins.op_kind(0) == OpKind::Register { ins.op_register(0).size() } else { ins.memory_size().size() };
                let (acc, rem) = if size == 8 { ("rax", "rdx") } else { ("eax", "edx") };
                let cast = format!("({}int{}_t)", if m == Mnemonic::Div { "u" } else { "" }, size * 8);
                // the instruction that prepared the high half is part of the division
                let prepared = insns[n - 1].ip();
                if out.last().is_some_and(|p| p.address == Some(prepared)) {
                    out.pop();
                }
                // remainder first: both read the accumulator, which the quotient replaces
                let divisor = src(0).wrap();
                for (target, op) in [(rem, " % "), (acc, " / ")] {
                    let mut d = Line::default();
                    d.push(target, TokenKind::Register)
                        .p(" = ")
                        .kw(&cast)
                        .push(acc, TokenKind::Register)
                        .p(op)
                        .kw(&cast)
                        .extend(divisor.clone())
                        .p(";");
                    out.push(PseudoLine { address: Some(ins.ip()), indent, tokens: d.toks });
                    let family = if target == acc { Register::RAX } else { Register::RDX };
                    if !ctx.written.contains(&family) {
                        ctx.written.push(family);
                    }
                }
                continue;
            }
            Mnemonic::Cdq | Mnemonic::Cqo | Mnemonic::Cdqe | Mnemonic::Cwde => continue,
            Mnemonic::Ud2 | Mnemonic::Hlt => {
                l.kw("__fastfail").p("();");
            }
            _ => {
                let ops: Vec<String> = (0..ins.op_count()).map(|k| ctx.op(ins, k).text()).collect();
                l.kw("__asm").p(" { ").push(format!("{} {}", format!("{m:?}").to_lowercase(), ops.join(", ")), TokenKind::Text).p(" }");
            }
        }
        if let Some(r) = dst_reg {
            if !ctx.written.contains(&r) {
                ctx.written.push(r);
            }
        }
        out.push(PseudoLine { address: Some(ins.ip()), indent, tokens: l.toks });
    }
}

/// Whether the instruction before a `div` / `idiv` makes the dividend the accumulator alone (`xor edx, edx` for an
/// unsigned division, the sign extension `cdq` / `cqo` for a signed one) and the divisor is not part of it.
fn dividend_is_accumulator(before: &[Ins], div: &Ins) -> bool {
    let size = if div.op_kind(0) == OpKind::Register { div.op_register(0).size() } else { div.memory_size().size() };
    if !matches!(size, 4 | 8)
        || (div.op_kind(0) == OpKind::Register && matches!(div.op_register(0).full_register(), Register::RAX | Register::RDX))
    {
        return false;
    }
    let Some(prev) = before.last() else { return false };
    match div.mnemonic() {
        Mnemonic::Div => {
            prev.mnemonic() == Mnemonic::Xor
                && prev.op_kind(0) == OpKind::Register
                && prev.op_kind(1) == OpKind::Register
                && prev.op_register(0).full_register() == Register::RDX
                && prev.op_register(1).full_register() == Register::RDX
        }
        _ => prev.mnemonic() == if size == 8 { Mnemonic::Cqo } else { Mnemonic::Cdq },
    }
}

/// `switch (idx) { case …: goto …; }` for a jump through a recovered table.
fn switch_lines(ctx: &Ctx<'_>, insns: &[Ins], jmp: &Ins, indent: u8) -> Option<Vec<PseudoLine>> {
    let sw = ctx.bin.analysis.as_ref()?.switches.get(&jmp.ip())?;
    // The scaled index of the table load is the switch variable.
    let idx = insns
        .iter()
        .rev()
        .find(|i| {
            (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory) && i.memory_index() != Register::None && i.memory_index_scale() >= 4
        })
        .map(|i| i.memory_index())?;
    let mut groups: Vec<(u64, Vec<i64>)> = Vec::new();
    for (n, t) in sw.targets.iter().enumerate() {
        let case = n as i64;
        match groups.iter_mut().find(|g| g.0 == *t) {
            Some(g) => g.1.push(case),
            None => groups.push((*t, vec![case])),
        }
    }
    let var = if ctx.bits == 64 { reg_name(idx.full_register()) } else { reg_name(idx) };
    let mut out = Vec::new();
    let mut head = Line::default();
    head.kw("switch").p(" (").push(var, TokenKind::Register).p(") {");
    out.push(PseudoLine { address: Some(jmp.ip()), indent, tokens: head.toks });
    for (t, cases) in groups {
        let mut l = Line::default();
        for (k, c) in cases.iter().enumerate() {
            if k > 0 {
                l.sp();
            }
            l.kw("case").sp().extend(Expr::num(*c as i128)).p(":");
        }
        l.sp().kw("goto").sp().extend(ctx.name_or(t, "loc_")).p(";");
        out.push(PseudoLine { address: Some(t), indent: indent + 1, tokens: l.toks });
    }
    out.push(PseudoLine { address: None, indent, tokens: vec![Token { t: "}".into(), k: TokenKind::Punct }] });
    Some(out)
}

#[cfg(test)]
mod tests {
    /// C·SSA applies what the user set: the prototype types and names the parameters, and a
    /// struct pointer turns the raw load into `->field`.
    #[test]
    fn c_ssa_applies_a_user_prototype_and_struct_members() {
        use crate::firmware::RawOptions;
        let mut code = Vec::new();
        let mut ip = 0x1000u64;
        for text in ["push rbp", "mov rbp, rsp", "mov eax, dword ptr [rdi+4]", "add eax, 1", "pop rbp", "ret"] {
            let bytes = crate::asm_x86::assemble(text, ip, 64).unwrap_or_else(|e| panic!("{text}: {e}"));
            ip += bytes.len() as u64;
            code.extend_from_slice(&bytes);
        }
        let mut b = crate::Binary::load_raw("raw.bin", code, &RawOptions::for_arch("x86-64", 0x1000).unwrap()).unwrap();
        b.analyze();
        b.set_types("struct MY_STRUCT { int x; int y; };").unwrap();
        b.set_prototype(0x1000, "int f(struct MY_STRUCT *s)").unwrap();
        let p = b.pseudocode_from_ssa(0x1000).unwrap();
        let text: String = p.lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(text.contains("struct MY_STRUCT *") && text.contains(" s)"), "the prototype types and names the parameter: {text}");
        assert!(text.contains("s->y"), "the load is a struct member: {text}");
        assert!(!text.contains("a1 + 4"), "no raw parameter arithmetic is left: {text}");
    }

    #[test]
    fn negate_roundtrip() {
        use iced_x86::ConditionCode::*;
        for c in [o, no, b, ae, e, ne, be, a, s, ns, p, np, l, ge, le, g] {
            assert_eq!(super::negate(super::negate(c)), c);
        }
    }
}
