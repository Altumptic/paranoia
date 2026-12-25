//! SSA intermediate representation for x86 / x86-64 functions.
//!
//! Each machine instruction is lifted to IR statements over the general-purpose registers
//! (`rax = rcx + 0x10`, `*(u32 *)(rsp + 8) = rdx`, `rax = call f(...)`). The function is then put
//! into SSA form the classic way (Cytron et al.): dominators (Cooper–Harvey–Kennedy), dominance
//! frontiers, phi nodes at the iterated frontier of every register's definitions, and renaming
//! along the dominator tree, so every value has exactly one definition: `rax_3 = phi(rax_1, rax_2)`.
//!
//! On the SSA form three classic passes run:
//! * constant propagation: through expressions and phi nodes whose inputs agree;
//! * copy propagation: `rax_2 = rcx_1` makes `rax_2` an alias of `rcx_1`;
//! * dead code: pure definitions nobody uses are marked dead (iterated).
//!
//! Calls clobber the ABI's volatile registers (each clobber is a new, unknown version), so values
//! are never carried across a call wrongly. Memory is not modelled: loads are opaque values.

use std::collections::{BTreeMap, HashMap, HashSet};

use iced_x86::{FlowControl, Formatter, Instruction as Ins, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use serde::{Deserialize, Serialize};

use crate::model::Edge;

pub(crate) mod a64;
mod a64_fp;
pub(crate) mod arm;
mod arm_fp;
mod c;
pub(crate) mod float;
mod join;
mod lower;
pub(crate) mod mips;
pub(crate) mod ppc;
pub(crate) mod riscv;
pub(crate) use c::COptions;

/// A register family (`rax` … `r15`), numbered 0..16.
type Var = u8;

/// The SSA variable index of a register family (`rax` = 0 … `r15` = 15).
pub(crate) fn var_index(r: Register) -> Option<Var> {
    var_of(r)
}

fn var_of(r: Register) -> Option<Var> {
    let f = r.full_register();
    if f.is_gpr64() {
        Some((f as u32 - Register::RAX as u32) as u8)
    } else {
        None
    }
}

const NAMES64: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const NAMES32: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
/// AArch64 numbering, chosen so the passes and the C generator need no per-ISA cases: the
/// return register (`x0`) is 0 like `rax`, the stack pointer is 4 like `rsp`, and `x4` takes 31.
const A64_NAMES: [&str; 32] = [
    "x0", "x1", "x2", "x3", "sp", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
    "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "x4",
];
/// 32-bit ARM numbering, on the same scheme: `r0` is 0, `sp` is 4 and `r4` takes 31.
const ARM_NAMES: [&str; 16] = ["r0", "r1", "r2", "r3", "sp", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "lr", "pc"];
/// The stack pointer's variable on every ISA.
const RSP: Var = 4;
/// Variables per function: up to 32 registers, the hidden ones below, `lr` / `hi` / `lo` and the like, and the operands
/// of PowerPC's eight condition fields.
const VARS: usize = float::FPBASE as usize + float::FPVARS;

/// Two hidden variables that keep the operands of a `cmp` / `test` for a later `cmovcc` / `setcc`, when the compiler
/// changes one of those registers in between (`cmp edx, edi; mov edx, 0; cmovle …`: `mov` leaves the flags alone).
pub(crate) const SHADOW_A: Var = 32;
pub(crate) const SHADOW_B: Var = 33;

/// `ah`, `bh`, `ch`, `dh`: bits 8 to 15 of their register.
fn is_high_byte(r: Register) -> bool {
    matches!(r, Register::AH | Register::BH | Register::CH | Register::DH)
}

/// Whether the first instruction after `i` that reads or replaces the flags reads the carry flag alone (`jb`, `setae`, `adc`).
fn only_carry_read(after: &[Ins]) -> bool {
    use iced_x86::{ConditionCode as C, RflagsBits};
    after
        .iter()
        .find(|n| n.condition_code() != C::None || n.rflags_modified() != 0)
        .is_some_and(|n| matches!(n.condition_code(), C::b | C::ae) || n.rflags_read() == RflagsBits::CF)
}

/// Whether the instructions after a `cmp` / `test` use its flags in a `cmovcc` / `setcc` / `jcc` after changing one of the
/// registers (or the memory) it compared: the operands are then kept in the hidden variables.
fn needs_shadow(after: &[Ins], read: &[Var]) -> bool {
    let mut written = false;
    for ins in after {
        let name = format!("{:?}", ins.mnemonic());
        if (name.starts_with("Cmov") || name.starts_with("Set")) && ins.condition_code() != iced_x86::ConditionCode::None {
            return written;
        }
        if ins.flow_control() == FlowControl::ConditionalBranch && ins.condition_code() != iced_x86::ConditionCode::None {
            return written;
        }
        if ins.rflags_modified() != 0 || ins.flow_control() != FlowControl::Next {
            return false;
        }
        if ins.op_count() > 0 {
            match ins.op_kind(0) {
                OpKind::Register => {
                    if var_of(ins.op_register(0)).is_some_and(|v| read.contains(&v)) {
                        written = true;
                    }
                }
                OpKind::Memory => written = true,
                _ => {}
            }
        }
    }
    false
}

/// The instruction set a function was lifted from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Isa {
    X86,
    A64,
    /// 32-bit ARM, both instruction sets
    Arm,
    RiscV,
    Mips,
    Ppc,
}

/// How variables are spelled for one function.
#[derive(Debug, Clone, Copy)]
struct Names {
    isa: Isa,
    bits: u32,
}

impl Names {
    fn get(self, v: Var) -> &'static str {
        if float::is_fp(v) {
            return float::name(self.isa, v);
        }
        match (self.isa, v) {
            (Isa::A64 | Isa::RiscV | Isa::Mips | Isa::Ppc | Isa::Arm, SHADOW_A) => return "cmp_a",
            (Isa::A64 | Isa::RiscV | Isa::Mips | Isa::Ppc | Isa::Arm, SHADOW_B) => return "cmp_b",
            (Isa::A64 | Isa::Mips | Isa::Ppc | Isa::Arm, lower::TEMP) => return "tmp",
            _ => {}
        }
        match self.isa {
            Isa::RiscV => riscv::name(v),
            Isa::Mips => mips::name(v),
            Isa::Ppc => ppc::name(v),
            Isa::A64 => A64_NAMES.get(v as usize).copied().unwrap_or("x?"),
            // `r4` is variable 31 (see above); `r13` (sp) is variable 4, so slot 13 is unused.
            Isa::Arm if v == 31 => "r4",
            Isa::Arm if v == lower::CARRY => "carry",
            Isa::Arm if v == 38 => "tmp2",
            Isa::Arm if v == 39 => "tmp3",
            Isa::Arm => ARM_NAMES.get(v as usize).copied().unwrap_or("r?"),
            Isa::X86 if self.bits == 32 && (v as usize) < 8 => NAMES32[v as usize],
            Isa::X86 => NAMES64.get(v as usize).copied().unwrap_or("r?"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Const(i64),
    /// A register value: (family, SSA version).
    Use(Var, u32),
    Bin(&'static str, Box<Expr>, Box<Expr>),
    Un(&'static str, Box<Expr>),
    Load(u8, Box<Expr>),
    /// `cmovcc` / `setcc`: `then` if the condition holds after `cmp a, b` (or `test a, b`), else `otherwise`.
    Select(Box<Select>),
    /// A value the IR does not model (`mul` high half, `cpuid`, a clobber, …).
    Opaque(String),
}

/// The parts of a conditional value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Select {
    cc: String,
    test: bool,
    a: Expr,
    b: Expr,
    then: Expr,
    otherwise: Expr,
}

#[derive(Debug, Clone)]
enum Kind {
    /// `def = expr` (`width` bits are kept: 32-bit writes zero-extend on x86-64).
    Assign {
        def: Var,
        ver: u32,
        expr: Expr,
        width: u8,
    },
    Store {
        size: u8,
        addr: Expr,
        val: Expr,
    },
    Call {
        target: String,
        args: Vec<Expr>,
        ret: Option<(Var, u32)>,
        clobbers: Vec<(Var, u32)>,
    },
    /// `target`: a direct jump's destination (a jump out of the function is a tail call).
    Branch {
        cond: Option<String>,
        uses: Vec<Expr>,
        target: Option<u64>,
    },
    Return {
        val: Option<Expr>,
    },
    /// `cmp a, b` / `test a, b`: sets the flags a conditional branch reads.
    Flags {
        test: bool,
        a: Expr,
        b: Expr,
    },
    /// Anything else: its text, the registers it reads and the ones it writes (as opaque values).
    Other {
        text: String,
        uses: Vec<Expr>,
        defs: Vec<(Var, u32)>,
    },
}

#[derive(Debug, Clone)]
struct Stmt {
    address: u64,
    kind: Kind,
    dead: bool,
    /// The instruction sets the condition flags (the last flag setter feeds a conditional branch).
    flags: bool,
    /// The store half of a `push` (32-bit call arguments).
    push: bool,
}

#[derive(Debug, Clone)]
struct Phi {
    var: Var,
    ver: u32,
    /// (predecessor block, version flowing in)
    args: Vec<(u64, u32)>,
    dead: bool,
}

#[derive(Debug, Clone, Default)]
struct Block {
    start: u64,
    preds: Vec<u64>,
    succs: Vec<u64>,
    phis: Vec<Phi>,
    stmts: Vec<Stmt>,
    /// Branch target (taken / unconditional edge) and fall-through successor.
    taken: Option<u64>,
    fall: Option<u64>,
}

/// Summary numbers of one function's SSA form.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SsaStats {
    pub blocks: usize,
    pub phis: usize,
    pub values: usize,
    pub constants: usize,
    pub copies: usize,
    pub dead: usize,
}

/// What the SSA form proves about single instructions, for the C view.
#[derive(Debug, Default)]
pub struct SsaFacts {
    /// (address, register family) of plain register assignments whose value is never read.
    pub dead: HashSet<(u64, &'static str)>,
    /// (address, register family) → the value the assignment there always produces.
    pub consts: HashMap<(u64, &'static str), i64>,
}

/// What a function does with its argument registers, see [`SsaFunction::argument_reads`].
#[derive(Debug, Default)]
pub(crate) struct ArgumentReads {
    /// How many arguments the function's own code reads (the last one read implies those before it).
    pub direct: usize,
    /// Callees and the argument positions they get unchanged from the caller.
    pub passed: Vec<(u64, Vec<usize>)>,
    /// The function returns a value it computed, or one from a call through a pointer.
    pub returns: bool,
    /// Functions of the program whose result it returns.
    pub returned: Vec<u64>,
}

/// A function in SSA form.
#[derive(Clone)]
pub struct SsaFunction {
    blocks: Vec<Block>,
    bits: u32,
    isa: Isa,
    /// Known constant value of each SSA value (family, version).
    consts: HashMap<(Var, u32), i64>,
    /// Addresses of definitions that are dead in the IR as lifted (before folding), for the C view.
    unused: HashSet<u64>,
    unused_defs: HashSet<(u64, Var)>,
    /// Copy aliases: value → the value it copies.
    copies: HashMap<(Var, u32), (Var, u32)>,
    pub stats: SsaStats,
}

// ------------------------------------------------------------------------------------------------
// Lifting (versions are filled in by renaming; 0 = not yet renamed)

struct Lifter {
    bits: u32,
    volatile: Vec<Var>,
    /// Registers that carry arguments (read by calls and tail jumps).
    args: Vec<Var>,
    /// Indirect jumps through a jump table (by address) and the register that indexes it: the index
    /// becomes the last value the jump reads, so the C generator can write `switch (index)`.
    switch_idx: HashMap<u64, Var>,
}

/// Whether an instruction's memory operand is relative to `fs` / `gs` (thread-local storage, the TEB).
fn in_segment(i: &Ins) -> bool {
    matches!(i.memory_segment(), Register::FS | Register::GS)
}

impl Lifter {
    fn reg(&self, r: Register) -> Expr {
        use Expr::{Bin, Const, Use};
        match var_of(r) {
            Some(v) if is_high_byte(r) => Bin("&", Box::new(Bin(">>", Box::new(Use(v, 0)), Box::new(Const(8)))), Box::new(Const(0xff))),
            Some(v) => Use(v, 0),
            None => Expr::Opaque(format!("{r:?}").to_ascii_lowercase()),
        }
    }

    fn mem(&self, i: &Ins) -> Expr {
        if i.is_ip_rel_memory_operand() {
            return Expr::Const(i.ip_rel_memory_address() as i64);
        }
        let mut e: Option<Expr> = None;
        let base = i.memory_base();
        if base != Register::None {
            e = Some(self.reg(base));
        }
        let idx = i.memory_index();
        if idx != Register::None {
            let s = i.memory_index_scale() as i64;
            let t = if s == 1 { self.reg(idx) } else { Expr::Bin("*", Box::new(self.reg(idx)), Box::new(Expr::Const(s))) };
            e = Some(match e {
                Some(b) => Expr::Bin("+", Box::new(b), Box::new(t)),
                None => t,
            });
        }
        let d = if self.bits == 32 { i.memory_displacement32() as i32 as i64 } else { i.memory_displacement64() as i64 };
        match e {
            Some(b) if d == 0 => b,
            Some(b) => Expr::Bin(if d < 0 { "-" } else { "+" }, Box::new(b), Box::new(Expr::Const(d.unsigned_abs() as i64))),
            None => Expr::Const(d),
        }
    }

    fn operand(&self, i: &Ins, n: u32) -> Expr {
        match i.op_kind(n) {
            OpKind::Register => self.reg(i.op_register(n)),
            // Thread-local storage: an address inside the segment, not one of the program's.
            OpKind::Memory if in_segment(i) => {
                let name = match (i.memory_segment(), i.memory_size().size()) {
                    (Register::FS, 1) => "__readfsbyte",
                    (Register::FS, 2) => "__readfsword",
                    (Register::FS, 4) => "__readfsdword",
                    (Register::FS, 8) => "__readfsqword",
                    (Register::GS, 1) => "__readgsbyte",
                    (Register::GS, 2) => "__readgsword",
                    (Register::GS, 4) => "__readgsdword",
                    (Register::GS, 8) => "__readgsqword",
                    _ => return Expr::Opaque("?".into()),
                };
                Expr::Un(name, Box::new(self.mem(i)))
            }
            OpKind::Memory => Expr::Load(i.memory_size().size() as u8, Box::new(self.mem(i))),
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => Expr::Const(i.immediate(n) as i64),
            _ => Expr::Opaque("?".into()),
        }
    }

    /// The register a write to operand 0 defines in full, with its width (`None` for partial writes).
    fn full_def(&self, i: &Ins) -> Option<(Var, u8)> {
        if i.op_kind(0) != OpKind::Register {
            return None;
        }
        let r = i.op_register(0);
        let v = var_of(r)?;
        let w = r.size() as u8 * 8;
        // 32-bit writes zero-extend on x86-64; 8/16-bit writes merge with the old value.
        (w >= 32).then_some((v, w))
    }

    /// What a 32-bit register or memory operand is to a signed or unsigned operation of its own width (x86-64).
    fn operand_as(&self, i: &Ins, n: u32, signed: bool) -> Expr {
        let e = self.operand(i, n);
        let size = match i.op_kind(n) {
            OpKind::Register => i.op_register(n).size(),
            OpKind::Memory => i.memory_size().size(),
            _ => 8,
        };
        let operand0 = if i.op_kind(0) == OpKind::Register { i.op_register(0).size() } else { i.memory_size().size() };
        if self.bits != 64 {
            return e;
        }
        match (size, operand0) {
            // an immediate has the width of the operation: `cmp eax, 0xa2f126ac` compares with a negative number
            _ if !matches!(i.op_kind(n), OpKind::Register | OpKind::Memory) => match e {
                Expr::Const(c) if matches!(operand0, 1 | 2 | 4) => {
                    let bits = operand0 as u32 * 8;
                    let low = c & ((1i64 << bits) - 1);
                    Expr::Const(if signed { (low << (64 - bits)) >> (64 - bits) } else { low })
                }
                e => e,
            },
            (4, _) if signed => a64::sx32(e),
            (4, _) => a64::zx32(e),
            (1 | 2, _) if signed => a64::sign_extend(e, size as u8 * 8, 64),
            (1 | 2, _) => Expr::Bin("&", Box::new(e), Box::new(Expr::Const((1i64 << (size * 8)) - 1))),
            _ => e,
        }
    }

    /// `xor edx, edx; div x` and `cdq` / `cqo; idiv x`: quotient and remainder of the accumulator alone.
    fn division(&self, i: &Ins, before: &[Ins]) -> Option<Vec<Kind>> {
        let signed = match i.mnemonic() {
            Mnemonic::Div => false,
            Mnemonic::Idiv => true,
            _ => return None,
        };
        let size = if i.op_kind(0) == OpKind::Register { i.op_register(0).size() } else { i.memory_size().size() };
        if !matches!(size, 4 | 8)
            || (i.op_kind(0) == OpKind::Register && matches!(i.op_register(0).full_register(), Register::RAX | Register::RDX))
        {
            return None;
        }
        // The high half is prepared by `xor edx, edx` / `mov edx, 0` (unsigned) or by `cdq` / `cqo` (signed), not
        // necessarily right before the division: the compiler may put other instructions in between, as long as they
        // leave `rdx` (and, for the sign extension, `rax`) alone.
        let prepared = before.iter().rev().take(12).find_map(|ins| {
            let m = ins.mnemonic();
            let op0 = (ins.op_count() > 0 && ins.op_kind(0) == OpKind::Register).then(|| ins.op_register(0).full_register());
            if signed && m == if size == 8 { Mnemonic::Cqo } else { Mnemonic::Cdq } {
                return Some(Some(false));
            }
            if (m == Mnemonic::Xor
                && ins.op_kind(1) == OpKind::Register
                && op0 == Some(Register::RDX)
                && ins.op_register(1).full_register() == Register::RDX)
                || (m == Mnemonic::Mov
                    && op0 == Some(Register::RDX)
                    && ins.op_kind(1) != OpKind::Register
                    && ins.op_kind(1) != OpKind::Memory
                    && ins.immediate(1) == 0)
            {
                // a zero high half: for `div` that is the unsigned division; for a 32-bit `idiv` the dividend is
                // the zero-extended `eax` (the compiler knows it is not negative); a 64-bit one is not modelled
                return Some(if !signed || size == 4 { Some(true) } else { None });
            }
            let reads_only = matches!(m, Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Nop);
            let clobbers = ins.flow_control() != FlowControl::Next
                || matches!(
                    m,
                    Mnemonic::Mul
                        | Mnemonic::Div
                        | Mnemonic::Idiv
                        | Mnemonic::Cdq
                        | Mnemonic::Cqo
                        | Mnemonic::Cwd
                        | Mnemonic::Cdqe
                        | Mnemonic::Cwde
                        | Mnemonic::Cbw
                        | Mnemonic::Cpuid
                        | Mnemonic::Rdtsc
                        | Mnemonic::Xchg
                        | Mnemonic::Cmpxchg
                )
                || (m == Mnemonic::Imul && ins.op_count() == 1)
                || (!reads_only && matches!(op0, Some(Register::RDX)))
                || (signed && !reads_only && matches!(op0, Some(Register::RAX)));
            clobbers.then_some(None)
        });
        // (`Some(Some(true))`: zero high half, `Some(Some(false))`: sign of the accumulator)
        let zero_high = match prepared {
            Some(Some(zero)) => zero,
            _ => return None,
        };
        let (rax, rdx) = (var_of(Register::RAX)?, var_of(Register::RDX)?);
        let width = size as u8 * 8;
        let acc = match (size, self.bits) {
            (4, 64) if signed && !zero_high => a64::sx32(Expr::Use(rax, 0)),
            (4, 64) => a64::zx32(Expr::Use(rax, 0)),
            _ => Expr::Use(rax, 0),
        };
        let by = self.operand_as(i, 0, signed);
        let value = |op: &'static str| {
            let e = Expr::Bin(op, Box::new(acc.clone()), Box::new(by.clone()));
            if self.bits == 64 && width == 32 {
                a64::zx32(e)
            } else {
                e
            }
        };
        // remainder first: both read the accumulator, which the quotient replaces
        Some(vec![
            Kind::Assign { def: rdx, ver: 0, expr: value(if signed { "%" } else { "%u" }), width },
            Kind::Assign { def: rax, ver: 0, expr: value(if signed { "/" } else { "/u" }), width },
        ])
    }

    /// An 8- or 16-bit register operation: `build(old, source)` is computed on the whole old register value, the low
    /// bits of the result replace the low bits of the register and the rest stays. `flags`: ZF and SF describe the
    /// narrow result.
    fn narrow(&self, i: &Ins, flags: bool, build: &dyn Fn(Expr, Expr, u32) -> Expr) -> Option<Vec<Kind>> {
        use Expr::{Bin, Const, Use};
        if self.bits != 64 || i.op_kind(0) != OpKind::Register {
            return None;
        }
        let r = i.op_register(0);
        if !matches!(r.size(), 1 | 2)
            || is_high_byte(r)
            || (i.op_count() == 2 && i.op_kind(1) == OpKind::Register && is_high_byte(i.op_register(1)))
            || (i.op_count() == 2 && i.op_kind(1) == OpKind::Memory)
        {
            return None;
        }
        let v = var_of(r)?;
        let bits = r.size() as u32 * 8;
        let mask = (1i64 << bits) - 1;
        let source = if i.op_count() == 2 { self.operand(i, 1) } else { Const(0) };
        let low = Bin("&", Box::new(build(Use(v, 0), source, bits)), Box::new(Const(mask)));
        let keep = Bin("&", Box::new(Use(v, 0)), Box::new(Const(!mask)));
        let mut out = vec![Kind::Assign { def: v, ver: 0, expr: Bin("|", Box::new(keep), Box::new(low)), width: self.bits as u8 }];
        if flags {
            let value = a64::sign_extend(Bin("&", Box::new(Use(v, 0)), Box::new(Const(mask))), bits as u8, 64);
            // (arithmetic may overflow: against all ones, so that only the conditions on ZF and SF are taken from it)
            out.push(Kind::Flags { test: true, a: value, b: Const(-1) });
        }
        Some(out)
    }

    /// An 8- or 16-bit `sub` or `dec` of a register whose flags the code after it reads as a signed comparison: what it
    /// compares, sign-extended.
    fn signed_compare(&self, i: &Ins, after: &[Ins]) -> Option<(Expr, Expr)> {
        use iced_x86::ConditionCode as C;
        if self.bits != 64 || !matches!(i.mnemonic(), Mnemonic::Sub | Mnemonic::Dec) || i.op_kind(0) != OpKind::Register {
            return None;
        }
        if !matches!(i.op_register(0).size(), 1 | 2) {
            return None;
        }
        let reads = after.iter().find(|n| n.condition_code() != C::None || n.rflags_modified() != 0)?;
        let signed = matches!(reads.condition_code(), C::g | C::ge | C::l | C::le);
        signed.then(|| (self.operand_as(i, 0, true), if i.op_count() == 2 { self.operand_as(i, 1, true) } else { Expr::Const(1) }))
    }

    /// The count of a shift or rotate reduced the way the processor does (`modulo` is a power of two).
    fn reduced(&self, i: &Ins, modulo: i64) -> Expr {
        match self.operand(i, 1) {
            Expr::Const(c) => Expr::Const(c & (modulo - 1)),
            e => Expr::Bin("&", Box::new(e), Box::new(Expr::Const(modulo - 1))),
        }
    }

    /// `rol` / `ror` of `x` (already the value of the operand's width, zero-extended) by `k` (reduced).
    fn rotate(left: bool, x: Expr, k: Expr, w: i64) -> Expr {
        use Expr::{Bin, Const};
        let (first, second) = if left { ("<<", ">>") } else { (">>", "<<") };
        let opposite = match &k {
            Const(0) => return x,
            Const(c) => Const(w - c),
            k => Bin("&", Box::new(Bin("-", Box::new(Const(w)), Box::new(k.clone()))), Box::new(Const(w - 1))),
        };
        Bin("|", Box::new(Bin(first, Box::new(x.clone()), Box::new(k))), Box::new(Bin(second, Box::new(x), Box::new(opposite))))
    }

    /// Where the carry flag comes from after `i`, as `(a, b)` with `CF = a <u b` (and the registers they read);
    /// `None` when it is not known.
    fn carry_source(&self, i: &Ins) -> Option<((Expr, Expr), Vec<Var>)> {
        use Expr::{Bin, Const, Use};
        let reads = |a: &Expr, b: &Expr| {
            let mut read = Vec::new();
            a.uses(&mut read);
            b.uses(&mut read);
            read.into_iter().map(|(v, _)| v).collect::<Vec<Var>>()
        };
        match i.mnemonic() {
            Mnemonic::Stc => return Some(((Const(0), Const(1)), Vec::new())),
            Mnemonic::Clc => return Some(((Const(0), Const(0)), Vec::new())),
            // `bt x, n`: the bit moves into the carry flag; `0 <u bit` is that bit
            Mnemonic::Bt
                if self.bits == 64 && i.op_count() == 2 && i.op_kind(0) == OpKind::Register && matches!(i.op_register(0).size(), 4 | 8) =>
            {
                let w = i.op_register(0).size() as i64 * 8;
                let x = self.operand_as(i, 0, false);
                let bit = Bin("&", Box::new(Bin(">>", Box::new(x), Box::new(self.reduced(i, w)))), Box::new(Const(1)));
                let read = reads(&bit, &Const(0));
                return Some(((Const(0), bit), read));
            }
            // `add d, s`: the carry out is `result <u s` (in the width of the operation)
            Mnemonic::Add
                if self.bits == 64
                    && i.op_count() == 2
                    && i.op_kind(0) == OpKind::Register
                    && matches!(i.op_register(0).size(), 4 | 8)
                    && !(i.op_kind(1) == OpKind::Register && i.op_register(1).full_register() == i.op_register(0).full_register())
                    && matches!(
                        i.op_kind(1),
                        OpKind::Register | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32 | OpKind::Immediate32to64
                    ) =>
            {
                let (v, w) = self.full_def(i)?;
                let result = if w == 32 { a64::sx32(Use(v, 0)) } else { Use(v, 0) };
                let src = self.operand_as(i, 1, true);
                let read = reads(&result, &src);
                return Some(((result, src), read));
            }
            _ => {}
        }
        None
    }

    /// `cmovcc` / `setcc` after a `cmp` / `test` whose operands still hold (`flags`).
    fn conditional(&self, i: &Ins, flags: Option<&(Expr, Expr, bool)>) -> Option<Vec<Kind>> {
        let (a, b, test) = flags?.clone();
        let name = format!("{:?}", i.mnemonic());
        let cc = format!("{:?}", i.condition_code()).to_ascii_lowercase();
        if i.condition_code() == iced_x86::ConditionCode::None || !(name.starts_with("Cmov") || name.starts_with("Set")) {
            return None;
        }
        let (v, w) = if name.starts_with("Cmov") { self.full_def(i)? } else { (var_of(i.op_register(0))?, 8) };
        let old = Expr::Use(v, 0);
        let (then, otherwise) = if name.starts_with("Cmov") { (self.operand(i, 1), old.clone()) } else { (Expr::Const(1), Expr::Const(0)) };
        let select = Expr::Select(Box::new(Select { cc, test, a, b, then, otherwise }));
        if name.starts_with("Cmov") {
            let value = if self.bits == 64 && w == 32 { a64::zx32(select) } else { select };
            return Some(vec![Kind::Assign { def: v, ver: 0, expr: value, width: w }]);
        }
        // `setcc r8`: the low byte changes, the rest of the register stays
        if is_high_byte(i.op_register(0)) {
            return None;
        }
        let keep = Expr::Bin("&", Box::new(old), Box::new(Expr::Const(!0xff)));
        Some(vec![Kind::Assign { def: v, ver: 0, expr: Expr::Bin("|", Box::new(keep), Box::new(select)), width: self.bits as u8 }])
    }

    fn lift(
        &self,
        i: &Ins,
        before: &[Ins],
        flags: Option<&(Expr, Expr, bool)>,
        carry: Option<&(Expr, Expr)>,
        info: &mut InstructionInfoFactory,
    ) -> Vec<Kind> {
        use Expr::{Bin, Const, Use};
        let a = i.ip();
        let _ = a;
        let m = i.mnemonic();
        let wide = self.bits == 64;
        // On x86-64 a 32-bit write clears the upper half: the value says so.
        let assign = |def: Var, width: u8, expr: Expr| {
            let expr = if wide && width == 32 && !a64::is_zx32(&expr) { a64::zx32(low_bits_only(expr)) } else { expr };
            Kind::Assign { def, ver: 0, expr, width }
        };
        if let Some(k) = self.division(i, before) {
            return k;
        }
        if let Some(k) = self.conditional(i, flags) {
            return k;
        }
        // `cdqe` sign-extends `eax` into `rax`, `cwde` sign-extends `ax` into `eax`
        if wide && m == Mnemonic::Cdqe {
            return vec![assign(0, 64, a64::sx32(Use(0, 0)))];
        }
        if wide && m == Mnemonic::Cwde {
            return vec![assign(0, 32, a64::sign_extend(Bin("&", Box::new(Use(0, 0)), Box::new(Const(0xffff))), 16, 64))];
        }
        // `cbw` sign-extends `al` into `ax`; the rest of `rax` stays
        if m == Mnemonic::Cbw {
            let low = a64::sign_extend(Bin("&", Box::new(Use(0, 0)), Box::new(Const(0xff))), 8, 64);
            let keep = Bin("&", Box::new(Use(0, 0)), Box::new(Const(!0xffff)));
            return vec![assign(0, self.bits as u8, Bin("|", Box::new(keep), Box::new(Bin("&", Box::new(low), Box::new(Const(0xffff))))))];
        }
        // one-operand `mul` / `imul`: `rdx:rax = rax * source`, the way compilers divide by a constant
        if wide && matches!(m, Mnemonic::Mul | Mnemonic::Imul) && i.op_count() == 1 {
            let size = if i.op_kind(0) == OpKind::Register { i.op_register(0).size() } else { i.memory_size().size() };
            let signed = m == Mnemonic::Imul;
            if size == 8 {
                let (a, b) = (Use(0, 0), self.operand(i, 0));
                let high = Bin(if signed { "mulh" } else { "umulh" }, Box::new(a.clone()), Box::new(b.clone()));
                return vec![assign(2, 64, high), assign(0, 64, Bin("*", Box::new(a), Box::new(b)))];
            }
            if size == 4 {
                let (a, b) = if signed {
                    (a64::sx32(Use(0, 0)), a64::sx32(self.operand(i, 0)))
                } else {
                    (a64::zx32(Use(0, 0)), a64::zx32(self.operand(i, 0)))
                };
                let product = Bin("*", Box::new(a), Box::new(b));
                let shift = if signed { ">>s" } else { ">>" };
                return vec![assign(2, 32, Bin(shift, Box::new(product.clone()), Box::new(Const(32)))), assign(0, 32, product)];
            }
        }
        // `cdq` / `cqo`: the sign of the accumulator fills `edx` / `rdx`
        if wide && matches!(m, Mnemonic::Cdq | Mnemonic::Cqo) {
            let (rax, rdx) = (Use(0, 0), 2);
            let width = if m == Mnemonic::Cdq { 32 } else { 64 };
            let acc = if width == 32 { a64::sx32(rax) } else { rax };
            return vec![assign(rdx, width, Bin(">>s", Box::new(acc), Box::new(Const(i64::from(width) - 1))))];
        }
        // Stack push / pop.
        if m == Mnemonic::Push && i.op_count() == 1 {
            let size = if self.bits == 64 { 8 } else { 4 };
            let val = self.operand(i, 0);
            return vec![
                assign(RSP, self.bits as u8, Bin("-", Box::new(Use(RSP, 0)), Box::new(Const(size)))),
                Kind::Store { size: size as u8, addr: Use(RSP, 0), val },
            ];
        }
        if m == Mnemonic::Pop && i.op_count() == 1 && i.op_kind(0) == OpKind::Register {
            if let Some(v) = var_of(i.op_register(0)) {
                let size = if self.bits == 64 { 8 } else { 4 };
                return vec![
                    assign(v, self.bits as u8, Expr::Load(size as u8, Box::new(Use(RSP, 0)))),
                    assign(RSP, self.bits as u8, Bin("+", Box::new(Use(RSP, 0)), Box::new(Const(size)))),
                ];
            }
        }
        match i.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => {
                let target = match i.op_kind(0) {
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => format!("sub_{:X}", i.near_branch_target()),
                    _ => format!("[{}]", Expr::text_plain(&self.operand(i, 0), Names { isa: Isa::X86, bits: self.bits })),
                };
                let mut args = Vec::new();
                if matches!(i.op_kind(0), OpKind::Register | OpKind::Memory) {
                    args.push(self.operand(i, 0));
                }
                args.extend(self.args.iter().map(|v| Expr::Use(*v, 0)));
                return vec![Kind::Call {
                    target,
                    args,
                    ret: Some((0, 0)),
                    clobbers: self.volatile.iter().filter(|v| **v != 0).map(|v| (*v, 0)).collect(),
                }];
            }
            FlowControl::Return => {
                return vec![Kind::Return { val: Some(Use(0, 0)) }];
            }
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                let cond =
                    (i.flow_control() == FlowControl::ConditionalBranch).then(|| format!("{:?}", i.condition_code()).to_ascii_lowercase());
                let target = matches!(i.op_kind(0), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
                    .then(|| i.near_branch_target());
                let mut uses = Vec::new();
                if i.flow_control() == FlowControl::IndirectBranch {
                    // A jump table's target computation is replaced by `switch (index)`: it is not read.
                    if !self.switch_idx.contains_key(&i.ip()) {
                        uses.push(self.operand(i, 0));
                    }
                    // A jump through a register or table may be a tail call: it passes the arguments on.
                    uses.extend(self.args.iter().chain(std::iter::once(&0)).map(|v| Expr::Use(*v, 0)));
                    if let Some(v) = self.switch_idx.get(&i.ip()) {
                        uses.push(Expr::Use(*v, 0));
                    }
                }
                return vec![Kind::Branch { cond, uses, target }];
            }
            _ => {}
        }
        if matches!(m, Mnemonic::Cmp | Mnemonic::Test) && i.op_count() == 2 {
            // sign-extended values keep both the signed and the unsigned order of the narrower ones
            return vec![Kind::Flags { test: m == Mnemonic::Test, a: self.operand_as(i, 0, true), b: self.operand_as(i, 1, true) }];
        }
        // xor r, r / sub r, r: zero, independent of the old value.
        if matches!(m, Mnemonic::Xor | Mnemonic::Sub)
            && i.op_count() == 2
            && i.op_kind(0) == OpKind::Register
            && i.op_kind(1) == OpKind::Register
            && i.op_register(0) == i.op_register(1)
        {
            if let Some((v, w)) = self.full_def(i) {
                return vec![assign(v, w, Const(0))];
            }
        }
        let bin = |op: &'static str| -> Option<Vec<Kind>> {
            let Some((v, w)) = self.full_def(i) else {
                // `add al, cl` and the like: the low byte (or word) changes and the rest of the register stays
                let r = i.op_register(0);
                let narrow = i.op_kind(0) == OpKind::Register
                    && matches!(r.size(), 1 | 2)
                    && !is_high_byte(r)
                    && (i.op_kind(1) != OpKind::Register || !is_high_byte(i.op_register(1)));
                if !narrow || !matches!(op, "+" | "-" | "&" | "|" | "^") {
                    return None;
                }
                let v = var_of(r)?;
                let bits = r.size() as u32 * 8;
                let mask = (1i64 << bits) - 1;
                let old = Use(v, 0);
                let low = Bin("&", Box::new(Bin(op, Box::new(old.clone()), Box::new(self.operand(i, 1)))), Box::new(Const(mask)));
                let keep = Bin("&", Box::new(old), Box::new(Const(!mask)));
                let result = Bin("|", Box::new(keep), Box::new(low));
                // the flags describe the narrow result: sign-extended, so a zero or negative test reads right
                let narrow_value = a64::sign_extend(Bin("&", Box::new(Use(v, 0)), Box::new(Const(mask))), bits as u8, 64);
                // `add` and `sub` may overflow: see `narrow`
                let with = if matches!(op, "+" | "-") { Const(-1) } else { narrow_value.clone() };
                return Some(vec![assign(v, self.bits as u8, result), Kind::Flags { test: true, a: narrow_value, b: with }]);
            };
            Some(vec![assign(v, w, Bin(op, Box::new(self.operand(i, 0)), Box::new(self.operand(i, 1))))])
        };
        let out = match m {
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsxd | Mnemonic::Movsx if i.op_count() == 2 => {
                if i.op_kind(0) == OpKind::Memory {
                    Some(vec![Kind::Store { size: i.memory_size().size() as u8, addr: self.mem(i), val: self.operand(i, 1) }])
                } else if let Some((v, w)) = self.full_def(i) {
                    let source = match m {
                        Mnemonic::Mov => self.operand(i, 1),
                        _ => {
                            let signed = m != Mnemonic::Movzx;
                            let e = self.operand(i, 1);
                            let size = if i.op_kind(1) == OpKind::Register { i.op_register(1).size() } else { i.memory_size().size() };
                            match (size, signed) {
                                (4, true) => a64::sx32(e),
                                (_, true) => a64::sign_extend(e, size as u8 * 8, 64),
                                (_, false) if i.op_kind(1) == OpKind::Memory => e,
                                (_, false) => Expr::Bin("&", Box::new(e), Box::new(Const((1i64 << (size * 8)) - 1))),
                            }
                        }
                    };
                    Some(vec![assign(v, w, source)])
                } else {
                    // `mov ax, …` / `mov al, …`: the low bits change, the rest of the register stays.
                    let r = i.op_register(0);
                    let low = !is_high_byte(r);
                    let src_ok = i.op_kind(1) != OpKind::Register || !is_high_byte(i.op_register(1));
                    match (var_of(r), low && src_ok && matches!(m, Mnemonic::Mov | Mnemonic::Movsx | Mnemonic::Movzx)) {
                        (Some(v), true) => {
                            let bits = r.size() as u32 * 8;
                            let mask = (1i64 << bits) - 1;
                            let src = match (m, self.operand(i, 1)) {
                                // `movsx dx, dl` / `movzx dx, dl`: the source is widened to the destination, then merged
                                (Mnemonic::Movsx | Mnemonic::Movzx, e) => {
                                    let size =
                                        if i.op_kind(1) == OpKind::Register { i.op_register(1).size() } else { i.memory_size().size() };
                                    let widened = if m == Mnemonic::Movsx {
                                        a64::sign_extend(e, size as u8 * 8, 64)
                                    } else {
                                        Bin("&", Box::new(e), Box::new(Const((1i64 << (size * 8)) - 1)))
                                    };
                                    Bin("&", Box::new(widened), Box::new(Const(mask)))
                                }
                                (_, Expr::Use(sv, n)) => Bin("&", Box::new(Expr::Use(sv, n)), Box::new(Const(mask))),
                                (_, Expr::Const(c)) => Const(c & mask),
                                (_, e) => e,
                            };
                            let keep = Bin("&", Box::new(Use(v, 0)), Box::new(Const(!mask)));
                            Some(vec![assign(v, self.bits as u8, Bin("|", Box::new(keep), Box::new(src)))])
                        }
                        _ => None,
                    }
                }
            }
            Mnemonic::Lea => self.full_def(i).map(|(v, w)| vec![assign(v, w, self.mem(i))]),
            Mnemonic::Add => bin("+"),
            Mnemonic::Sub => bin("-"),
            Mnemonic::And => bin("&"),
            Mnemonic::Or => bin("|"),
            Mnemonic::Xor => bin("^"),
            Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar if i.op_count() == 2 => self
                .full_def(i)
                .map(|(v, w)| {
                    let op = match m {
                        Mnemonic::Shr => ">>",
                        Mnemonic::Sar => ">>s",
                        _ => "<<",
                    };
                    let value = match m {
                        Mnemonic::Shr => self.operand_as(i, 0, false),
                        Mnemonic::Sar => self.operand_as(i, 0, true),
                        _ => self.operand(i, 0),
                    };
                    // the processor uses the low 5 (32-bit) or 6 (64-bit) bits of the count; C leaves a larger one undefined
                    let mask = i64::from(w) - 1;
                    let count = match self.operand(i, 1) {
                        Const(c) => Const(c & mask),
                        e => Bin("&", Box::new(e), Box::new(Const(mask))),
                    };
                    vec![assign(v, w, Bin(op, Box::new(value), Box::new(count)))]
                })
                .or_else(|| {
                    // 8 and 16 bits: the count is reduced modulo 32 whatever the width, so it can exceed it
                    let count = self.reduced(i, 32);
                    self.narrow(i, true, &|old, _, bits| {
                        let mask = Const((1i64 << bits) - 1);
                        match m {
                            Mnemonic::Shr => Bin(">>", Box::new(Bin("&", Box::new(old), Box::new(mask))), Box::new(count.clone())),
                            Mnemonic::Sar => Bin(
                                ">>s",
                                Box::new(a64::sign_extend(Bin("&", Box::new(old), Box::new(mask)), bits as u8, 64)),
                                Box::new(count.clone()),
                            ),
                            _ => Bin("<<", Box::new(old), Box::new(count.clone())),
                        }
                    })
                }),
            Mnemonic::Rol | Mnemonic::Ror if i.op_count() == 2 && wide => {
                let left = m == Mnemonic::Rol;
                if let Some((v, w)) = self.full_def(i) {
                    let k = self.reduced(i, i64::from(w));
                    Some(vec![assign(v, w, Self::rotate(left, self.operand_as(i, 0, false), k, i64::from(w)))])
                } else if i.op_kind(0) == OpKind::Register && matches!(i.op_register(0).size(), 1 | 2) {
                    let bits = i.op_register(0).size() as i64 * 8;
                    let k = self.reduced(i, bits);
                    self.narrow(i, false, &|old, _, b| {
                        let x = Bin("&", Box::new(old), Box::new(Const((1i64 << b) - 1)));
                        Self::rotate(left, x, k.clone(), bits)
                    })
                } else {
                    None
                }
            }
            Mnemonic::Adc | Mnemonic::Sbb if i.op_count() == 2 && wide => carry.and_then(|(a, b)| {
                let op = if m == Mnemonic::Adc { "+" } else { "-" };
                let cf = Expr::Select(Box::new(Select {
                    cc: "b".into(),
                    test: false,
                    a: a.clone(),
                    b: b.clone(),
                    then: Const(1),
                    otherwise: Const(0),
                }));
                let sum = |old: Expr, src: Expr| Bin(op, Box::new(Bin(op, Box::new(old), Box::new(src))), Box::new(cf.clone()));
                // `sbb r, r` is minus the carry, whatever `r` held (as `sub r, r` is zero)
                let same = m == Mnemonic::Sbb
                    && i.op_kind(0) == OpKind::Register
                    && i.op_kind(1) == OpKind::Register
                    && i.op_register(0) == i.op_register(1);
                if let Some((v, w)) = self.full_def(i) {
                    let (old, src) = if same { (Const(0), Const(0)) } else { (self.operand(i, 0), self.operand(i, 1)) };
                    Some(vec![assign(v, w, sum(old, src))])
                } else {
                    self.narrow(i, true, &|old, src, _| sum(old, src))
                }
            }),
            Mnemonic::Bswap if wide && i.op_count() == 1 => self.full_def(i).map(|(v, w)| {
                let x = self.operand_as(i, 0, false);
                let bytes = i64::from(w) / 8;
                let mut out: Option<Expr> = None;
                for k in 0..bytes {
                    let byte = Bin("&", Box::new(Bin(">>", Box::new(x.clone()), Box::new(Const(8 * k)))), Box::new(Const(0xff)));
                    let term = Bin("<<", Box::new(byte), Box::new(Const(8 * (bytes - 1 - k))));
                    out = Some(match out {
                        Some(o) => Bin("|", Box::new(o), Box::new(term)),
                        None => term,
                    });
                }
                vec![assign(v, w, out.unwrap_or(Const(0)))]
            }),
            // `bts` / `btr` / `btc` with an immediate bit number
            Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
                if wide && i.op_count() == 2 && matches!(i.op_kind(1), OpKind::Immediate8) && i.op_kind(0) == OpKind::Register =>
            {
                self.full_def(i).map(|(v, w)| {
                    let bit = 1i64 << (i.immediate(1) as i64 & (i64::from(w) - 1));
                    let x = self.operand(i, 0);
                    let e = match m {
                        Mnemonic::Bts => Bin("|", Box::new(x), Box::new(Const(bit))),
                        Mnemonic::Btr => Bin("&", Box::new(x), Box::new(Const(!bit))),
                        _ => Bin("^", Box::new(x), Box::new(Const(bit))),
                    };
                    vec![assign(v, w, e)]
                })
            }
            // `bt` only sets the carry flag (see `carry_source`)
            Mnemonic::Bt if self.carry_source(i).is_some() => Some(Vec::new()),
            Mnemonic::Stc | Mnemonic::Clc => Some(Vec::new()),
            Mnemonic::Imul if wide && i.op_count() == 2 && i.op_register(0).size() == 2 => {
                self.narrow(i, false, &|old, src, _| Bin("*", Box::new(old), Box::new(src)))
            }
            Mnemonic::Imul if i.op_count() == 2 => bin("*"),
            Mnemonic::Imul if i.op_count() == 3 => {
                self.full_def(i).map(|(v, w)| vec![assign(v, w, Bin("*", Box::new(self.operand(i, 1)), Box::new(self.operand(i, 2))))])
            }
            Mnemonic::Inc => self
                .full_def(i)
                .map(|(v, w)| vec![assign(v, w, Bin("+", Box::new(self.operand(i, 0)), Box::new(Const(1))))])
                .or_else(|| self.narrow(i, true, &|old, _, _| Bin("+", Box::new(old), Box::new(Const(1))))),
            Mnemonic::Dec => self
                .full_def(i)
                .map(|(v, w)| vec![assign(v, w, Bin("-", Box::new(self.operand(i, 0)), Box::new(Const(1))))])
                .or_else(|| self.narrow(i, true, &|old, _, _| Bin("-", Box::new(old), Box::new(Const(1))))),
            Mnemonic::Neg => self
                .full_def(i)
                .map(|(v, w)| vec![assign(v, w, Expr::Un("-", Box::new(self.operand(i, 0))))])
                .or_else(|| self.narrow(i, true, &|old, _, _| Expr::Un("-", Box::new(old)))),
            Mnemonic::Not => self
                .full_def(i)
                .map(|(v, w)| vec![assign(v, w, Expr::Un("~", Box::new(self.operand(i, 0))))])
                .or_else(|| self.narrow(i, false, &|old, _, _| Expr::Un("~", Box::new(old)))),
            Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 => Some(Vec::new()),
            _ => None,
        };
        out.unwrap_or_else(|| vec![self.generic(i, info)])
    }

    /// An instruction that is not modelled: its text, and what it reads and writes, from iced's instruction info.
    fn generic(&self, i: &Ins, info: &mut InstructionInfoFactory) -> Kind {
        let used = info.info(i);
        let mut uses = Vec::new();
        let mut defs = Vec::new();
        for u in used.used_registers() {
            let Some(v) = var_of(u.register()) else { continue };
            match u.access() {
                OpAccess::Read | OpAccess::CondRead => uses.push(Expr::Use(v, 0)),
                OpAccess::Write | OpAccess::CondWrite => {
                    // A partial or conditional write keeps part of the old value: also a read.
                    if u.access() == OpAccess::CondWrite || u.register().size() < 4 {
                        uses.push(Expr::Use(v, 0));
                    }
                    defs.push((v, 0));
                }
                OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                    uses.push(Expr::Use(v, 0));
                    defs.push((v, 0));
                }
                _ => {}
            }
        }
        uses.dedup();
        defs.dedup();
        // The instruction as written; the SSA values it reads are listed after it.
        let mut text = String::new();
        let mut fmt = iced_x86::IntelFormatter::new();
        fmt.options_mut().set_space_after_operand_separator(true);
        fmt.options_mut().set_hex_prefix("0x");
        fmt.options_mut().set_hex_suffix("");
        fmt.options_mut().set_uppercase_hex(false);
        fmt.format(i, &mut text);
        Kind::Other { text, uses, defs }
    }
}

/// Under a 32-bit mask the operands of `+ - * & | ^` and the value of `<<` need no mask of their own: the low half of
/// such a result depends only on the low halves.
fn low_bits_only(e: Expr) -> Expr {
    let strip = |x: Box<Expr>| match *x {
        Expr::Bin("&", inner, m) if *m == Expr::Const(0xffff_ffff) => Box::new(low_bits_only(*inner)),
        other => Box::new(low_bits_only(other)),
    };
    match e {
        // the operand's own mask comes off when nothing but the mask is asked of it
        Expr::Bin("&", inner, m) if *m == Expr::Const(0xffff_ffff) => low_bits_only(*inner),
        Expr::Bin(op @ ("+" | "-" | "*" | "&" | "|" | "^"), a, b) => Expr::Bin(op, strip(a), strip(b)),
        Expr::Bin("<<", a, b) => Expr::Bin("<<", strip(a), b),
        other => other,
    }
}

// ------------------------------------------------------------------------------------------------
// Expressions: walking, printing, evaluating

impl Expr {
    /// The register values the expression reads.
    fn reads(&self) -> Vec<(Var, u32)> {
        let mut v = Vec::new();
        self.uses(&mut v);
        v
    }

    fn uses_mut(&mut self, f: &mut dyn FnMut(&mut Var, &mut u32)) {
        match self {
            Expr::Use(v, n) => f(v, n),
            Expr::Bin(_, a, b) => {
                a.uses_mut(f);
                b.uses_mut(f);
            }
            Expr::Un(_, a) | Expr::Load(_, a) => a.uses_mut(f),
            Expr::Select(s) => {
                for e in [&mut s.a, &mut s.b, &mut s.then, &mut s.otherwise] {
                    e.uses_mut(f);
                }
            }
            Expr::Const(_) | Expr::Opaque(_) => {}
        }
    }

    fn uses(&self, out: &mut Vec<(Var, u32)>) {
        match self {
            Expr::Use(v, n) => out.push((*v, *n)),
            Expr::Bin(_, a, b) => {
                a.uses(out);
                b.uses(out);
            }
            Expr::Un(_, a) | Expr::Load(_, a) => a.uses(out),
            Expr::Select(s) => {
                for e in [&s.a, &s.b, &s.then, &s.otherwise] {
                    e.uses(out);
                }
            }
            Expr::Const(_) | Expr::Opaque(_) => {}
        }
    }

    fn text_plain(e: &Expr, names: Names) -> String {
        Self::text(e, names, &HashMap::new(), false)
    }

    fn text(e: &Expr, names: Names, sub: &HashMap<(Var, u32), String>, top: bool) -> String {
        let name = |v: Var| names.get(v);
        match e {
            Expr::Const(c) => hex(*c),
            Expr::Use(v, n) => sub.get(&(*v, *n)).cloned().unwrap_or_else(|| {
                if *n == 0 && sub.is_empty() {
                    name(*v).to_string()
                } else {
                    format!("{}_{n}", name(*v))
                }
            }),
            Expr::Bin(op, a, b) => {
                let s = format!("{} {} {}", Self::text(a, names, sub, false), op.trim_end_matches('s'), Self::text(b, names, sub, false));
                if top {
                    s
                } else {
                    format!("({s})")
                }
            }
            Expr::Un(op, a) if op.starts_with("__") => format!("{op}({})", Self::text(a, names, sub, true)),
            Expr::Un(op, a) => format!("{op}{}", Self::text(a, names, sub, false)),
            Expr::Load(size, a) => format!("*(u{} *){}", *size as u32 * 8, Self::text(a, names, sub, false)),
            Expr::Select(s) => format!(
                "{}({}, {}) ? {} : {}",
                s.cc,
                Self::text(&s.a, names, sub, false),
                Self::text(&s.b, names, sub, false),
                Self::text(&s.then, names, sub, false),
                Self::text(&s.otherwise, names, sub, false)
            ),
            Expr::Opaque(s) => s.clone(),
        }
    }

    /// The value of a constant expression. With `bits == 32` every step is done on 32-bit values (kept as
    /// sign-extended `i64`, so `(x << 24) >> 24` sign-extends a byte); otherwise on 64-bit ones.
    fn eval(&self, consts: &HashMap<(Var, u32), i64>, bits: u32) -> Option<i64> {
        let w = |v: i64| if bits == 32 { v as i32 as i64 } else { v };
        Some(match self {
            Expr::Const(c) => w(*c),
            Expr::Use(v, n) => w(*consts.get(&(*v, *n))?),
            Expr::Bin(op, a, b) => {
                let (x, y) = (a.eval(consts, bits)?, b.eval(consts, bits)?);
                match *op {
                    "+" => w(x.wrapping_add(y)),
                    "-" => w(x.wrapping_sub(y)),
                    "*" => w(x.wrapping_mul(y)),
                    "&" => x & y,
                    "|" => x | y,
                    "^" => x ^ y,
                    "<<" if bits == 32 => w(if (0..32).contains(&y) { ((x as u32) << y) as i64 } else { 0 }),
                    ">>" if bits == 32 => w(if (0..32).contains(&y) { ((x as u32) >> y) as i64 } else { 0 }),
                    ">>s" if bits == 32 => (x as i32 >> y.clamp(0, 31)) as i64,
                    "<<" => x.wrapping_shl((y & 63) as u32),
                    ">>" => ((x as u64).wrapping_shr((y & 63) as u32)) as i64,
                    ">>s" => x.wrapping_shr((y & 63) as u32),
                    _ => return None,
                }
            }
            // The width casts of 32-bit forms on a 64-bit CPU: zero- and sign-extension of the low 32 bits.
            Expr::Un("(unsigned)", a) => a.eval(consts, bits)? & 0xffff_ffff,
            Expr::Un("(int)", a) => i64::from(a.eval(consts, bits)? as i32),
            Expr::Un("-", a) => w(a.eval(consts, bits)?.wrapping_neg()),
            Expr::Un("~", a) => w(!a.eval(consts, bits)?),
            _ => return None,
        })
    }
}

/// Copy aliases: an SSA value → the value it copies.
type Copies = HashMap<(Var, u32), (Var, u32)>;
/// Follows a copy chain to its source.
type Resolve = dyn Fn((Var, u32), &Copies) -> (Var, u32);

/// Replaces uses of known constants with literals and uses of copies with their source.
fn propagate(e: &mut Expr, consts: &HashMap<(Var, u32), i64>, copies: &HashMap<(Var, u32), (Var, u32)>, resolve: &Resolve) {
    match e {
        Expr::Use(v, n) => {
            if let Some(c) = consts.get(&(*v, *n)) {
                *e = Expr::Const(*c);
            } else {
                let (rv, rn) = resolve((*v, *n), copies);
                match consts.get(&(rv, rn)) {
                    Some(c) => *e = Expr::Const(*c),
                    None => *e = Expr::Use(rv, rn),
                }
            }
        }
        Expr::Bin(_, a, b) => {
            propagate(a, consts, copies, resolve);
            propagate(b, consts, copies, resolve);
        }
        Expr::Un(_, a) | Expr::Load(_, a) => propagate(a, consts, copies, resolve),
        Expr::Select(s) => {
            for e in [&mut s.a, &mut s.b, &mut s.then, &mut s.otherwise] {
                propagate(e, consts, copies, resolve);
            }
        }
        Expr::Const(_) | Expr::Opaque(_) => {}
    }
}

fn hex(c: i64) -> String {
    if (-9..=9).contains(&c) {
        c.to_string()
    } else if c < 0 {
        format!("-{:#x}", c.unsigned_abs())
    } else {
        format!("{c:#x}")
    }
}

fn mask(v: i64, width: u8) -> i64 {
    match width {
        32 => v as u32 as i64,
        16 => v as u16 as i64,
        8 => v as u8 as i64,
        _ => v,
    }
}

impl Kind {
    fn exprs_mut(&mut self, f: &mut dyn FnMut(&mut Expr)) {
        match self {
            Kind::Assign { expr, .. } => f(expr),
            Kind::Store { addr, val, .. } => {
                f(addr);
                f(val);
            }
            Kind::Call { args, .. } => args.iter_mut().for_each(f),
            Kind::Branch { uses, .. } | Kind::Other { uses, .. } => uses.iter_mut().for_each(f),
            Kind::Flags { a, b, .. } => {
                f(a);
                f(b);
            }
            Kind::Return { val } => {
                if let Some(v) = val {
                    f(v)
                }
            }
        }
    }

    fn defs_mut(&mut self, f: &mut dyn FnMut(&mut Var, &mut u32)) {
        match self {
            Kind::Assign { def, ver, .. } => f(def, ver),
            Kind::Call { ret, clobbers, .. } => {
                if let Some((v, n)) = ret {
                    f(v, n);
                }
                for (v, n) in clobbers {
                    f(v, n);
                }
            }
            Kind::Other { defs, .. } => defs.iter_mut().for_each(|(v, n)| f(v, n)),
            _ => {}
        }
    }

    fn uses(&self) -> Vec<(Var, u32)> {
        let mut out = Vec::new();
        let mut me = self.clone();
        me.exprs_mut(&mut |e| e.uses(&mut out));
        out
    }
}

/// 32-bit calls: when the caller does not pop the pushed arguments itself (`add esp, 4·n` right
/// after the call, cdecl), the callee did (stdcall, the Windows API). Model that as a stack-pointer
/// update after the call, so stack slots keep their names past it.
fn stdcall_cleanup(stmts: &mut Vec<Stmt>) {
    let mut pushes = 0i64;
    let mut i = 0;
    while i < stmts.len() {
        if stmts[i].push {
            pushes += 1;
        } else if matches!(stmts[i].kind, Kind::Call { .. }) {
            let caller_cleans = matches!(stmts.get(i + 1).map(|s| &s.kind), Some(Kind::Assign { def: RSP, expr: Expr::Bin("+", a, b), .. })
                if matches!(&**a, Expr::Use(RSP, _)) && matches!(&**b, Expr::Const(k) if *k == 4 * pushes));
            if pushes > 0 && !caller_cleans {
                let address = stmts[i].address;
                let kind = Kind::Assign {
                    def: RSP,
                    ver: 0,
                    expr: Expr::Bin("+", Box::new(Expr::Use(RSP, 0)), Box::new(Expr::Const(4 * pushes))),
                    width: 32,
                };
                stmts.insert(i + 1, Stmt { address, kind, dead: false, flags: false, push: false });
                i += 1;
            }
            pushes = 0;
        }
        i += 1;
    }
}

// ------------------------------------------------------------------------------------------------
// Construction

/// Builds the SSA form of a function from its decoded blocks (`start → (instructions, edges)`).
/// `volatile` lists the registers a call clobbers.
pub(crate) fn build(
    entry: u64,
    blocks: &BTreeMap<u64, (Vec<Ins>, Vec<Edge>)>,
    bits: u32,
    volatile: &[Register],
    args: &[Register],
) -> SsaFunction {
    build_switches(entry, blocks, bits, volatile, args, &HashMap::new())
}

/// [`build`], with the index register of each jump-table jump (by the jump's address).
pub(crate) fn build_switches(
    entry: u64,
    blocks: &BTreeMap<u64, (Vec<Ins>, Vec<Edge>)>,
    bits: u32,
    volatile: &[Register],
    args: &[Register],
    switch_index: &HashMap<u64, Register>,
) -> SsaFunction {
    let lifter = Lifter {
        bits,
        volatile: volatile.iter().filter_map(|r| var_of(*r)).collect(),
        args: args.iter().filter_map(|r| var_of(*r)).collect(),
        switch_idx: switch_index.iter().filter_map(|(a, r)| var_of(*r).map(|v| (*a, v))).collect(),
    };
    let mut info = InstructionInfoFactory::new();
    let mut lifted: BTreeMap<u64, (Vec<Stmt>, Vec<Edge>)> = BTreeMap::new();
    for (s, (insns, succs)) in blocks {
        let mut stmts: Vec<Stmt> = Vec::new();
        // `div` / `idiv` read how the instruction before them prepared the high half
        let mut before: Vec<Ins> = Vec::new();
        let mut compare: Option<((Expr, Expr, bool), Vec<Var>)> = None;
        // where the carry flag comes from (`CF = a <u b`) while the registers it reads are unchanged
        let mut carry: Option<((Expr, Expr), Vec<Var>)> = None;
        for (at, i) in insns.iter().enumerate() {
            let first = stmts.len();
            // a rotate changes CF and OF only: ZF and SF still describe the instruction before it
            let after = &insns[at + 1..];
            let sets_flags = i.rflags_modified() != 0 && (!matches!(i.mnemonic(), Mnemonic::Rol | Mnemonic::Ror) || only_carry_read(after));
            let is_push = i.mnemonic() == Mnemonic::Push;
            let carry_in = carry.as_ref().map(|c| c.0.clone());
            let mut lifted_now = lifter.lift(i, &before, compare.as_ref().map(|c| &c.0), carry_in.as_ref(), &mut info);
            // `bt x, n; jb`, `stc`: they compute nothing but the carry flag, and what reads it must not find an older compare
            if lifted_now.is_empty() && sets_flags {
                lifted_now.push(match lifter.carry_source(i) {
                    Some(((a, b), _)) if only_carry_read(after) => Kind::Flags { test: false, a, b },
                    _ => lifter.generic(i, &mut info),
                });
            }
            // keep the operands of a compare in hidden variables when a register it read is changed before the flags
            // are used
            if let (Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Bt, Some(Kind::Flags { test, a, b })) = (i.mnemonic(), lifted_now.last()) {
                let mut read = Vec::new();
                a.uses(&mut read);
                b.uses(&mut read);
                let vars: Vec<Var> = read.into_iter().map(|(v, _)| v).collect();
                if needs_shadow(&insns[at + 1..], &vars) {
                    let (test, a, b) = (*test, a.clone(), b.clone());
                    lifted_now = vec![
                        Kind::Assign { def: SHADOW_A, ver: 0, expr: a, width: 64 },
                        Kind::Assign { def: SHADOW_B, ver: 0, expr: b, width: 64 },
                        Kind::Flags { test, a: Expr::Use(SHADOW_A, 0), b: Expr::Use(SHADOW_B, 0) },
                    ];
                }
            }
            // `dec dl; setg al` asks whether the old `dl` was greater than 1: the compare is of the old value
            let compared = lifter.signed_compare(i, &insns[at + 1..]);
            if let (Some((a, b)), Some(Kind::Flags { .. })) = (compared, lifted_now.last()) {
                lifted_now.pop();
                lifted_now.splice(
                    0..0,
                    [
                        Kind::Assign { def: SHADOW_A, ver: 0, expr: a, width: 64 },
                        Kind::Assign { def: SHADOW_B, ver: 0, expr: b, width: 64 },
                    ],
                );
                lifted_now.push(Kind::Flags { test: false, a: Expr::Use(SHADOW_A, 0), b: Expr::Use(SHADOW_B, 0) });
            }
            // the carry flag after this instruction
            if let Some(source) = lifter.carry_source(i) {
                carry = Some(source);
            } else if let (Mnemonic::Cmp | Mnemonic::Test, Some(Kind::Flags { test, a, b })) = (i.mnemonic(), lifted_now.last()) {
                // `cmp a, b`: CF = a <u b; `test` clears it
                let mut read = Vec::new();
                a.uses(&mut read);
                b.uses(&mut read);
                carry = Some(if *test {
                    ((Expr::Const(0), Expr::Const(0)), Vec::new())
                } else {
                    ((a.clone(), b.clone()), read.into_iter().map(|(v, _)| v).collect())
                });
            } else if i.rflags_modified() & iced_x86::RflagsBits::CF != 0 {
                carry = None;
            } else if let Some((_, vars)) = &carry {
                let writes = lifted_now.iter().any(|k| match k {
                    Kind::Assign { def, .. } => vars.contains(def),
                    Kind::Store { .. } | Kind::Call { .. } | Kind::Other { .. } => true,
                    _ => false,
                });
                if writes {
                    carry = None;
                }
            }
            // A later `cmov` / `setcc` may read this compare's operands as they are now, unless a register they
            // read changes first (a `mov` does not touch the flags but can change what the compare saw).
            if let Some(Kind::Flags { test, a, b }) = lifted_now.last() {
                let mut read = Vec::new();
                a.uses(&mut read);
                b.uses(&mut read);
                compare = Some(((a.clone(), b.clone(), *test), read.into_iter().map(|(v, _)| v).collect::<Vec<Var>>()));
            } else if i.rflags_modified() != 0 {
                compare = None;
            } else if let Some((_, vars)) = &compare {
                let writes = lifted_now.iter().any(|k| match k {
                    Kind::Assign { def, .. } => vars.contains(def),
                    Kind::Store { .. } => true,
                    Kind::Call { .. } | Kind::Other { .. } => true,
                    _ => false,
                });
                if writes {
                    compare = None;
                }
            }
            for k in lifted_now {
                stmts.push(Stmt { address: i.ip(), kind: k, dead: false, flags: false, push: false });
            }
            before.push(*i);
            let grew = stmts.len() > first;
            if let Some(last) = stmts.last_mut().filter(|_| grew) {
                last.flags = sets_flags;
                last.push = is_push && matches!(last.kind, Kind::Store { .. });
            }
        }
        if bits == 32 {
            stdcall_cleanup(&mut stmts);
        }
        lifted.insert(*s, (stmts, succs.clone()));
    }
    build_lifted(entry, lifted, bits, Isa::X86, &lifter.args)
}

/// Builds the SSA form from blocks already lifted to statements (any ISA). `args` are the
/// argument registers, which a jump out of the function (a tail call) passes on.
fn build_lifted(entry: u64, mut blocks: BTreeMap<u64, (Vec<Stmt>, Vec<Edge>)>, bits: u32, isa: Isa, args: &[Var]) -> SsaFunction {
    let inside: HashSet<u64> = blocks.keys().copied().collect();
    for (stmts, _) in blocks.values_mut() {
        for s in stmts.iter_mut() {
            // A direct jump out of the function is a tail call: it reads the arguments and the return register.
            if let Kind::Branch { target: Some(t), uses, .. } = &mut s.kind {
                if !inside.contains(t) {
                    uses.extend(args.iter().chain(std::iter::once(&0)).map(|v| Expr::Use(*v, 0)));
                }
            }
        }
    }
    let starts: Vec<u64> = blocks.keys().copied().collect();
    let index: HashMap<u64, usize> = starts.iter().enumerate().map(|(i, s)| (*s, i)).collect();
    let mut bl: Vec<Block> = starts
        .iter()
        .map(|s| {
            let (stmts, succs) = blocks.remove(s).unwrap_or_default();
            use crate::model::EdgeKind as K;
            let taken = succs.iter().find(|e| matches!(e.kind, K::True | K::Uncond)).map(|e| e.to);
            let fall = succs.iter().find(|e| matches!(e.kind, K::False | K::Fall)).map(|e| e.to);
            Block {
                start: *s,
                succs: succs.iter().map(|e| e.to).filter(|t| index.contains_key(t)).collect(),
                stmts,
                taken,
                fall,
                ..Default::default()
            }
        })
        .collect();
    for i in 0..bl.len() {
        for s in bl[i].succs.clone() {
            let j = index[&s];
            let st = bl[i].start;
            if !bl[j].preds.contains(&st) {
                bl[j].preds.push(st);
            }
        }
    }
    let n = bl.len();
    let Some(&e) = index.get(&entry) else {
        return SsaFunction {
            blocks: bl,
            bits,
            isa,
            consts: HashMap::new(),
            unused: HashSet::new(),
            unused_defs: HashSet::new(),
            copies: HashMap::new(),
            stats: SsaStats::default(),
        };
    };

    // Reverse postorder from the entry; unreachable blocks keep no dominator.
    let mut order = Vec::new();
    let mut seen = vec![false; n];
    let mut stack = vec![(e, 0usize)];
    seen[e] = true;
    while let Some((b, k)) = stack.pop() {
        let succs: Vec<usize> = bl[b].succs.iter().map(|s| index[s]).collect();
        if k < succs.len() {
            stack.push((b, k + 1));
            let s = succs[k];
            if !seen[s] {
                seen[s] = true;
                stack.push((s, 0));
            }
        } else {
            order.push(b);
        }
    }
    order.reverse();
    let rpo: HashMap<usize, usize> = order.iter().enumerate().map(|(i, b)| (*b, i)).collect();
    let preds: Vec<Vec<usize>> = bl.iter().map(|b| b.preds.iter().map(|p| index[p]).filter(|p| rpo.contains_key(p)).collect()).collect();

    // Immediate dominators (Cooper, Harvey, Kennedy: "A Simple, Fast Dominance Algorithm").
    let mut idom: Vec<Option<usize>> = vec![None; n];
    idom[e] = Some(e);
    let mut changed = true;
    while changed {
        changed = false;
        for &b in order.iter().skip(1) {
            let mut new: Option<usize> = None;
            for &p in &preds[b] {
                if idom[p].is_none() {
                    continue;
                }
                new = Some(match new {
                    None => p,
                    Some(mut x) => {
                        let mut y = p;
                        while x != y {
                            while rpo[&x] > rpo[&y] {
                                x = idom[x].unwrap();
                            }
                            while rpo[&y] > rpo[&x] {
                                y = idom[y].unwrap();
                            }
                        }
                        x
                    }
                });
            }
            if new.is_some() && idom[b] != new {
                idom[b] = new;
                changed = true;
            }
        }
    }
    // Dominance frontiers.
    let mut df: Vec<HashSet<usize>> = vec![HashSet::new(); n];
    for b in 0..n {
        if preds[b].len() >= 2 && idom[b].is_some() {
            for &p in &preds[b] {
                let mut r = p;
                while Some(r) != idom[b] {
                    df[r].insert(b);
                    match idom[r] {
                        Some(x) if x != r => r = x,
                        _ => break,
                    }
                }
            }
        }
    }
    // Phi placement at the iterated dominance frontier of each register's definition blocks.
    let mut def_blocks: HashMap<Var, HashSet<usize>> = HashMap::new();
    for (bi, b) in bl.iter_mut().enumerate() {
        for s in b.stmts.iter_mut() {
            s.kind.defs_mut(&mut |v, _| {
                def_blocks.entry(*v).or_default().insert(bi);
            });
        }
    }
    for (v, defs) in &def_blocks {
        let mut has: HashSet<usize> = HashSet::new();
        let mut work: Vec<usize> = defs.iter().copied().collect();
        while let Some(x) = work.pop() {
            for &y in &df[x] {
                if has.insert(y) {
                    let args = preds[y].iter().map(|p| (bl[*p].start, 0)).collect();
                    bl[y].phis.push(Phi { var: *v, ver: 0, args, dead: false });
                    if !defs.contains(&y) {
                        work.push(y);
                    }
                }
            }
        }
    }
    for b in &mut bl {
        b.phis.sort_by_key(|p| p.var);
    }
    // Renaming along the dominator tree.
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &b in &order {
        if let Some(d) = idom[b] {
            if d != b {
                children[d].push(b);
            }
        }
    }
    let mut counter = [0u32; VARS];
    let mut stacks: Vec<Vec<u32>> = vec![vec![0]; VARS]; // version 0 = value on entry
    rename(e, &mut bl, &children, &index, &mut counter, &mut stacks);

    let mut f = SsaFunction {
        blocks: bl,
        bits,
        isa,
        consts: HashMap::new(),
        unused: HashSet::new(),
        unused_defs: HashSet::new(),
        copies: HashMap::new(),
        stats: SsaStats::default(),
    };
    f.blocks.retain(|b| b.start == entry || !b.preds.is_empty() || !b.stmts.is_empty());
    f.optimize();
    f
}

fn rename(
    b: usize,
    bl: &mut [Block],
    children: &[Vec<usize>],
    index: &HashMap<u64, usize>,
    counter: &mut [u32; VARS],
    stacks: &mut Vec<Vec<u32>>,
) {
    let mut pushed: Vec<Var> = Vec::new();
    let fresh = |v: Var, counter: &mut [u32; VARS], stacks: &mut Vec<Vec<u32>>, pushed: &mut Vec<Var>| -> u32 {
        counter[v as usize] += 1;
        let n = counter[v as usize];
        stacks[v as usize].push(n);
        pushed.push(v);
        n
    };
    for p in bl[b].phis.iter_mut() {
        p.ver = fresh(p.var, counter, stacks, &mut pushed);
    }
    for s in bl[b].stmts.iter_mut() {
        s.kind.exprs_mut(&mut |e| {
            e.uses_mut(&mut |v, n| *n = *stacks[*v as usize].last().unwrap());
        });
        let mut defs: Vec<Var> = Vec::new();
        s.kind.defs_mut(&mut |v, _| defs.push(*v));
        let mut vers: Vec<u32> = defs.iter().map(|v| fresh(*v, counter, stacks, &mut pushed)).collect();
        vers.reverse();
        s.kind.defs_mut(&mut |_, n| *n = vers.pop().unwrap());
    }
    let me = bl[b].start;
    for s in bl[b].succs.clone() {
        let j = index[&s];
        for p in bl[j].phis.iter_mut() {
            for (pred, ver) in p.args.iter_mut() {
                if *pred == me {
                    *ver = *stacks[p.var as usize].last().unwrap();
                }
            }
        }
    }
    for &c in &children[b] {
        rename(c, bl, children, index, counter, stacks);
    }
    for v in pushed {
        stacks[v as usize].pop();
    }
}

// ------------------------------------------------------------------------------------------------
// Passes and output

impl SsaFunction {
    fn optimize(&mut self) {
        // Constants and copies, to a fixpoint (phi of agreeing inputs included).
        let mut changed = true;
        while changed {
            changed = false;
            for b in &self.blocks {
                for p in &b.phis {
                    if self.consts.contains_key(&(p.var, p.ver)) {
                        continue;
                    }
                    let vals: Vec<Option<i64>> = p.args.iter().map(|(_, n)| self.consts.get(&(p.var, *n)).copied()).collect();
                    if let Some(Some(first)) = vals.first() {
                        if vals.iter().all(|v| *v == Some(*first)) {
                            self.consts.insert((p.var, p.ver), *first);
                            changed = true;
                        }
                    }
                }
                for s in &b.stmts {
                    if let Kind::Assign { def, ver, expr, width } = &s.kind {
                        if self.consts.contains_key(&(*def, *ver)) {
                            continue;
                        }
                        if let Some(v) = expr.eval(&self.consts, self.bits) {
                            self.consts.insert((*def, *ver), mask(v, *width));
                            changed = true;
                        }
                    }
                }
            }
        }
        // Values a phi joins share one C variable (a loop counter, a merged result). Copying from such a value
        // is only safe when the copy is itself in that variable: `mov r2, r0` (r2 uses `a1`) followed by an
        // assignment to the same variable (`a1 = ...`) would read the new value where the old one was meant.
        let mut classes: HashMap<(Var, u32), (Var, u32)> = HashMap::new();
        fn root(m: &HashMap<(Var, u32), (Var, u32)>, k: (Var, u32)) -> (Var, u32) {
            let mut r = k;
            while let Some(n) = m.get(&r).copied().filter(|n| *n != r) {
                r = n;
            }
            r
        }
        // Phis nothing reads (the construction places them for every register) join nothing.
        self.mark_dead();
        for b in &self.blocks {
            for p in b.phis.iter().filter(|p| !p.dead) {
                for (_, n) in &p.args {
                    let (a, c) = (root(&classes, (p.var, p.ver)), root(&classes, (p.var, *n)));
                    if a != c {
                        classes.insert(a, c);
                    }
                }
            }
        }
        let mut size: HashMap<(Var, u32), usize> = HashMap::new();
        let members: Vec<(Var, u32)> = classes.keys().copied().chain(classes.values().copied()).collect();
        for k in members {
            let r = root(&classes, k);
            size.entry(r).or_default();
        }
        let all: Vec<(Var, u32)> = classes.keys().copied().chain(classes.values().copied()).collect::<HashSet<_>>().into_iter().collect();
        for k in all {
            let r = root(&classes, k);
            *size.entry(r).or_default() += 1;
        }
        // Where each value is read: the block and the last statement there, or `None` when that is more than one block.
        let mut reads: HashMap<(Var, u32), Option<(usize, usize)>> = HashMap::new();
        for (i, b) in self.blocks.iter().enumerate() {
            for (j, s) in b.stmts.iter().enumerate().filter(|(_, s)| !s.dead) {
                for k in s.kind.uses() {
                    reads.entry(k).and_modify(|at| *at = at.filter(|(b, _)| *b == i).map(|_| (i, j))).or_insert(Some((i, j)));
                }
            }
            for p in b.phis.iter().filter(|p| !p.dead) {
                reads.extend(p.args.iter().map(|(_, n)| ((p.var, *n), None)));
            }
        }
        for (i, b) in self.blocks.iter().enumerate() {
            for (j, s) in b.stmts.iter().enumerate() {
                if let Kind::Assign { def, ver, expr: Expr::Use(v, n), width } = &s.kind {
                    if *width as u32 == self.bits || (*width == 64 && self.bits == 64) {
                        let src = root(&classes, (*v, *n));
                        let shared = size.get(&src).copied().unwrap_or(1) > 1;
                        // (or when every read comes before the variable changes: the operands of a compare)
                        let before_change = || {
                            let Some(Some((_, last))) = reads.get(&(*def, *ver)).filter(|r| r.is_some_and(|r| r.0 == i)) else {
                                return false;
                            };
                            b.stmts[j + 1..*last].iter().filter(|t| !t.dead).all(|t| {
                                let mut same = false;
                                t.kind.clone().defs_mut(&mut |v, n| same |= root(&classes, (*v, *n)) == src);
                                // (a copy of the copy may be read later still)
                                let copied = matches!(&t.kind, Kind::Assign { expr: Expr::Use(v, n), .. } if (*v, *n) == (*def, *ver));
                                !same && !copied
                            }) && !matches!(&b.stmts[*last].kind, Kind::Assign { expr: Expr::Use(..), .. })
                        };
                        if !shared || root(&classes, (*def, *ver)) == src || before_change() {
                            self.copies.insert((*def, *ver), (*v, *n));
                        }
                    }
                }
            }
        }
        // Liveness for the C view is decided on the IR as lifted: a value folded into its uses
        // below (a constant argument, a copy) is still needed by code that was not folded.
        self.mark_dead();
        self.unused = self.blocks.iter().flat_map(|b| b.stmts.iter().filter(|s| s.dead).map(|s| s.address)).collect();
        self.unused_defs = self
            .blocks
            .iter()
            .flat_map(|b| b.stmts.iter().filter(|s| s.dead))
            .filter_map(|s| if let Kind::Assign { def, .. } = &s.kind { Some((s.address, *def)) } else { None })
            .collect();
        for b in &mut self.blocks {
            b.phis.iter_mut().for_each(|p| p.dead = false);
            b.stmts.iter_mut().for_each(|s| s.dead = false);
        }
        // Propagate into the statements: known constants become literals, copies their source.
        let resolve = |k: (Var, u32), copies: &HashMap<(Var, u32), (Var, u32)>| {
            let mut t = k;
            let mut guard = 0;
            while let (Some(n), true) = (copies.get(&t), guard < 64) {
                t = *n;
                guard += 1;
            }
            t
        };
        let (consts, copies) = (&self.consts, &self.copies);
        for b in &mut self.blocks {
            for s in &mut b.stmts {
                s.kind.exprs_mut(&mut |e| propagate(e, consts, copies, &resolve));
            }
        }
        if self.isa != Isa::X86 {
            let class = |k: (Var, u32)| {
                let r = root(&classes, k);
                (size.get(&r).copied().unwrap_or(1) > 1).then_some(r)
            };
            join::conditions(&mut self.blocks, &class, self.bits);
        }
        self.mark_dead();
        let mut st = SsaStats { blocks: self.blocks.len(), ..Default::default() };
        for b in &self.blocks {
            st.phis += b.phis.iter().filter(|p| !p.dead).count();
            st.values += b.phis.len();
            for s in &b.stmts {
                let mut c = s.kind.clone();
                c.defs_mut(&mut |_, _| st.values += 1);
                st.dead += usize::from(s.dead);
            }
        }
        st.constants = self.consts.len();
        st.copies = self.copies.len();
        self.stats = st;
    }

    /// Which argument registers (`args`, in convention order) the function reads itself, and which it hands to its
    /// callees unchanged in the same position.
    pub(crate) fn argument_reads(&self, args: &[Var]) -> ArgumentReads {
        let at = |v: Var| args.iter().position(|a| *a == v);
        let mut out = ArgumentReads::default();
        let mut needed: HashSet<(Var, u32)> = HashSet::new();
        for s in self.blocks.iter().flat_map(|b| &b.stmts).filter(|s| !s.dead) {
            let (callee, list) = match &s.kind {
                Kind::Call { target, args: a, .. } if target.starts_with('[') => {
                    needed.extend(a.first().map(Expr::reads).unwrap_or_default());
                    (None, a.get(1..).unwrap_or_default())
                }
                Kind::Call { target, args: a, .. } => (u64::from_str_radix(target.trim_start_matches("sub_"), 16).ok(), a.as_slice()),
                Kind::Branch { cond: None, uses, target: Some(t) } => (Some(*t), uses.as_slice()),
                // A jump through a pointer names every argument register, in case it is a tail call.
                Kind::Branch { cond: None, uses, target: None } => {
                    needed.extend(uses.iter().flat_map(Expr::reads).filter(|k| k.1 != 0 || at(k.0).is_none()));
                    continue;
                }
                k => {
                    needed.extend(k.uses());
                    continue;
                }
            };
            let mut passed = Vec::new();
            for (k, e) in list.iter().enumerate() {
                match e {
                    Expr::Use(v, 0) if at(*v) == Some(k) => passed.push(k),
                    // What the function computed itself, or a leftover of the calling convention.
                    Expr::Use(v, _) if at(*v) == Some(k) => {}
                    _ => needed.extend(e.reads()),
                }
            }
            if let (Some(c), false) = (callee, passed.is_empty()) {
                out.passed.push((c, passed));
            }
        }
        // An entry value may reach its reader through merges.
        let mut grew = true;
        while grew {
            grew = false;
            for p in self.blocks.iter().flat_map(|b| &b.phis).filter(|p| p.var != RSP && !p.dead) {
                if needed.contains(&(p.var, p.ver)) {
                    for (_, n) in &p.args {
                        grew |= needed.insert((p.var, *n));
                    }
                }
            }
        }
        let (returned, through_pointer) = self.returned_calls();
        out.returns = through_pointer || c::returns_a_written_value(self);
        out.returned = returned;
        out.direct = needed.iter().filter(|k| k.1 == 0).filter_map(|k| at(k.0)).map(|k| k + 1).max().unwrap_or(0);
        out
    }

    /// The functions whose result this one returns as its own, and whether it returns the result of a call through a
    /// pointer.
    pub(crate) fn returned_calls(&self) -> (Vec<u64>, bool) {
        let mut wanted: HashSet<u32> = HashSet::new();
        for s in self.blocks.iter().flat_map(|b| &b.stmts) {
            if let Kind::Return { val: Some(Expr::Use(0, n)) } = &s.kind {
                wanted.insert(*n);
            }
        }
        let mut grew = true;
        while grew {
            grew = false;
            for p in self.blocks.iter().flat_map(|b| &b.phis).filter(|p| p.var == 0 && !p.dead) {
                if wanted.contains(&p.ver) {
                    for (_, n) in &p.args {
                        grew |= wanted.insert(*n);
                    }
                }
            }
        }
        let (mut direct, mut pointer) = (Vec::new(), false);
        for s in self.blocks.iter().flat_map(|b| &b.stmts) {
            match &s.kind {
                Kind::Call { target, ret: Some((0, n)), .. } if wanted.contains(n) => {
                    match u64::from_str_radix(target.trim_start_matches("sub_"), 16) {
                        Ok(a) => direct.push(a),
                        Err(_) => pointer = true,
                    }
                }
                Kind::Branch { cond: None, target: Some(t), .. } if !self.blocks.iter().any(|b| b.start == *t) => direct.push(*t),
                _ => {}
            }
        }
        (direct, pointer)
    }

    /// Dead code: pure definitions without uses, iterated (a dead use frees its inputs).
    ///
    /// A worklist over use counts, so a chain of n copies costs O(n): removing one unused
    /// definition per pass over the function took quadratic time, and a 64 KiB run of zeros in
    /// a Thumb image (32 768 `movs r0, r0`) needed minutes.
    fn mark_dead(&mut self) {
        #[derive(Clone, Copy)]
        enum Item {
            Phi(usize, usize),
            Stmt(usize, usize),
        }
        // Use counts over the live code, and the definitions that may die (pure, not rsp, not a load).
        let mut count: HashMap<(Var, u32), usize> = HashMap::new();
        let mut defined_by: HashMap<(Var, u32), Vec<Item>> = HashMap::new();
        let mut uses_of: Vec<Vec<(Var, u32)>> = Vec::new();
        let mut stmt_uses: HashMap<(usize, usize), usize> = HashMap::new();
        for (bi, b) in self.blocks.iter().enumerate() {
            for (pi, p) in b.phis.iter().enumerate().filter(|(_, p)| !p.dead) {
                for (_, n) in &p.args {
                    *count.entry((p.var, *n)).or_default() += 1;
                }
                defined_by.entry((p.var, p.ver)).or_default().push(Item::Phi(bi, pi));
            }
            for (si, s) in b.stmts.iter().enumerate().filter(|(_, s)| !s.dead) {
                let uses = s.kind.uses();
                for u in &uses {
                    *count.entry(*u).or_default() += 1;
                }
                if let Kind::Assign { def, ver, expr, .. } = &s.kind {
                    // rsp updates and loads stay: the stack and memory are not modelled.
                    if *def != RSP && !matches!(expr, Expr::Load(..)) {
                        defined_by.entry((*def, *ver)).or_default().push(Item::Stmt(bi, si));
                        stmt_uses.insert((bi, si), uses_of.len());
                        uses_of.push(uses);
                    }
                }
            }
            // A conditional branch reads the flags: the result of the instruction that set them is used,
            // even when nothing else reads it (`sub eax, 5; jz`, `subs r2, r2, #5; bne`).
            if matches!(b.stmts.last().map(|s| &s.kind), Some(Kind::Branch { cond: Some(_), .. })) {
                if let Some(Stmt { kind: Kind::Assign { def, ver, .. }, dead: false, .. }) = b.stmts.iter().rev().find(|s| s.flags) {
                    *count.entry((*def, *ver)).or_default() += 1;
                }
            }
        }
        let mut work: Vec<(Var, u32)> = defined_by.keys().filter(|k| count.get(k).copied().unwrap_or(0) == 0).copied().collect();
        while let Some(key) = work.pop() {
            for item in defined_by.remove(&key).unwrap_or_default() {
                let freed: Vec<(Var, u32)> = match item {
                    Item::Phi(bi, pi) => {
                        let p = &mut self.blocks[bi].phis[pi];
                        p.dead = true;
                        p.args.iter().map(|(_, n)| (p.var, *n)).collect()
                    }
                    Item::Stmt(bi, si) => {
                        self.blocks[bi].stmts[si].dead = true;
                        std::mem::take(&mut uses_of[stmt_uses[&(bi, si)]])
                    }
                };
                for u in freed {
                    if let Some(c) = count.get_mut(&u) {
                        *c -= 1;
                        if *c == 0 && defined_by.contains_key(&u) {
                            work.push(u);
                        }
                    }
                }
            }
        }
    }

    fn names(&self) -> Names {
        Names { isa: self.isa, bits: self.bits }
    }

    fn name(&self, v: Var, n: u32) -> String {
        format!("{}_{n}", self.names().get(v))
    }

    /// Text of each value as it reads after propagation: constants and copies substituted.
    fn substitutions(&self) -> HashMap<(Var, u32), String> {
        let mut sub = HashMap::new();
        for b in &self.blocks {
            for p in &b.phis {
                sub.insert((p.var, p.ver), self.name(p.var, p.ver));
                for (_, n) in &p.args {
                    sub.entry((p.var, *n)).or_insert_with(|| self.name(p.var, *n));
                }
            }
            for s in &b.stmts {
                for (v, n) in s.kind.uses() {
                    sub.entry((v, n)).or_insert_with(|| self.name(v, n));
                }
                let mut k = s.kind.clone();
                k.defs_mut(&mut |v, n| {
                    sub.entry((*v, *n)).or_insert_with(|| self.name(*v, *n));
                });
            }
        }
        for (k, c) in &self.consts {
            sub.insert(*k, hex(*c));
        }
        // Copies resolve through chains.
        for k in self.copies.keys() {
            let mut t = *k;
            let mut guard = 0;
            while let Some(n) = self.copies.get(&t) {
                t = *n;
                guard += 1;
                if guard > 64 {
                    break;
                }
            }
            if !self.consts.contains_key(k) {
                if let Some(c) = self.consts.get(&t) {
                    sub.insert(*k, hex(*c));
                } else {
                    sub.insert(*k, self.name(t.0, t.1));
                }
            }
        }
        sub
    }

    fn unused_def(&self, address: u64, var: Var) -> bool {
        self.unused_defs.contains(&(address, var))
    }

    /// Facts for the C view, keyed by (instruction address, register family name):
    /// definitions nothing reads, and definitions whose value is a known constant.
    pub fn facts(&self) -> SsaFacts {
        let mut f = SsaFacts::default();
        for b in &self.blocks {
            for s in &b.stmts {
                if let Kind::Assign { def, ver, .. } = &s.kind {
                    if *def == RSP {
                        continue;
                    }
                    let name = self.names().get(*def);
                    if self.unused.contains(&s.address) && self.unused_def(s.address, *def) {
                        f.dead.insert((s.address, name));
                    }
                    if let Some(c) = self.consts.get(&(*def, *ver)) {
                        f.consts.insert((s.address, name), *c);
                    }
                }
            }
        }
        f
    }

    /// One text line per block header, phi and statement: `(indent, text, address, dead)`.
    pub fn lines(&self) -> Vec<(u8, String, Option<u64>, bool)> {
        let sub = self.substitutions();
        let t = |e: &Expr| Expr::text(e, self.names(), &sub, true);
        let mut out = Vec::new();
        for b in &self.blocks {
            let preds = if b.preds.is_empty() {
                String::new()
            } else {
                format!("  // from {}", b.preds.iter().map(|p| format!("{p:#x}")).collect::<Vec<_>>().join(", "))
            };
            out.push((0, format!("block_{:X}:{preds}", b.start), Some(b.start), false));
            for p in &b.phis {
                let args = p
                    .args
                    .iter()
                    .map(|(pr, n)| format!("{} [{pr:#x}]", sub.get(&(p.var, *n)).cloned().unwrap_or_else(|| self.name(p.var, *n))))
                    .collect::<Vec<_>>()
                    .join(", ");
                let c = self.consts.get(&(p.var, p.ver)).map(|c| format!("  // = {}", hex(*c))).unwrap_or_default();
                out.push((1, format!("{} = phi({args}){c}", self.name(p.var, p.ver)), None, p.dead));
            }
            for s in &b.stmts {
                let text = match &s.kind {
                    Kind::Assign { def, ver, expr, .. } => {
                        let c = match (self.consts.get(&(*def, *ver)), expr) {
                            (Some(c), e) if !matches!(e, Expr::Const(_)) => format!("  // = {}", hex(*c)),
                            _ => String::new(),
                        };
                        format!("{} = {}{c}", self.name(*def, *ver), t(expr))
                    }
                    Kind::Store { size, addr, val } => format!("*(u{} *)({}) = {}", *size as u32 * 8, t(addr), t(val)),
                    Kind::Flags { test, a, b } => format!("{}({}, {})", if *test { "test" } else { "cmp" }, t(a), t(b)),
                    Kind::Call { target, args, ret, .. } => {
                        let call = format!("call {target}({})", args.iter().map(&t).collect::<Vec<_>>().join(", "));
                        match ret {
                            Some((v, n)) => format!("{} = {call}", self.name(*v, *n)),
                            None => call,
                        }
                    }
                    Kind::Branch { cond, uses, .. } => {
                        let u = uses.iter().map(&t).collect::<Vec<_>>().join(", ");
                        match cond {
                            Some(c) => format!("branch if {c}"),
                            None if !u.is_empty() => format!("jump {u}"),
                            None => "jump".into(),
                        }
                    }
                    Kind::Return { val } => match val {
                        Some(v) => format!("return {}", t(v)),
                        None => "return".into(),
                    },
                    Kind::Other { text, uses, defs } => {
                        let d = defs.iter().map(|(v, n)| self.name(*v, *n)).collect::<Vec<_>>();
                        let u = uses.iter().map(&t).collect::<Vec<_>>();
                        let reads = if u.is_empty() { String::new() } else { format!("  // reads {}", u.join(", ")) };
                        if d.is_empty() {
                            format!("{text}{reads}")
                        } else {
                            format!("{} = [{text}]{reads}", d.join(", "))
                        }
                    }
                };
                out.push((1, text, Some(s.address), s.dead));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::EdgeKind;
    use iced_x86::{Decoder, DecoderOptions};

    /// Assembles `blocks` (each: start address, instructions, successor starts) into decoded blocks.
    fn func(blocks: &[(u64, &[&str], &[u64])]) -> BTreeMap<u64, (Vec<Ins>, Vec<Edge>)> {
        let mut out = BTreeMap::new();
        for (start, insns, succs) in blocks {
            let mut ip = *start;
            let mut v = Vec::new();
            for text in *insns {
                let bytes = crate::asm_x86::assemble(text, ip, 64).unwrap_or_else(|e| panic!("{text}: {e}"));
                let mut d = Decoder::with_ip(64, &bytes, ip, DecoderOptions::NONE);
                let i = d.decode();
                ip += i.len() as u64;
                v.push(i);
            }
            out.insert(*start, (v, succs.iter().map(|t| Edge { to: *t, kind: EdgeKind::Uncond }).collect()));
        }
        out
    }

    fn text(f: &SsaFunction) -> String {
        f.lines()
            .iter()
            .map(|(ind, t, _, dead)| format!("{}{}{}", "  ".repeat(*ind as usize), if *dead { "(dead) " } else { "" }, t))
            .collect::<Vec<_>>()
            .join("\n")
    }

    const VOL: [Register; 7] = [Register::RAX, Register::RCX, Register::RDX, Register::R8, Register::R9, Register::R10, Register::R11];
    const ARGS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];

    #[test]
    fn diamond_gets_a_phi() {
        // 0x100: mov eax, 1 ; test ecx, ecx ; jz 0x200      0x150: mov eax, 2       0x200: add eax, 3 ; ret
        let f = func(&[
            (0x100, &["mov eax, 1", "test ecx, ecx", "jz 0x200"], &[0x150, 0x200]),
            (0x150, &["mov eax, 2"], &[0x200]),
            (0x200, &["add eax, 3", "ret"], &[]),
        ]);
        let s = build(0x100, &f, 64, &VOL, &ARGS);
        let t = text(&s);
        assert!(t.contains("rax_3 = phi(1 [0x100], 2 [0x150])"), "{t}");
        assert!(t.contains("rax_4 = (rax_3 + 3) & 0xffffffff"), "{t}");
        assert!(t.contains("return rax_4"), "{t}");
        assert_eq!(s.stats.phis, 1);
    }

    #[test]
    fn agreeing_branches_fold_to_a_constant() {
        let f = func(&[
            (0x100, &["test ecx, ecx", "jz 0x200"], &[0x150, 0x200]),
            (0x150, &["mov eax, 5", "jmp 0x210"], &[0x210]),
            (0x200, &["mov eax, 5"], &[0x210]),
            (0x210, &["add eax, 3", "ret"], &[]),
        ]);
        let s = build(0x100, &f, 64, &VOL, &ARGS);
        let t = text(&s);
        assert!(t.contains("= phi(5 [0x150], 5 [0x200])  // = 5"), "{t}");
        assert!(t.contains("return 8"), "the sum is known after the join: {t}");
    }

    #[test]
    fn loops_carry_values_through_a_phi() {
        // 0x100: xor eax, eax       0x110 (loop): add eax, 2 ; dec ecx ; jnz 0x110       0x120: ret
        let f = func(&[
            (0x100, &["xor eax, eax"], &[0x110]),
            (0x110, &["add eax, 2", "dec ecx", "jnz 0x110"], &[0x110, 0x120]),
            (0x120, &["ret"], &[]),
        ]);
        let s = build(0x100, &f, 64, &VOL, &ARGS);
        let t = text(&s);
        assert!(t.contains("rax_2 = phi(0 [0x100], rax_3 [0x110])"), "{t}");
        assert!(t.contains("rcx_1 = phi(rcx_0 [0x100], rcx_2 [0x110])") || t.contains("rcx_1 = phi(rcx [0x100], rcx_2 [0x110])"), "{t}");
        assert!(!t.contains("// = "), "a loop counter is not a constant: {t}");
    }

    #[test]
    fn dead_definitions_and_copies() {
        let f = func(&[(0x100, &["mov edx, 7", "mov rax, rcx", "add rax, 1", "ret"], &[])]);
        let s = build(0x100, &f, 64, &VOL, &ARGS);
        let t = text(&s);
        assert!(t.contains("(dead) rdx_1 = 7"), "unused: {t}");
        assert!(t.contains("rax_2 = rcx_0 + 1") || t.contains("rax_2 = rcx + 1"), "the copy is propagated: {t}");
        assert_eq!(s.stats.dead, 2, "{t}"); // rdx_1 and the copy itself
    }

    #[test]
    fn calls_clobber_volatile_registers() {
        let f = func(&[(0x100, &["mov ecx, 3", "mov ebx, 4", "call 0x500", "add ecx, ebx", "ret"], &[])]);
        let s = build(0x100, &f, 64, &VOL, &ARGS);
        let t = text(&s);
        // rbx survives the call (constant 4), rcx does not.
        assert!(t.contains("rcx_3 = (rcx_2 + 4) & 0xffffffff"), "{t}");
        assert!(
            t.contains("rax_1 = call sub_500(3, rdx_0, r8_0, r9_0)") || t.contains("rax_1 = call sub_500(3, rdx, r8, r9)"),
            "the call reads the argument registers: {t}"
        );
    }

    #[test]
    fn argument_setup_before_a_call_or_tail_jump_is_live() {
        // mov ecx, 5 feeds the call: not dead. mov edx, 6 before a jump out of the function feeds it too.
        let f = func(&[(0x100, &["mov ecx, 5", "call 0x500", "mov edx, 6", "mov r10d, 7", "jmp 0x900"], &[])]);
        let s = build(0x100, &f, 64, &VOL, &ARGS);
        let facts = s.facts();
        let t = text(&s);
        assert!(!facts.dead.iter().any(|(_, r)| *r == "rcx"), "{t}");
        assert!(!facts.dead.iter().any(|(_, r)| *r == "rdx"), "{t}");
        assert!(facts.dead.iter().any(|(_, r)| *r == "r10"), "r10 is no argument register: {t}");
        assert_eq!(facts.consts.values().copied().filter(|v| *v == 5).count(), 1);
    }

    #[test]
    fn stack_and_memory() {
        let f = func(&[(0x100, &["push rbx", "mov rbx, [rcx+8]", "mov [rsp+0x10], rbx", "pop rbx", "ret"], &[])]);
        let t = text(&build(0x100, &f, 64, &VOL, &ARGS));
        assert!(t.contains("rsp_1 = rsp_0 - 8") || t.contains("rsp_1 = rsp - 8"), "{t}");
        assert!(t.contains("*(u64 *)") && t.contains("rbx_1 = *(u64 *)(rcx"), "{t}");
    }

    #[test]
    fn unreachable_blocks_and_odd_inputs_do_not_panic() {
        let f = func(&[(0x100, &["ret"], &[]), (0x200, &["mov eax, 1", "jmp 0x100"], &[0x100])]);
        let _ = build(0x100, &f, 64, &VOL, &ARGS).lines();
        let _ = build(0x999, &f, 64, &VOL, &ARGS).lines();
        let empty = BTreeMap::new();
        let _ = build(0x100, &empty, 64, &VOL, &ARGS).lines();
    }
}
