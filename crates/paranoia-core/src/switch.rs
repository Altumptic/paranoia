//! Jump-table (`switch`) recovery for x86 / x86-64.
//!
//! Recognized shapes, ending in an indirect `jmp`:
//!
//! * absolute table: `jmp [table + idx*4|8]`
//! * MSVC x64: `lea rB, __ImageBase` … `mov eT, [rB + idx*4 + tableRVA]` … `add rT, rB` … `jmp rT`
//! * GCC/Clang PIC: `lea rB, [rip+table]` … `movsxd rT, [rB + idx*4]` … `add rT, rB` … `jmp rT`; the `lea` can be far
//!   away, in front of a loop
//!
//! The case count comes from the `cmp idx, N` + `ja` (or `jbe`) that leads to the jump's block, when it tests the index; otherwise entries are read until one stops looking like code.

use std::collections::BTreeSet;

use iced_x86::{Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

use crate::analysis::CodeSource;

const MAX_CASES: usize = 1024;

#[derive(Debug, Clone)]
pub struct Switch {
    pub table: u64,
    pub targets: Vec<u64>,
    /// Outside x86: the register the range check tests.
    pub index: Option<TableIndex>,
}

/// Where the index of a table is read, on the register machines that are not x86 (see `switch_risc`).
#[derive(Debug, Clone, Copy)]
pub struct TableIndex {
    pub reg: u8,
    /// The instruction in front of which the register holds the index.
    pub capture: u64,
    /// The jump through the table (on MIPS the block ends one instruction later, after the delay slot).
    pub jump: u64,
    /// The instruction that loads the entry, when it is not the jump itself.
    pub load: Option<u64>,
    /// The instruction that adds the entry to its base, on AArch64.
    pub sum: Option<u64>,
}

fn decode_block(src: &dyn CodeSource, bits: u32, start: u64, end: u64) -> Vec<Instruction> {
    let Some(bytes) = src.code_at(start) else { return Vec::new() };
    let len = ((end - start) as usize).min(bytes.len());
    let code = crate::disasm::decodable(&bytes[..len]);
    let mut d = Decoder::with_ip(bits, code.as_slice(), start, DecoderOptions::NONE);
    let mut v = Vec::new();
    while d.can_decode() {
        let i = d.decode();
        if i.is_invalid() {
            break;
        }
        v.push(i);
    }
    v
}

fn read_u32(src: &dyn CodeSource, va: u64) -> Option<u32> {
    let b = src.read_at(va)?;
    Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
}

fn read_u64(src: &dyn CodeSource, va: u64) -> Option<u64> {
    let b = src.read_at(va)?;
    Some(u64::from_le_bytes(b.get(..8)?.try_into().ok()?))
}

/// What the scaled index of the table load holds, followed back through plain copies.
#[derive(PartialEq, Clone, Copy)]
enum Index {
    Reg(Register),
    Mem { base: Register, index: Register, scale: u32, disp: u64 },
}

fn operand(i: &Instruction, k: u32) -> Option<Index> {
    match i.op_kind(k) {
        OpKind::Register => Some(Index::Reg(i.op_register(k).full_register())),
        OpKind::Memory => Some(Index::Mem {
            base: i.memory_base(),
            index: i.memory_index(),
            scale: i.memory_index_scale(),
            disp: i.memory_displacement64(),
        }),
        _ => None,
    }
}

/// The number of cases, from the range check in front of the jump: `cmp idx, N` with `ja` / `jae` to the default case, or
/// with `jbe` / `jb` to the table jump (`taken`). `load` is the position of the instruction that reads the table
/// through `idx`.
fn case_limit(insns: &[Instruction], load: usize, idx: Register, taken: bool) -> Option<usize> {
    let mut at = Index::Reg(idx.full_register());
    let mut above = None;
    let mut info = InstructionInfoFactory::new();
    for i in insns[..load].iter().rev() {
        match (i.mnemonic(), above) {
            (Mnemonic::Ja, None) if !taken => above = Some(1),
            (Mnemonic::Jae, None) if !taken => above = Some(0),
            (Mnemonic::Jbe, None) if taken => above = Some(1),
            (Mnemonic::Jb, None) if taken => above = Some(0),
            (Mnemonic::Cmp, Some(extra)) => {
                let n = matches!(
                    i.op_kind(1),
                    OpKind::Immediate8to32 | OpKind::Immediate32 | OpKind::Immediate8 | OpKind::Immediate8to64 | OpKind::Immediate32to64
                )
                .then(|| i.immediate(1) as usize)?;
                return (operand(i, 0) == Some(at)).then(|| n.saturating_add(extra));
            }
            _ => {}
        }
        let Index::Reg(r) = at else { continue };
        if i.mnemonic() == Mnemonic::Cdqe && r == Register::RAX {
            continue;
        }
        if info.info(i).used_registers().iter().any(|u| writes(u.access()) && u.register().full_register() == r) {
            let copy = matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsxd) && i.op_kind(0) == OpKind::Register;
            at = copy.then(|| operand(i, 1)).flatten()?;
        }
    }
    None
}

fn writes(a: OpAccess) -> bool {
    matches!(a, OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
}

/// The straight line of code that ends in the conditional jump to the block of a table jump: its range check, usually.
pub struct Guard {
    pub start: u64,
    pub end: u64,
    /// The block is the target of the conditional jump, not what follows it.
    pub taken: bool,
}

/// `block` is where the block of the jump begins and `guard` the code in front of it. `seen` is the code of the function read so far, for a table address that was loaded into a
/// register earlier (compilers keep it there across a loop).
pub fn recover(
    src: &dyn CodeSource,
    bits: u32,
    block: u64,
    guard: Option<&Guard>,
    jmp_va: u64,
    jmp_len: u64,
    seen: &mut dyn Iterator<Item = u64>,
) -> Option<Switch> {
    let mut insns = guard.map(|g| decode_block(src, bits, g.start, g.end)).unwrap_or_default();
    insns.extend(decode_block(src, bits, block, jmp_va + jmp_len));
    let taken = guard.is_some_and(|g| g.taken);
    let jmp = insns.last()?;
    if jmp.mnemonic() != Mnemonic::Jmp {
        return None;
    }
    let valid = |t: u64| src.code_at(t).is_some() && t.abs_diff(jmp_va) < 0x10_0000;

    // Absolute table: jmp [table + idx*scale]
    if jmp.op_kind(0) == OpKind::Memory && jmp.memory_base() == Register::None && jmp.memory_index() != Register::None {
        let table = jmp.memory_displacement64() & if bits == 32 { 0xffff_ffff } else { u64::MAX };
        let scale = jmp.memory_index_scale() as u64;
        let mut targets = Vec::new();
        let limit = case_limit(&insns, insns.len() - 1, jmp.memory_index(), taken).unwrap_or(MAX_CASES).min(MAX_CASES);
        for i in 0..limit as u64 {
            let t = if scale == 8 { read_u64(src, table + i * 8) } else { read_u32(src, table + i * 4).map(u64::from) };
            match t {
                Some(t) if valid(t) => targets.push(t),
                _ => break,
            }
        }
        return (!targets.is_empty()).then_some(Switch { table, targets, index: None });
    }

    // Register jump: find `add rT, rB` and the load feeding rT.
    if jmp.op_kind(0) != OpKind::Register {
        return None;
    }
    let rt = jmp.op_register(0).full_register();
    let n = insns.len();
    let add = insns[..n - 1].iter().rposition(|i| {
        i.mnemonic() == Mnemonic::Add
            && i.op_kind(0) == OpKind::Register
            && i.op_register(0).full_register() == rt
            && i.op_kind(1) == OpKind::Register
    })?;
    let rb = insns[add].op_register(1).full_register();
    // The load into rT: [rB + idx*4 + disp]
    let at = insns[..add].iter().rposition(|i| {
        matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd)
            && i.op_kind(0) == OpKind::Register
            && i.op_register(0).full_register() == rt
            && i.op_kind(1) == OpKind::Memory
    })?;
    let load = &insns[at];
    if load.memory_base().full_register() != rb || load.memory_index() == Register::None || load.memory_index_scale() != 4 {
        return None;
    }
    let limit = case_limit(&insns, at, load.memory_index(), taken).filter(|n| *n <= MAX_CASES);
    let signed = load.mnemonic() == Mnemonic::Movsxd;
    let read = |base: u64| {
        let table = base.wrapping_add(load.memory_displacement64());
        let targets: Vec<u64> = (0..limit.unwrap_or(MAX_CASES) as u64)
            .map_while(|i| read_u32(src, table.wrapping_add(i * 4)))
            // MSVC stores RVAs (unsigned, added to __ImageBase); PIC tables store signed offsets.
            .map(|e| if signed { base.wrapping_add(e as i32 as i64 as u64) } else { base.wrapping_add(e as u64) })
            .take_while(|t| valid(*t))
            .collect();
        Switch { table, targets, index: None }
    };
    // The base register's value: a RIP-relative lea on the way to the jump.
    let base_of = |i: &Instruction| {
        (i.mnemonic() == Mnemonic::Lea && i.op_register(0).full_register() == rb && i.is_ip_rel_memory_operand())
            .then(|| i.ip_rel_memory_address())
    };
    if let Some(base) = insns[..add].iter().rev().find_map(base_of) {
        return Some(read(base)).filter(|s| !s.targets.is_empty());
    }
    // Loaded earlier: only with a known number of cases, all of them code, and only one table that fits.
    let limit = limit?;
    let bases: BTreeSet<u64> = seen.filter_map(|va| base_of(&decode_block(src, bits, va, va + 15).into_iter().next()?)).collect();
    let mut fits = bases.into_iter().map(read).filter(|s| s.targets.len() == limit);
    fits.next().filter(|_| fits.next().is_none())
}
