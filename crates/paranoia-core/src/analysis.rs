//! Auto-analysis: recursive-descent function discovery, basic blocks and
//! cross references.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use crate::disasm::{Decoded, Disassembler};
use crate::loader::Seed;
use crate::model::{BasicBlock, Edge, EdgeKind, Flow, FunctionSource, XrefKind};
use crate::switch::{Guard, Switch};

/// Hard limits keep analysis responsive on huge or hostile inputs.
const MAX_FUNCTIONS: usize = 200_000;
const MAX_INSNS_PER_FUNCTION: usize = 60_000;
const MAX_TOTAL_INSNS: usize = 6_000_000;

/// Imports and runtime functions that never return; code after a call to them is not followed.
const NORETURN: &[&str] = &[
    // Windows / POSIX / C / C++ / Obj-C
    "ExitProcess",
    "ExitThread",
    "FreeLibraryAndExitThread",
    "RaiseException",
    "RtlExitUserProcess",
    "RtlExitUserThread",
    "TerminateProcess",
    "_exit",
    "_Exit",
    "exit",
    "abort",
    "__assert_fail",
    "__stack_chk_fail",
    "__cxa_throw",
    "_CxxThrowException",
    "__fortify_fail",
    "err",
    "errx",
    "longjmp",
    "_longjmp",
    "siglongjmp",
    "pthread_exit",
    "__security_check_cookie_fail",
    "__report_gsfailure",
    "_invalid_parameter_noinfo_noreturn",
    "std::terminate",
    "objc_terminate",
    "__libc_start_main",
    // Rust
    "rust_begin_unwind",
    "__rust_start_panic",
    "core::panicking::panic",
    "core::panicking::panic_fmt",
    "core::panicking::panic_bounds_check",
    "core::panicking::panic_explicit",
    "core::panicking::panic_const",
    "core::panicking::assert_failed",
    "std::panicking::begin_panic",
    "std::process::abort",
    "std::process::exit",
    "alloc::alloc::handle_alloc_error",
    // Go
    "runtime.throw",
    "runtime.fatalthrow",
    "runtime.gopanic",
    "runtime.panicindex",
    "runtime.panicsliceAcap",
    "runtime.panicsliceB",
    "runtime.panicdivide",
    "runtime.panicmem",
    "runtime.exit",
    "runtime.abort",
    // Rattle (anthropics/rattle)
    "rattle::panic",
    "rattle::overflow",
    "runtime::panic",
    "runtime::overflow",
];

fn is_noreturn_name(name: &str, noreturn: &BTreeSet<&str>) -> bool {
    let bare = strip_decoration(name);
    if noreturn.contains(bare) {
        return true;
    }
    if let Some(d) = crate::demangle::demangle(name) {
        let d = d.split('<').next().unwrap_or(&d).trim();
        if noreturn.contains(d) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct Function {
    pub address: u64,
    pub source: FunctionSource,
    pub blocks: Vec<BasicBlock>,
    pub instructions: usize,
    pub calls: Vec<u64>,
    /// For `jmp [import]` thunks: the import slot being forwarded to.
    pub thunk_slot: Option<u64>,
    pub end: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct XrefRec {
    pub from: u64,
    pub kind: XrefKind,
    /// Access size for data references (0 = unknown / not a memory access).
    pub size: u8,
}

#[derive(Debug, Default)]
pub struct Analysis {
    pub functions: Vec<Function>,
    /// Function start -> index into `functions`.
    pub by_start: HashMap<u64, usize>,
    /// Block start -> (block end, function index), for "which function contains X".
    pub block_index: BTreeMap<u64, (u64, usize)>,
    /// Target -> references to it.
    pub xrefs: HashMap<u64, Vec<XrefRec>>,
    /// Address of an indirect jump -> the jump table it goes through.
    pub switches: HashMap<u64, Switch>,
    pub instruction_count: usize,
    pub block_count: usize,
}

impl Analysis {
    pub fn function_containing(&self, va: u64) -> Option<&Function> {
        let (_, &(end, idx)) = self.block_index.range(..=va).next_back()?;
        (va < end).then(|| &self.functions[idx])
    }
}

/// Memory access needed by the analyzer.
pub trait CodeSource {
    /// Bytes readable at `va` (up to the end of its mapping), only for executable memory.
    fn code_at(&self, va: u64) -> Option<&[u8]>;
    /// Import name if `va` is an import slot.
    fn import_at(&self, va: u64) -> Option<&str>;
    /// Bytes readable at any mapped `va` (jump tables live in data sections).
    fn read_at(&self, va: u64) -> Option<&[u8]>;
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    src: &dyn CodeSource,
    dis: &mut Disassembler,
    seeds: &[Seed],
    skip: &BTreeSet<u64>,
    user_noreturn: &BTreeSet<u64>,
    known_names: &HashMap<u64, String>,
    arm: bool,
    bits: u32,
) -> Analysis {
    let mut a = Analysis::default();
    let noreturn: BTreeSet<&str> = NORETURN.iter().copied().collect();

    // Seed queue, deduplicated, preferring the most informative source per address.
    let mut known: HashMap<u64, Seed> = HashMap::new();
    for s in seeds {
        if src.code_at(s.address).is_none() {
            continue;
        }
        let entry = known.entry(s.address).or_insert(*s);
        if entry.end.is_none() {
            entry.end = s.end;
        }
        if priority(s.source) < priority(entry.source) {
            entry.source = s.source;
        }
    }
    let mut queue: VecDeque<Seed> = {
        let mut v: Vec<Seed> = known.values().copied().collect();
        v.sort_by_key(|s| (priority(s.source), s.address));
        v.into()
    };
    let mut queued: BTreeSet<u64> = known.keys().copied().collect();
    let mut noreturn_funcs: BTreeSet<u64> = user_noreturn.clone();
    for &va in known.keys() {
        if let Some(name) = known_names.get(&va) {
            if is_noreturn_name(name, &noreturn) {
                noreturn_funcs.insert(va);
            }
        }
    }
    // Functions whose extent is known (symbol sizes, PDB, Go's table), by start: a start found
    // inside one of them (a call into its middle) ends where that function ends, so its flow
    // cannot run on through the rest of the program.
    let bounded: BTreeMap<u64, u64> = known.values().filter_map(|s| s.end.filter(|&e| e > s.address).map(|e| (s.address, e))).collect();
    let containing_end = |va: u64| bounded.range(..=va).next_back().and_then(|(_, &e)| (va < e).then_some(e));
    for s in queue.iter_mut().filter(|s| s.end.is_none()) {
        s.end = containing_end(s.address);
    }

    while let Some(seed) = queue.pop_front() {
        if a.functions.len() >= MAX_FUNCTIONS || a.instruction_count >= MAX_TOTAL_INSNS {
            break;
        }
        if a.by_start.contains_key(&seed.address) {
            continue;
        }
        let Some(f) = explore(src, dis, seed, &queued, &noreturn, &noreturn_funcs, arm, bits, &mut a.xrefs, &mut a.switches) else {
            continue;
        };

        // A stub of a no-return import does not return either.
        if let Some(slot) = f.thunk_slot {
            if src.import_at(slot).is_some_and(|n| is_noreturn_name(n, &noreturn)) {
                noreturn_funcs.insert(f.address);
            }
        }
        for &c in &f.calls {
            if !skip.contains(&c) && queued.insert(c) && src.code_at(c).is_some() {
                queue.push_back(Seed { address: c, source: FunctionSource::Call, end: containing_end(c) });
            }
        }
        let idx = a.functions.len();
        for b in &f.blocks {
            a.block_index.entry(b.start).or_insert((b.end, idx));
        }
        a.instruction_count += f.instructions;
        a.block_count += f.blocks.len();
        a.by_start.insert(f.address, idx);
        a.functions.push(f);
    }
    a.functions.iter_mut().for_each(|f| f.calls.sort_unstable());
    // Code that several functions reach was walked once for each of them; a reference in it counts once.
    for refs in a.xrefs.values_mut() {
        refs.sort_by_key(|r| (r.from, r.kind as u8));
        refs.dedup_by_key(|r| (r.from, r.kind as u8));
    }
    a
}

fn priority(s: FunctionSource) -> u8 {
    match s {
        FunctionSource::User => 0,
        FunctionSource::Entry => 1,
        FunctionSource::Export => 2,
        FunctionSource::Symbol => 3,
        FunctionSource::ExceptionTable => 4,
        FunctionSource::Call | FunctionSource::VTable => 5,
        FunctionSource::Scan => 6,
    }
}

/// Removes leading underscores / `__imp_` so `_exit` and `exit` compare loosely.
pub(crate) fn strip_decoration(n: &str) -> &str {
    let n = n.strip_prefix("__imp_").unwrap_or(n);
    n.split('@').next().unwrap_or(n)
}

struct Insn {
    len: u8,
    d: Decoded,
}

/// The conditional jump that leads to `block`, with the straight line of code in front of it: a switch has its range check
/// there. The one that falls through into the block is taken before one that jumps to it.
fn guard_of(insns: &BTreeMap<u64, Insn>, edges: &HashMap<u64, Vec<Edge>>, block: u64) -> Option<Guard> {
    /// A range check sits right in front of its jump.
    const NEAR: usize = 12;
    let before = |end: u64| insns.range(..end).next_back().filter(|(va, i)| *va + i.len as u64 == end).map(|(va, i)| (*va, i));
    let through = before(block).filter(|(_, i)| i.d.flow == Flow::CondJump).map(|(va, _)| va);
    let jumps = || edges.iter().filter(|(_, e)| e.iter().any(|e| e.to == block && e.kind == EdgeKind::True)).map(|(va, _)| *va).min();
    let jump = through.or_else(jumps)?;
    let mut start = jump;
    for _ in 0..NEAR {
        let Some((va, _)) = before(start).filter(|(_, i)| i.d.flow == Flow::None) else { break };
        start = va;
    }
    Some(Guard { start, end: jump + insns.get(&jump)?.len as u64, taken: through.is_none() })
}

/// `ldr pc, [pc, rm, lsl #2]` or `add pc, pc, rm, lsl #2` under a condition, in ARM state.
fn is_table_jump(bytes: &[u8], t: crate::switch_risc::Target) -> bool {
    let Some(w) = bytes.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])) else { return false };
    matches!(t.arch, crate::Arch::Arm | crate::Arch::Thumb)
        && !t.thumb
        && w >> 28 < 14
        && matches!(w & 0x0fff_fff0, 0x079f_f100 | 0x008f_f100)
}

/// The edges and references of a recovered table; gives the blocks to follow.
fn cases(
    sw: &Switch,
    va: u64,
    in_bounds: &dyn Fn(u64) -> bool,
    xrefs: &mut HashMap<u64, Vec<XrefRec>>,
    edges: &mut HashMap<u64, Vec<Edge>>,
) -> Vec<u64> {
    xrefs.entry(sw.table).or_default().push(XrefRec { from: va, kind: XrefKind::Data, size: 4 });
    let mut seen = BTreeSet::new();
    // A case outside the function's known extent is a wrong table entry.
    let out: Vec<u64> = sw.targets.iter().copied().filter(|t| seen.insert(*t) && in_bounds(*t)).collect();
    for &t in &out {
        xrefs.entry(t).or_default().push(XrefRec { from: va, kind: XrefKind::Jump, size: 0 });
        edges.entry(va).or_default().push(Edge { to: t, kind: EdgeKind::Case });
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn explore(
    src: &dyn CodeSource,
    dis: &mut Disassembler,
    seed: Seed,
    other_functions: &BTreeSet<u64>,
    noreturn: &BTreeSet<&str>,
    noreturn_funcs: &BTreeSet<u64>,
    arm: bool,
    bits: u32,
    xrefs: &mut HashMap<u64, Vec<XrefRec>>,
    switches: &mut HashMap<u64, Switch>,
) -> Option<Function> {
    let start = seed.address;
    let mut insns: BTreeMap<u64, Insn> = BTreeMap::new();
    let mut leaders: BTreeSet<u64> = BTreeSet::from([start]);
    let mut edges: HashMap<u64, Vec<Edge>> = HashMap::new(); // keyed by the terminating instruction
    let mut calls: BTreeSet<u64> = BTreeSet::new();
    let mut work = vec![start];
    let in_bounds = |va: u64| seed.end.is_none_or(|end| va >= start && va < end);

    while let Some(block_start) = work.pop() {
        let mut va = block_start;
        dis.reset();
        loop {
            if insns.contains_key(&va) {
                leaders.insert(va);
                break;
            }
            if insns.len() >= MAX_INSNS_PER_FUNCTION {
                break;
            }
            let Some(bytes) = src.code_at(va) else { break };
            let d = dis.decode(bytes, va);
            if !d.valid {
                if va == start {
                    return None;
                }
                break;
            }
            insns.insert(va, Insn { len: d.len, d });
            let next = va + d.len as u64;

            if let Some(r) = d.data_ref {
                xrefs.entry(r).or_default().push(XrefRec { from: va, kind: XrefKind::Data, size: d.mem_size });
            }
            if let Some(slot) = d.indirect_slot {
                let kind = if d.flow == Flow::Call { XrefKind::Call } else { XrefKind::Jump };
                xrefs.entry(slot).or_default().push(XrefRec { from: va, kind, size: 0 });
            }

            match d.flow {
                Flow::None => {}
                Flow::Call => {
                    let mut returns = true;
                    if let Some(t) = d.target {
                        xrefs.entry(t).or_default().push(XrefRec { from: va, kind: XrefKind::Call, size: 0 });
                        if src.code_at(t).is_some() {
                            calls.insert(t);
                        }
                        // An import stub is often reached here first, before it is a function of its own.
                        returns &= !noreturn_funcs.contains(&t)
                            && !dis.import_stub(src, t).and_then(|s| src.import_at(s)).is_some_and(|n| is_noreturn_name(n, noreturn));
                    }
                    if let Some(slot) = d.indirect_slot {
                        if let Some(name) = src.import_at(slot) {
                            returns &= !is_noreturn_name(name, noreturn);
                        }
                    }
                    if !returns {
                        break;
                    }
                }
                Flow::Jump if d.target.is_none() => {
                    // Indirect jump: try to recover a switch table.
                    let guard = guard_of(&insns, &edges, block_start);
                    let sw = if bits != 0 {
                        crate::switch::recover(src, bits, block_start, guard.as_ref(), va, d.len as u64, &mut insns.keys().copied())
                    } else {
                        crate::switch_risc::recover(src, dis.switch_target(va), start, block_start, guard.as_ref(), va, next)
                    };
                    if let Some(sw) = sw {
                        for t in cases(&sw, va, &in_bounds, xrefs, &mut edges) {
                            leaders.insert(t);
                            work.push(t);
                        }
                        switches.insert(va, sw);
                    }
                    break;
                }
                Flow::Jump => {
                    if let Some(t) = d.target {
                        xrefs.entry(t).or_default().push(XrefRec { from: va, kind: XrefKind::Jump, size: 0 });
                        // Jumping to another function's start (or outside known bounds) is a tail call.
                        let tail = (t != start && other_functions.contains(&t)) || !in_bounds(t) || src.code_at(t).is_none();
                        if tail {
                            if src.code_at(t).is_some() && t != start {
                                calls.insert(t);
                            }
                        } else {
                            edges.entry(va).or_default().push(Edge { to: t, kind: EdgeKind::Uncond });
                            leaders.insert(t);
                            work.push(t);
                        }
                    }
                    break;
                }
                Flow::CondJump => {
                    if let Some(t) = d.target {
                        xrefs.entry(t).or_default().push(XrefRec { from: va, kind: XrefKind::Jump, size: 0 });
                        if src.code_at(t).is_some() {
                            edges.entry(va).or_default().push(Edge { to: t, kind: EdgeKind::True });
                            leaders.insert(t);
                            work.push(t);
                        }
                    }
                    edges.entry(va).or_default().push(Edge { to: next, kind: EdgeKind::False });
                    leaders.insert(next);
                    work.push(next);
                    break;
                }
                Flow::Ret | Flow::Interrupt => break,
            }
            // ARM state jumps through a table under the condition of its range check: what follows is the default.
            if arm && d.flow == Flow::None && is_table_jump(bytes, dis.switch_target(va)) {
                let guard = guard_of(&insns, &edges, block_start);
                if let Some(sw) = crate::switch_risc::recover(src, dis.switch_target(va), start, block_start, guard.as_ref(), va, next) {
                    for t in cases(&sw, va, &in_bounds, xrefs, &mut edges) {
                        leaders.insert(t);
                        work.push(t);
                    }
                    edges.entry(va).or_default().push(Edge { to: next, kind: EdgeKind::False });
                    leaders.insert(next);
                    work.push(next);
                    switches.insert(va, sw);
                    break;
                }
            }
            // With fixed-width instructions, a known function start right after us means we ran into the next function.
            if arm
                && next != start
                && other_functions.contains(&next)
                && !crate::switch_risc::is_local_entry(src, dis.switch_target(start), start, next)
            {
                break;
            }
            va = next;
        }
    }
    if insns.is_empty() {
        return None;
    }

    // Split into basic blocks.
    let mut blocks: Vec<BasicBlock> = Vec::new();
    let mut cur: Option<BasicBlock> = None;
    let mut prev_end = 0u64;
    for (&va, ins) in &insns {
        let starts_new = leaders.contains(&va) || va != prev_end || cur.is_none();
        if starts_new {
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
            cur = Some(BasicBlock { start: va, end: va, succs: Vec::new() });
        }
        let b = cur.as_mut().unwrap();
        b.end = va + ins.len as u64;
        if let Some(e) = edges.get(&va) {
            b.succs.extend(e.iter().cloned());
        }
        prev_end = b.end;
        // A block also ends after any control transfer even if the next address isn't a leader.
        if ins.d.ends_block() {
            blocks.push(cur.take().unwrap());
        }
    }
    if let Some(b) = cur.take() {
        blocks.push(b);
    }
    // Fallthrough edges into a following leader.
    let starts: BTreeSet<u64> = blocks.iter().map(|b| b.start).collect();
    for b in &mut blocks {
        if b.succs.is_empty() {
            let last = insns.range(..b.end).next_back().map(|(_, i)| i.d);
            if last.is_some_and(|d| !d.ends_block() && d.flow != Flow::Interrupt) && starts.contains(&b.end) {
                b.succs.push(Edge { to: b.end, kind: EdgeKind::Fall });
            }
        }
    }

    let thunk_slot = dis.import_stub(src, start);

    let end = insns.iter().next_back().map(|(va, i)| va + i.len as u64).unwrap_or(start);
    Some(Function {
        address: start,
        source: seed.source,
        instructions: insns.len(),
        blocks,
        calls: calls.into_iter().collect(),
        thunk_slot,
        end,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_rust_go_rattle_noreturn_names() {
        let set: BTreeSet<&str> = NORETURN.iter().copied().collect();
        assert!(is_noreturn_name("__imp_ExitProcess@4", &set));
        assert!(is_noreturn_name("rust_begin_unwind", &set));
        assert!(is_noreturn_name("_ZN4core9panicking5panic17h0123456789abcdefE", &set));
        assert!(is_noreturn_name("runtime.throw", &set));
        assert!(is_noreturn_name("runtime.panicindex", &set));
        assert!(is_noreturn_name("rattle::panic", &set));
        assert!(is_noreturn_name("runtime::overflow", &set));
        assert!(!is_noreturn_name("memcpy", &set));
    }

    /// Code at 0x1000, data at 0x9000, and import slots.
    struct Mem {
        code: Vec<u8>,
        data: Vec<u8>,
        imports: Vec<(u64, &'static str)>,
    }

    impl CodeSource for Mem {
        fn code_at(&self, va: u64) -> Option<&[u8]> {
            self.code.get(va.checked_sub(0x1000)? as usize..).filter(|b| !b.is_empty())
        }
        fn import_at(&self, va: u64) -> Option<&str> {
            self.imports.iter().find(|(a, _)| *a == va).map(|(_, n)| *n)
        }
        fn read_at(&self, va: u64) -> Option<&[u8]> {
            self.data.get(va.checked_sub(0x9000)? as usize..).filter(|b| !b.is_empty()).or_else(|| self.code_at(va))
        }
    }

    /// Assembles `lines` from 0x1000; each `(address, text)` starts at its address, `int3` fills the gaps.
    fn code(lines: &[(u64, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (at, text) in lines {
            let at = *at as usize - 0x1000;
            assert!(out.len() <= at, "{text} overlaps the line before");
            out.resize(at, 0xcc);
            for t in text.split(';') {
                let ip = 0x1000 + out.len() as u64;
                out.extend(crate::asm_x86::assemble(t.trim(), ip, 64).unwrap_or_else(|e| panic!("{t}: {e}")));
            }
        }
        out
    }

    fn analyse(mem: &Mem, arch: crate::Arch, bits: u32) -> Analysis {
        let seeds = [Seed { address: 0x1000, source: FunctionSource::Entry, end: None }];
        let none = BTreeSet::new();
        run(mem, &mut Disassembler::new(arch), &seeds, &none, &none, &HashMap::new(), bits == 0, bits)
    }

    /// A table of offsets from its own start, as GCC and Clang write them.
    fn table(at: u64, targets: &[u64]) -> Vec<u8> {
        targets.iter().flat_map(|t| (t.wrapping_sub(at) as u32).to_le_bytes()).collect()
    }

    /// The table of the next switch follows without a gap and its entries, read from this one's start, still point into
    /// code: only the range check says where to stop.
    #[test]
    fn a_jump_table_ends_where_its_range_check_says() {
        let mut data = table(0x9000, &[0x1040, 0x1050, 0x1040]);
        data.extend(table(0x9000, &[0x1041, 0x1042, 0x1043]));
        let shapes: [&[(u64, &str)]; 4] = [
            // The usual shape, the index copied to a wider register on the way.
            &[
                (0x1000, "cmp dl, 2; ja 0x1060"),
                (0x1005, "lea rcx, [rip+0x9000]; movzx edx, dl; movsxd rdx, dword ptr [rcx+rdx*4]; add rdx, rcx; jmp rdx"),
            ],
            // The table address is loaded in front of the loop.
            &[
                (0x1000, "lea rcx, [rip+0x9000]; test esi, esi; je 0x1060"),
                (0x1010, "cmp edx, 2; ja 0x1060; movsxd rax, dword ptr [rcx+rdx*4]; add rax, rcx; jmp rax"),
            ],
            // The range check jumps to the switch instead of over it.
            &[
                (0x1000, "lea rcx, [rip+0x9000]; cmp edx, 3; jb 0x1020; ret"),
                (0x1020, "movsxd rax, dword ptr [rcx+rdx*4]; add rax, rcx; jmp rax"),
            ],
            // The index is compared and read in memory.
            &[
                (0x1000, "lea rcx, [rip+0x9000]; cmp dword ptr [rdi], 2; ja 0x1060"),
                (0x1010, "mov eax, dword ptr [rdi]; movsxd rax, dword ptr [rcx+rax*4]; add rax, rcx; jmp rax"),
            ],
        ];
        for (n, shape) in shapes.iter().enumerate() {
            let mut lines = shape.to_vec();
            lines.extend([(0x1040, "mov eax, 1; ret"), (0x1050, "mov eax, 2; ret"), (0x1060, "xor eax, eax; ret")]);
            let mut bytes = code(&lines);
            // Room between the blocks must not stop the descent.
            for b in bytes.iter_mut().filter(|b| **b == 0xcc) {
                *b = 0x90;
            }
            let a = analyse(&Mem { code: bytes, data: data.clone(), imports: vec![] }, crate::Arch::X86_64, 64);
            let sw: Vec<_> = a.switches.values().collect();
            assert_eq!(sw.len(), 1, "shape {n}");
            assert_eq!((sw[0].table, &sw[0].targets[..]), (0x9000, &[0x1040, 0x1050, 0x1040][..]), "shape {n}");
        }
    }

    /// The stubs of toolchains that enable CET begin with `endbr64`; the call to one that does not return ends the block.
    #[test]
    fn a_reference_in_shared_code_counts_once() {
        // 0x1010 and 0x1020 both jump to 0x1030, which calls 0x1040.
        let code = code(&[
            (0x1000, "call 0x1010; call 0x1020; ret"),
            (0x1010, "jmp 0x1030"),
            (0x1020, "jmp 0x1030"),
            (0x1030, "call 0x1040; ret"),
            (0x1040, "ret"),
        ]);
        let a = analyse(&Mem { code, data: Vec::new(), imports: Vec::new() }, crate::Arch::X86_64, 64);
        assert_eq!(a.functions.iter().filter(|f| f.calls.contains(&0x1040)).count(), 2, "both functions reach the call");
        assert_eq!(a.xrefs[&0x1040].iter().map(|r| r.from).collect::<Vec<_>>(), [0x1030]);
    }

    #[test]
    fn import_stubs_behind_a_landing_mark_are_thunks() {
        let mut bytes = code(&[(0x1000, "call 0x1020")]);
        bytes.resize(0x20, 0xcc);
        bytes[5..7].copy_from_slice(&[0x06, 0x07]); // not instructions in 64-bit mode
        bytes.extend([0xf3, 0x0f, 0x1e, 0xfa]);
        bytes.extend(crate::asm_x86::assemble("jmp qword ptr [rip+0x9000]", 0x1024, 64).unwrap());
        let mem = Mem { code: bytes, data: vec![0; 16], imports: vec![(0x9000, "abort")] };
        let a = analyse(&mem, crate::Arch::X86_64, 64);
        assert_eq!(a.functions[a.by_start[&0x1020]].thunk_slot, Some(0x9000));
        let first = &a.functions[a.by_start[&0x1000]];
        assert_eq!((first.instructions, first.end), (1, 0x1005), "nothing follows a call that does not return");
    }

    #[test]
    fn aarch64_import_stubs_are_thunks() {
        // adrp x16, 0x9000 ; ldr x17, [x16, #8] ; add x16, x16, #8 ; br x17, plain and behind `bti c`.
        let stub = [0x9000_0050u32, 0xf940_0611, 0x9100_2210, 0xd61f_0220];
        for bti in [false, true] {
            let words: Vec<u32> = bti.then_some(0xd503_245f).into_iter().chain(stub).collect();
            let mem =
                Mem { code: words.iter().flat_map(|w| w.to_le_bytes()).collect(), data: vec![0; 16], imports: vec![(0x9008, "free")] };
            let a = analyse(&mem, crate::Arch::Arm64, 0);
            assert_eq!(a.functions[0].thunk_slot, Some(0x9008), "bti: {bti}");
        }
    }
}
