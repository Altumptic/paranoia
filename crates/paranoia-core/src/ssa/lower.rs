//! What the lifters for register machines share (ARM, RISC-V, MIPS, PowerPC): expression helpers, instructions
//! that run under a condition, and the compare that a later branch or conditional move reads.
//!
//! **Compares are values.** A lifter writes the two operands of a compare into hidden variables
//! ([`FLAG_A`] / [`FLAG_B`], or a pair per PowerPC condition field). A branch or a conditional instruction reads
//! them from there, so it does not matter that a register the compare read has changed since, or that the compare
//! is in another block. When nothing in between changed, copy propagation puts the operands back.
//!
//! **Conditional instructions** become a conditional value when all they do is set a register, and otherwise a
//! block of their own that a branch jumps over.

use std::collections::{BTreeMap, HashMap};

use super::{Expr, Kind, Select, Stmt, Var, RSP};
use crate::model::{Edge, EdgeKind};
use crate::switch::Switch;

/// The hidden variables with the operands of the last compare.
pub(super) const FLAG_A: Var = super::SHADOW_A;
pub(super) const FLAG_B: Var = super::SHADOW_B;
/// The carry flag, as 0 or 1.
pub(super) const CARRY: Var = 36;
/// A value one instruction needs between two of its own steps (`umull` whose result register is also a source).
pub(super) const TEMP: Var = 37;
/// The index of a jump table, taken where the range check reads it.
const SWITCH: Var = 60;

pub(super) fn bin(op: &'static str, a: Expr, b: Expr) -> Expr {
    Expr::Bin(op, Box::new(a), Box::new(b))
}

pub(super) fn un(op: &'static str, a: Expr) -> Expr {
    Expr::Un(op, Box::new(a))
}

pub(super) fn use_of(v: Var) -> Expr {
    Expr::Use(v, 0)
}

/// `e + off`, folded into an existing `base ± k` so stack slots stay `sp ± d`.
pub(super) fn plus(e: Expr, off: i64) -> Expr {
    let (base, k) = match e {
        Expr::Const(c) => return Expr::Const(c.wrapping_add(off)),
        Expr::Bin("+", b, k) if matches!(*k, Expr::Const(_)) => (*b, k),
        Expr::Bin("-", b, k) if matches!(*k, Expr::Const(_)) => {
            let Expr::Const(v) = *k else { unreachable!() };
            (*b, Box::new(Expr::Const(-v)))
        }
        e => (e, Box::new(Expr::Const(0))),
    };
    let total = match *k {
        Expr::Const(v) => v.wrapping_add(off),
        _ => off,
    };
    match total {
        0 => base,
        v if v < 0 => bin("-", base, Expr::Const(v.wrapping_neg())),
        v => bin("+", base, Expr::Const(v)),
    }
}

/// `cc` holds after comparing `a` with `b`: 1, else 0.
pub(super) fn truth(cc: &str, a: Expr, b: Expr) -> Expr {
    choose(&Cond { cc: cc.into(), a, b }, Expr::Const(1), Expr::Const(0))
}

pub(super) fn choose(c: &Cond, then: Expr, otherwise: Expr) -> Expr {
    Expr::Select(Box::new(Select { cc: c.cc.clone(), test: false, a: c.a.clone(), b: c.b.clone(), then, otherwise }))
}

/// `x` rotated left by a constant, in `width` bits (`x` is zero-extended).
pub(super) fn rotl(x: Expr, by: u32, width: u32) -> Expr {
    match by % width {
        0 => x,
        n => bin("|", bin("<<", x.clone(), Expr::Const(i64::from(n))), bin(">>", x, Expr::Const(i64::from(width - n)))),
    }
}

/// The bytes of the low `bytes` bytes of `x`, in the opposite order.
pub(super) fn byte_swap(x: &Expr, bytes: i64) -> Expr {
    let part = |k: i64| {
        let low = if k == 0 { x.clone() } else { bin(">>", x.clone(), Expr::Const(8 * k)) };
        let byte = bin("&", low, Expr::Const(0xff));
        match bytes - 1 - k {
            0 => byte,
            up => bin("<<", byte, Expr::Const(8 * up)),
        }
    };
    (1..bytes).fold(part(0), |e, k| bin("|", e, part(k)))
}

/// What an instruction runs under: the condition `cc` (x86 names) on `a` compared with `b`.
#[derive(Clone, Debug)]
pub(super) struct Cond {
    pub cc: String,
    pub a: Expr,
    pub b: Expr,
}

impl Cond {
    pub fn flags(cc: &str) -> Cond {
        Cond { cc: cc.into(), a: use_of(FLAG_A), b: use_of(FLAG_B) }
    }
}

/// The opposite of a condition. One without a name here (a floating-point compare) gets or loses `not_`.
pub(super) fn invert(cc: &str) -> String {
    let known = match cc {
        "e" => "ne",
        "ne" => "e",
        "b" => "ae",
        "ae" => "b",
        "l" => "ge",
        "ge" => "l",
        "a" => "be",
        "be" => "a",
        "g" => "le",
        "le" => "g",
        "s" => "ns",
        "ns" => "s",
        "o" => "no",
        "no" => "o",
        other => return other.strip_prefix("not_").map_or_else(|| format!("not_{other}"), str::to_string),
    };
    known.to_string()
}

/// One lifted instruction.
#[derive(Clone, Debug)]
pub(super) struct Item {
    pub address: u64,
    /// Where the next instruction starts.
    pub next: u64,
    pub kinds: Vec<Kind>,
    pub under: Option<Cond>,
}

pub(super) fn assign(def: Var, width: u8, expr: Expr) -> Kind {
    Kind::Assign { def, ver: 0, expr, width }
}

/// The two statements of a conditional jump: the compare it reads and the jump.
pub(super) fn jump_if(c: Cond, target: Option<u64>) -> [Kind; 2] {
    [Kind::Flags { test: false, a: c.a, b: c.b }, Kind::Branch { cond: Some(c.cc), uses: Vec::new(), target }]
}

fn has_load(e: &Expr) -> bool {
    match e {
        Expr::Load(..) => true,
        Expr::Bin(_, a, b) => has_load(a) || has_load(b),
        Expr::Un(_, a) => has_load(a),
        Expr::Select(s) => [&s.a, &s.b, &s.then, &s.otherwise].into_iter().any(has_load),
        _ => false,
    }
}

/// Whether all an instruction does is set registers other than the stack pointer, from registers.
fn is_value(kinds: &[Kind]) -> bool {
    kinds.len() == 1 && matches!(&kinds[0], Kind::Assign { def, expr, .. } if *def != RSP && !has_load(expr))
}

/// Whether the instructions after this one, under the same condition, are not part of its run.
fn ends_run(i: &Item) -> bool {
    i.kinds.iter().any(|k| match k {
        Kind::Assign { def, .. } => [FLAG_A, FLAG_B, CARRY].contains(def),
        Kind::Return { .. } | Kind::Branch { .. } => true,
        // (a call leaves the flags undefined)
        Kind::Call { .. } => true,
        _ => false,
    })
}

/// A jump table of a function: the register its range check tests, in the lifter's numbering.
pub(super) struct Table {
    pub var: Var,
    pub capture: u64,
    pub jump: u64,
    pub load: Option<u64>,
    pub sum: Option<u64>,
}

/// The tables of a function with their registers renamed to the lifter's variables.
pub(super) fn lifted_tables(tables: &[Switch], var: impl Fn(u8) -> Var) -> Vec<Table> {
    tables
        .iter()
        .filter_map(|t| t.index)
        .map(|i| Table { var: var(i.reg), capture: i.capture, jump: i.jump, load: i.load, sum: i.sum })
        .collect()
}

/// Makes each jump through a recovered table read its index instead of the address it computes, in the form the C
/// generator writes as `switch (index)`: the argument registers (it may still be a tail call), then the index.
pub(super) fn apply_tables(blocks: &mut Items, tables: &[Table], args: &[Var], width: u8) {
    for t in tables {
        let jumps = blocks.values().any(|(items, _)| items.iter().any(|i| i.address == t.jump));
        if !jumps {
            continue;
        }
        let Some(i) = blocks.values_mut().flat_map(|(items, _)| items).find(|i| i.address == t.capture) else { continue };
        i.kinds.insert(0, assign(SWITCH, width, use_of(t.var)));
        // The entry read from the table is only an address. Where its register is the return register (MIPS `v0`),
        // the read would otherwise stay in the code.
        for i in blocks.values_mut().flat_map(|(items, _)| items).filter(|i| [t.load, t.sum].contains(&Some(i.address))) {
            i.kinds.clear();
        }
        // Everything the jump instruction does is the jump: what it computed the address with is no longer read. (On
        // MIPS the instruction is two items around its delay slot.) The return register is not passed on either: it
        // often holds the loaded entry.
        let mut at: Vec<&mut Item> = blocks.values_mut().flat_map(|(items, _)| items).filter(|i| i.address == t.jump).collect();
        let Some(last) = at.pop() else { continue };
        at.into_iter().for_each(|i| i.kinds.clear());
        let uses = args.iter().copied().chain([SWITCH]).map(use_of).collect();
        last.kinds = vec![Kind::Branch { cond: None, uses, target: None }];
    }
}

pub(super) type Lowered = BTreeMap<u64, (Vec<Stmt>, Vec<Edge>)>;

/// Lifted blocks: start → (instructions, edges).
pub(super) type Items = BTreeMap<u64, (Vec<Item>, Vec<Edge>)>;

/// Turns lifted instructions into statements, giving instructions under a condition a block of their own where a
/// conditional value does not do.
pub(super) fn lower(blocks: Items) -> Lowered {
    let mut out = Lowered::new();
    for (start, (items, edges)) in blocks {
        let (mut at, mut stmts) = (start, Vec::new());
        let mut k = 0;
        let mut closed = false;
        while k < items.len() {
            let i = &items[k];
            let Some(c) = &i.under else {
                push(&mut stmts, i.address, i.kinds.clone());
                k += 1;
                continue;
            };
            // The run of instructions under this condition, up to one that changes the flags or leaves.
            let mut end = k + 1;
            while end < items.len()
                && !ends_run(&items[end - 1])
                && items[end].under.as_ref().is_some_and(|d| d.cc == c.cc && d.a == c.a && d.b == c.b)
            {
                end += 1;
            }
            // One or two conditional values read well as values; a longer run, or one that does more, is an `if`.
            if end - k < 3 && items[k..end].iter().all(|i| is_value(&i.kinds)) {
                let mut kinds = i.kinds.clone();
                if let Kind::Assign { def, expr, .. } = &mut kinds[0] {
                    *expr = choose(c, expr.clone(), use_of(*def));
                }
                push(&mut stmts, i.address, kinds);
                k += 1;
                continue;
            }
            let next = items[end - 1].next;
            let leaves = matches!(items[end - 1].kinds.last(), Some(Kind::Return { .. } | Kind::Branch { cond: None, .. }));
            let skip = Cond { cc: invert(&c.cc), ..c.clone() };
            // The instruction after the run: the rest of this block, or the block it falls into.
            let last = end == items.len();
            let after =
                if last { edges.iter().find(|e| matches!(e.kind, EdgeKind::Fall | EdgeKind::False)).map_or(next, |e| e.to) } else { next };
            if i.address == at && stmts.is_empty() {
                // The run starts the block: the test takes the block's own address, the run the next free one.
                // (An address inside the first instruction: no other block starts there.)
                push(&mut stmts, i.address, jump_if(skip, Some(after)).to_vec());
                let body = i.address + 1;
                out.insert(at, (std::mem::take(&mut stmts), split(after, body)));
                at = body;
            } else {
                push(&mut stmts, i.address, jump_if(skip, Some(after)).to_vec());
                out.insert(at, (std::mem::take(&mut stmts), split(after, i.address)));
                at = i.address;
            }
            for j in &items[k..end] {
                push(&mut stmts, j.address, j.kinds.clone());
            }
            let body_edges = if leaves {
                match items[end - 1].kinds.last() {
                    Some(Kind::Branch { target: Some(t), .. }) => vec![Edge { to: *t, kind: EdgeKind::Uncond }],
                    // a jump table under a condition
                    _ => edges.iter().filter(|e| e.kind == EdgeKind::Case).cloned().collect(),
                }
            } else {
                vec![Edge { to: after, kind: EdgeKind::Fall }]
            };
            out.insert(at, (std::mem::take(&mut stmts), body_edges));
            at = after;
            k = end;
            if last {
                closed = true;
            }
        }
        if !closed {
            out.insert(at, (stmts, edges));
        }
    }
    out
}

fn split(taken: u64, fall: u64) -> Vec<Edge> {
    vec![Edge { to: taken, kind: EdgeKind::True }, Edge { to: fall, kind: EdgeKind::False }]
}

fn push(stmts: &mut Vec<Stmt>, address: u64, kinds: Vec<Kind>) {
    for kind in kinds {
        let flags = matches!(kind, Kind::Flags { .. });
        stmts.push(Stmt { address, kind, dead: false, flags, push: false });
    }
}

/// How the operands in a compare's hidden variables may be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Compared {
    /// `cmp a, b`: every condition.
    Both,
    /// Two floating-point values compared (AArch64 `fcmp`): every condition but the overflow ones.
    Float,
    /// Compared as signed values (PowerPC `cmpw`).
    Signed,
    /// Compared as unsigned values (PowerPC `cmplw`).
    Unsigned,
    /// A result and 0: equal, not equal and the sign.
    Zero,
    /// The high half of a comparison of two register pairs: only signed less than, and its opposite.
    Less,
    /// Compared on every way here, in different ways: only equal and not equal.
    Equal,
    /// The outcome of a conditional compare that did not run (AArch64 `ccmp` with `nzcv` 4): everything but the carry alone.
    NoCarry,
    /// Not known here: no compare on some way in, or an instruction the lifter does not model.
    Unknown,
}

impl Compared {
    /// What holds when the last compare is one of the two.
    pub fn meet(self, other: Compared) -> Compared {
        let equality =
            |c| matches!(c, Compared::Both | Compared::Float | Compared::Signed | Compared::Zero | Compared::Equal | Compared::NoCarry);
        match (self, other) {
            (a, b) if a == b => a,
            (a, b) if equality(a) && equality(b) => Compared::Equal,
            _ => Compared::Unknown,
        }
    }

    /// The condition `cc` on the last compare. When the compare does not define it, or there is none, the condition is
    /// only named, and prints as `__flags_…`.
    pub fn test(self, cc: &str) -> Cond {
        let cc = match (self, cc) {
            (Compared::Both, cc) => cc,
            // `mi` is less and `pl` is its opposite, as `lo` and `hs` are here (NaN aside)
            (Compared::Float, "s") => "l",
            (Compared::Float, "ns") => "ge",
            (Compared::Float, cc) if cc != "o" && cc != "no" => cc,
            (Compared::Signed | Compared::Zero | Compared::Equal, "e" | "ne") => cc,
            (Compared::Less, "l" | "ge") => cc,
            // against 0 the sign says less than
            (Compared::Signed | Compared::Zero, "s") => "l",
            (Compared::Signed | Compared::Zero, "ns") => "ge",
            (Compared::Signed, "l" | "ge" | "g" | "le") => cc,
            (Compared::NoCarry, cc) if cc != "b" && cc != "ae" => cc,
            (_, cc) => return Cond { cc: format!("nzcv_{cc}"), a: Expr::Const(0), b: Expr::Const(0) },
        };
        Cond::flags(cc)
    }
}

/// The compare each block starts with, by a forward pass: what every way in agrees on.
/// `step` is what a block does to the state.
pub(super) fn reaching<const N: usize>(
    entry: u64,
    edges: &HashMap<u64, Vec<u64>>,
    step: impl Fn(u64, [Compared; N]) -> [Compared; N],
) -> HashMap<u64, [Compared; N]> {
    let mut at: HashMap<u64, [Compared; N]> = HashMap::from([(entry, [Compared::Unknown; N])]);
    let mut work = vec![entry];
    while let Some(b) = work.pop() {
        let out = step(b, at[&b]);
        for s in edges.get(&b).into_iter().flatten() {
            let merged = match at.get(s) {
                None => out,
                Some(old) => std::array::from_fn(|i| old[i].meet(out[i])),
            };
            if at.get(s) != Some(&merged) {
                at.insert(*s, merged);
                work.push(*s);
            }
        }
    }
    at
}

/// Whether an instruction's text names the register it writes first. Kept as text, with that register both read
/// and written, because an instruction without a model may keep part of the old value.
pub(super) fn text_of(text: String, reads: Vec<Var>, writes: Vec<Var>) -> Kind {
    let mut uses: Vec<Expr> = Vec::new();
    for v in reads.into_iter().chain(writes.iter().copied()) {
        if !uses.contains(&use_of(v)) {
            uses.push(use_of(v));
        }
    }
    Kind::Other { text, uses, defs: writes.into_iter().map(|v| (v, 0)).collect() }
}
