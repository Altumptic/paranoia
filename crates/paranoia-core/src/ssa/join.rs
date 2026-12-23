//! Conditions made of several compares.
//!
//! A conditional compare (`ccmp`, `cmpne`) keeps the outcome of an earlier compare when it does not run. The lifters
//! write its operands as conditional values, which is exact and hard to read:
//! `x = a != 5 ? b : a; y = a != 5 ? 7 : 5; if (x != y)`. This pass turns a test of such a pair into
//! `a != 5 && b != 7`, and folds conditional values that test one condition twice (`movgt` followed by `movle`).

use std::collections::HashMap;

use super::lower::{choose, invert, Cond};
use super::{Block, Expr, Kind, Select, Var};

type Value = (Var, u32);

/// The conditional values of a function: where each is computed, and its parts.
type Selects = HashMap<Value, ((usize, usize), Select)>;

/// `class` names the C variable a value shares with others; `None` when it has one of its own.
pub(super) fn conditions(blocks: &mut [Block], class: &dyn Fn(Value) -> Option<Value>, bits: u32) {
    let mut selects = Selects::new();
    for (i, b) in blocks.iter().enumerate() {
        for (j, s) in b.stmts.iter().enumerate() {
            if let Kind::Assign { def, ver, expr: Expr::Select(e), .. } = &s.kind {
                if !e.test {
                    selects.insert((*def, *ver), ((i, j), (**e).clone()));
                }
            }
        }
    }
    if selects.is_empty() {
        return;
    }
    for i in 0..blocks.len() {
        for j in 0..blocks[i].stmts.len() {
            let mut kind = blocks[i].stmts[j].kind.clone();
            let pass = Pass { selects: &selects, blocks, class, bits, at: (i, j) };
            if let Kind::Flags { test: false, a, b } = &mut kind {
                let Some(Kind::Branch { cond: Some(cc), .. }) = blocks[i].stmts.get(j + 1).map(|s| &s.kind) else { continue };
                if let Some(e) = pass.joined(cc, a, b, 0) {
                    (*a, *b) = (e, Expr::Const(0));
                    blocks[i].stmts[j].kind = kind;
                    if let Kind::Branch { cond, .. } = &mut blocks[i].stmts[j + 1].kind {
                        *cond = Some("ne".into());
                    }
                }
                continue;
            }
            let mut changed = false;
            kind.exprs_mut(&mut |e| changed |= pass.simplify(e));
            if changed {
                blocks[i].stmts[j].kind = kind;
            }
        }
    }
}

struct Pass<'a> {
    selects: &'a Selects,
    blocks: &'a [Block],
    class: &'a dyn Fn(Value) -> Option<Value>,
    bits: u32,
    /// The statement being rewritten.
    at: (usize, usize),
}

impl Pass<'_> {
    /// The conditional value `e` stands for, when its parts can be read here: no variable they are in has changed since.
    fn select(&self, e: &Expr) -> Option<&Select> {
        let Expr::Use(v, n) = e else { return None };
        let ((block, index), s) = self.selects.get(&(*v, *n))?;
        let mut reads = Vec::new();
        [&s.a, &s.b, &s.then, &s.otherwise].into_iter().for_each(|e| e.uses(&mut reads));
        let shared: Vec<Value> = reads.into_iter().filter_map(self.class).collect();
        let still = shared.is_empty()
            || *block == self.at.0
                && *index < self.at.1
                && self.blocks[*block].stmts[index + 1..self.at.1].iter().all(|t| {
                    let mut same = false;
                    t.kind.clone().defs_mut(&mut |v, n| same |= (self.class)((*v, *n)).is_some_and(|c| shared.contains(&c)));
                    !same
                });
        still.then_some(s)
    }

    /// `cc` on `a` and `b` as conditions joined by `&&` and `||`, when the two are the operands of a conditional compare.
    fn joined(&self, cc: &str, a: &Expr, b: &Expr, depth: u8) -> Option<Expr> {
        let (x, y) = (self.select(a)?, self.select(b)?);
        if depth > 4 || x.cc != y.cc || x.a != y.a || x.b != y.b {
            return None;
        }
        // What the condition is when the second compare did not run.
        let kept = outcome(cc, &x.otherwise, &y.otherwise, x, self.bits)?;
        let second = self.condition(cc, &x.then, &y.then, depth + 1);
        let first = self.condition(&if kept { invert(&x.cc) } else { x.cc.clone() }, &x.a, &x.b, depth + 1);
        Some(Expr::Bin(if kept { "||" } else { "&&" }, Box::new(first), Box::new(second)))
    }

    fn condition(&self, cc: &str, a: &Expr, b: &Expr, depth: u8) -> Expr {
        self.joined(cc, a, b, depth)
            .unwrap_or_else(|| choose(&Cond { cc: cc.into(), a: a.clone(), b: b.clone() }, Expr::Const(1), Expr::Const(0)))
    }

    /// Rewrites the conditional values inside `e`; whether anything changed.
    fn simplify(&self, e: &mut Expr) -> bool {
        match e {
            Expr::Bin(_, a, b) => self.simplify(a) | self.simplify(b),
            Expr::Un(_, a) | Expr::Load(_, a) => self.simplify(a),
            Expr::Select(s) if !s.test => {
                let mut changed = self.simplify(&mut s.then) | self.simplify(&mut s.otherwise);
                // The other value is conditional too, on the same condition or its opposite: only one of its sides is left.
                if let Some(o) = self.select(&s.otherwise) {
                    if o.a == s.a && o.b == s.b {
                        if o.cc == s.cc {
                            s.otherwise = o.otherwise.clone();
                            changed = true;
                        } else if o.cc == invert(&s.cc) {
                            s.otherwise = o.then.clone();
                            changed = true;
                        }
                    }
                }
                if let Some(joined) = self.joined(&s.cc, &s.a, &s.b, 0) {
                    (s.a, s.b, s.cc) = (joined, Expr::Const(0), "ne".into());
                    changed = true;
                }
                changed
            }
            _ => false,
        }
    }
}

/// Whether `cc` holds for `p` and `q`, the operands left in place when the condition of `s` is false: from their values, or
/// because they are the operands of that condition.
fn outcome(cc: &str, p: &Expr, q: &Expr, s: &Select, bits: u32) -> Option<bool> {
    if let (Expr::Const(p), Expr::Const(q)) = (p, q) {
        let (signed, unsigned) = if bits == 32 {
            ((*p as i32).cmp(&(*q as i32)), (*p as u32).cmp(&(*q as u32)))
        } else {
            (p.cmp(q), (*p as u64).cmp(&(*q as u64)))
        };
        return match cc {
            "s" => Some(p.wrapping_sub(*q) < 0),
            "ns" => Some(p.wrapping_sub(*q) >= 0),
            _ => orders(cc).map(|(set, kind)| set.contains(&if kind == Some(false) { unsigned } else { signed })),
        };
    }
    if *p != s.a || *q != s.b {
        return None;
    }
    // The orders of the two that are left, and whether the condition holds in all of them or in none.
    let ((tested, a), (set, b)) = (orders(&s.cc)?, orders(cc)?);
    if a.is_some() && b.is_some() && a != b {
        return None;
    }
    use std::cmp::Ordering::{Equal, Greater, Less};
    let left: Vec<bool> = [Less, Equal, Greater].into_iter().filter(|o| !tested.contains(o)).map(|o| set.contains(&o)).collect();
    let first = *left.first()?;
    left.iter().all(|x| *x == first).then_some(first)
}

/// The orders in which a condition holds, and whether it compares signed values (`None`: it does not matter).
fn orders(cc: &str) -> Option<(&'static [std::cmp::Ordering], Option<bool>)> {
    use std::cmp::Ordering::{Equal, Greater, Less};
    Some(match cc {
        "e" => (&[Equal], None),
        "ne" => (&[Less, Greater], None),
        "l" => (&[Less], Some(true)),
        "le" => (&[Less, Equal], Some(true)),
        "g" => (&[Greater], Some(true)),
        "ge" => (&[Greater, Equal], Some(true)),
        "b" => (&[Less], Some(false)),
        "be" => (&[Less, Equal], Some(false)),
        "a" => (&[Greater], Some(false)),
        "ae" => (&[Greater, Equal], Some(false)),
        _ => return None,
    })
}
