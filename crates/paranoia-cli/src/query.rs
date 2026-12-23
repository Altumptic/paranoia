//! `paranoia query`: stable, machine-readable answers for other tools (the REA
//! provider uses it). Every answer is one JSON object:
//!
//! ```json
//! {"format":"paranoia-query/1","file":{"sha256":"…","name":"…","format":"pe","arch":"x86_64","bits":64,"entry":"0x401000"},"result":…}
//! ```
//!
//! `file.sha256` lets the caller check that the bytes it asked about are the
//! bytes that were analysed. Addresses are strings, `0x` and lowercase hex with
//! no leading zeros, so they survive JSON parsers that turn numbers into doubles.
//! A selector that names nothing gives `"result": null`, not an error.
//!
//! Changing a field's meaning or removing one needs a new `format` version.

use std::path::PathBuf;

use anyhow::Result;
use paranoia_core::{Binary, XrefKind};
use serde_json::{json, Value};

pub const FORMAT: &str = "paranoia-query/1";
const MAX_BYTES_READ: usize = 65_536;

fn hex(v: u64) -> String {
    format!("{v:#x}")
}

/// `0x…` is an address; anything else is a function, export or import name.
/// (Unlike the other commands, a bare word is never read as hex: `add` is a name.)
fn resolve(b: &Binary, sel: &str) -> Option<u64> {
    if let Some(h) = sel.strip_prefix("0x").or_else(|| sel.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).ok();
    }
    b.functions()
        .into_iter()
        .find(|f| f.name == sel)
        .map(|f| f.address)
        .or_else(|| b.info().exports.iter().find(|e| e.name == sel).map(|e| e.address))
        .or_else(|| b.info().imports.iter().find(|i| i.name == sel && i.address != 0).map(|i| i.address))
}

fn inventory(b: &Binary) -> Value {
    let functions: Vec<Value> = b
        .functions()
        .iter()
        .map(|f| {
            json!({
                "address": hex(f.address),
                "name": f.name,
                "size": f.size,
                "instructions": f.instructions,
                "thunk": f.is_import_thunk,
                "library": f.library,
            })
        })
        .collect();
    let imports: Vec<Value> = b
        .info()
        .imports
        .iter()
        .filter(|i| i.address != 0)
        .map(|i| json!({ "address": hex(i.address), "name": i.name, "library": i.library }))
        .collect();
    let strings: Vec<Value> = b
        .strings()
        .iter()
        .map(|s| {
            json!({
                "address": s.address.map(hex),
                "offset": hex(s.offset),
                "value": s.value,
                "encoding": s.encoding,
                "xrefs": s.xrefs,
            })
        })
        .collect();
    let pairs = |edges: Vec<(u64, u64)>| -> Vec<Value> { edges.into_iter().map(|(from, to)| json!([hex(from), hex(to)])).collect() };
    json!({
        "functions": functions,
        "imports": imports,
        "strings": strings,
        "calls": pairs(b.call_edges()),
        "tail_calls": pairs(b.tail_call_edges()),
    })
}

fn function(b: &mut Binary, sel: &str) -> Value {
    let Some(va) = resolve(b, sel) else { return Value::Null };
    let Some(f) = b.function_at(va) else { return Value::Null };
    let pseudocode = b.pseudocode(f.address).map(|p| {
        let mut out = String::new();
        for l in &p.lines {
            out.push_str(&"    ".repeat(l.indent as usize));
            out.extend(l.tokens.iter().map(|t| t.t.as_str()));
            out.push('\n');
        }
        out
    });
    let assembly = b.function_graph(f.address).map(|g| {
        let mut blocks = g.blocks;
        blocks.sort_by_key(|blk| blk.start);
        let mut out = String::new();
        for blk in &blocks {
            for i in &blk.instructions {
                if let Some(l) = &i.label {
                    out.push_str(l);
                    out.push_str(":\n");
                }
                let ops: String = i.operands.iter().map(|t| t.t.as_str()).collect();
                let comment = i.user_comment.as_ref().or(i.comment.as_ref()).map(|c| format!("  ; {c}")).unwrap_or_default();
                out.push_str(&format!("{:#x}  {:<8} {}{}\n", i.address, i.mnemonic, ops, comment).replace("  \n", "\n"));
            }
        }
        out
    });
    json!({
        "address": hex(f.address),
        "name": f.name,
        "size": f.size,
        "pseudocode": pseudocode,
        "assembly": assembly,
    })
}

fn xrefs(b: &Binary, sel: &str) -> Value {
    let Some(va) = resolve(b, sel) else { return Value::Null };
    let refs: Vec<Value> = b
        .xrefs_to(va)
        .iter()
        .map(|x| {
            json!({
                "from": hex(x.from),
                "kind": match x.kind { XrefKind::Call => "call", XrefKind::Jump => "jump", XrefKind::Data => "data" },
                "function": x.function.map(hex),
            })
        })
        .collect();
    json!({ "address": hex(va), "references": refs })
}

fn info(b: &Binary) -> Value {
    let i = b.info();
    let sections: Vec<Value> = i
        .sections
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "segment": s.segment,
                "address": hex(s.vaddr),
                "vsize": s.vsize,
                "offset": hex(s.offset),
                "raw_size": s.raw_size,
                "perms": s.perms.to_string(),
                "entropy": s.entropy,
            })
        })
        .collect();
    json!({
        "file_size": i.file_size,
        "kind": i.kind,
        "endian": i.endian,
        "image_base": hex(i.image_base),
        "entropy": i.entropy,
        "hashes": i.hashes,
        "libraries": i.libraries,
        "mitigations": i.mitigations,
        "headers": i.headers,
        "warnings": i.warnings,
        "toolchain": i.toolchain,
        "sections": sections,
    })
}

fn triage(b: &Binary) -> Value {
    let r = b.triage();
    let capabilities: Vec<Value> = r
        .capabilities
        .iter()
        .map(|c| {
            let matches: Vec<Value> = c
                .matches
                .iter()
                .map(|m| {
                    json!({
                        "name": m.name,
                        "library": m.library,
                        "address": hex(m.address),
                        "callers": m.callers,
                    })
                })
                .collect();
            json!({ "category": c.category, "severity": c.severity, "matches": matches })
        })
        .collect();
    let top_strings: Vec<Value> = r
        .top_strings
        .iter()
        .map(|s| {
            json!({
                "address": s.address.map(hex),
                "offset": hex(s.offset),
                "value": s.value,
                "xrefs": s.xrefs,
                "tags": s.tags,
            })
        })
        .collect();
    let top_functions: Vec<Value> = r
        .top_functions
        .iter()
        .map(|f| {
            json!({
                "address": hex(f.address),
                "name": f.name,
                "size": f.size,
                "instructions": f.instructions,
                "xrefs": f.xrefs,
                "capabilities": f.capabilities,
                "callees": f.callees,
                "strings": f.strings,
            })
        })
        .collect();
    json!({
        "toolchain": r.toolchain,
        "packer": r.packer,
        "functions": r.functions,
        "capabilities": capabilities,
        "top_strings": top_strings,
        "top_functions": top_functions,
    })
}

fn cfg(b: &Binary, sel: &str) -> Value {
    let Some(va) = resolve(b, sel) else { return Value::Null };
    let Some(g) = b.function_graph(va) else { return Value::Null };
    let blocks: Vec<Value> = g
        .blocks
        .iter()
        .map(|blk| {
            let insns: Vec<Value> = blk
                .instructions
                .iter()
                .map(|i| {
                    let ops: String = i.operands.iter().map(|t| t.t.as_str()).collect();
                    json!({
                        "address": hex(i.address),
                        "size": i.size,
                        "mnemonic": i.mnemonic,
                        "operands": ops,
                        "bytes": i.bytes,
                        "comment": i.user_comment.as_ref().or(i.comment.as_ref()),
                    })
                })
                .collect();
            let edges: Vec<Value> = blk.succs.iter().map(|e| json!({ "to": hex(e.to), "kind": e.kind })).collect();
            json!({ "start": hex(blk.start), "end": hex(blk.end), "instructions": insns, "edges": edges })
        })
        .collect();
    json!({ "address": hex(g.address), "name": g.name, "blocks": blocks })
}

fn read_bytes(b: &Binary, target: &str, length: usize) -> Value {
    let len = length.min(MAX_BYTES_READ);
    let (va, offset) = if let Some(off_s) = target.strip_prefix("offset:") {
        let h = off_s.strip_prefix("0x").or_else(|| off_s.strip_prefix("0X")).unwrap_or(off_s);
        let Ok(off) = u64::from_str_radix(h, 16) else { return Value::Null };
        (b.offset_to_va(off), off)
    } else if let Some(va) = resolve(b, target) {
        let Some(off) = b.va_to_offset(va) else { return Value::Null };
        (Some(va), off)
    } else {
        return Value::Null;
    };
    let slice = b.read(offset, len);
    let hex_bytes: String = slice.iter().map(|x| format!("{x:02x}")).collect();
    let ascii: String = slice.iter().map(|&c| if (0x20..=0x7e).contains(&c) { c as char } else { '.' }).collect();
    json!({
        "address": va.map(hex),
        "offset": hex(offset),
        "length": slice.len(),
        "hex": hex_bytes,
        "ascii": ascii,
    })
}

fn types(b: &Binary) -> Value {
    use paranoia_core::TypeSource;
    let tv = b.type_view();
    let hits = tv.search("", 500);
    let mut structs = Vec::new();
    let mut enums = Vec::new();
    for h in hits {
        if h.kind == "struct" {
            if let Some(def) = tv.struct_def(&h.name) {
                structs.push(json!({ "origin": h.origin, "def": def }));
            }
        } else if let Some(def) = tv.enum_def(&h.name) {
            enums.push(json!({ "origin": h.origin, "def": def }));
        }
    }
    json!({ "structs": structs, "enums": enums })
}

fn annotations(b: &Binary) -> Value {
    let a = b.annotations();
    let hex_map = |m: &std::collections::BTreeMap<u64, String>| -> serde_json::Map<String, Value> {
        m.iter().map(|(k, v)| (hex(*k), Value::String(v.clone()))).collect()
    };
    let noreturn: Vec<String> = a.noreturn_functions.iter().copied().map(hex).collect();
    json!({
        "names": hex_map(&a.names),
        "comments": hex_map(&a.comments),
        "prototypes": hex_map(&a.protos),
        "bookmarks": hex_map(&a.bookmarks),
        "noreturn_functions": noreturn,
        "types": a.types,
    })
}

pub enum What {
    Inventory,
    Function(String),
    Xrefs(String),
    Info,
    Triage,
    Cfg(String),
    Bytes(String, usize),
    Types,
    Annotations,
}

fn load_workspace(b: &mut Binary, workspace: Option<PathBuf>) {
    let Some(ws) = workspace else { return };
    let explicit = !ws.as_os_str().is_empty();
    let path = if explicit {
        ws
    } else if let Some(p) = super::mcp::default_workspace().filter(|p| p.exists()) {
        p
    } else {
        return;
    };
    match paranoia_db::Store::open(&path) {
        Ok(store) => {
            let sha = b.info().hashes.sha256.clone();
            if let Ok(Some(val)) = store.annotations(&sha) {
                if let Ok(ann) = serde_json::from_value::<paranoia_core::Annotations>(val) {
                    b.set_annotations(ann);
                }
            }
        }
        Err(e) => {
            eprintln!("warning: could not open workspace {} ({e}); continuing without saved annotations", path.display());
        }
    }
}

/// Runs one query and prints its answer as one line of JSON.
pub fn run(file: &PathBuf, workspace: Option<PathBuf>, what: What) -> Result<()> {
    let mut b = super::open(file)?;
    b.analyze();
    load_workspace(&mut b, workspace);
    let i = b.info();
    let header = json!({
        "sha256": i.hashes.sha256,
        "name": i.file_name,
        "format": i.format,
        "arch": i.arch,
        "bits": i.bits,
        "entry": hex(i.entry),
    });
    let result = match what {
        What::Inventory => inventory(&b),
        What::Function(sel) => function(&mut b, &sel),
        What::Xrefs(sel) => xrefs(&b, &sel),
        What::Info => info(&b),
        What::Triage => triage(&b),
        What::Cfg(sel) => cfg(&b, &sel),
        What::Bytes(target, len) => read_bytes(&b, &target, len),
        What::Types => types(&b),
        What::Annotations => annotations(&b),
    };
    println!("{}", serde_json::to_string(&json!({ "format": FORMAT, "file": header, "result": result }))?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Binary {
        let exe = ["C:/Windows/System32/notepad.exe", "/bin/gzip", "/bin/ls", "/usr/bin/true"]
            .iter()
            .map(std::path::PathBuf::from)
            .find(|p| p.is_file())
            .unwrap_or_else(|| std::env::current_exe().unwrap());
        let mut b = Binary::load("sample", std::fs::read(exe).unwrap()).unwrap();
        b.analyze();
        b
    }

    fn is_addr(v: &Value) -> bool {
        v.as_str().is_some_and(|s| {
            s.starts_with("0x")
                && s.len() > 2
                && s[2..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                && (s == "0x0" || !s[2..].starts_with('0'))
        })
    }

    #[test]
    fn inventory_function_and_xrefs_keep_the_contract() {
        let mut b = sample();
        let inv = inventory(&b);
        let funcs = inv["functions"].as_array().unwrap();
        assert!(!funcs.is_empty());
        assert!(funcs.iter().all(|f| is_addr(&f["address"]) && f["name"].is_string()));
        let starts: std::collections::HashSet<&str> = funcs.iter().filter_map(|f| f["address"].as_str()).collect();
        for c in inv["calls"].as_array().unwrap().iter().chain(inv["tail_calls"].as_array().unwrap()) {
            assert!(is_addr(&c[0]) && is_addr(&c[1]));
            assert!(starts.contains(c[0].as_str().unwrap()), "a call edge starts at a function: {c}");
        }
        // The first function by address answers by address and by name, with the same entry.
        let first = funcs.iter().find(|f| f["thunk"] == false).unwrap();
        let (addr, name) = (first["address"].as_str().unwrap().to_string(), first["name"].as_str().unwrap().to_string());
        let by_addr = function(&mut b, &addr);
        assert_eq!(by_addr["address"], addr.as_str());
        assert!(by_addr["assembly"].as_str().is_some_and(|a| a.contains(&addr)));
        assert_eq!(function(&mut b, &name)["address"], addr.as_str());
        // Nothing there: null, not an error. A bare word is a name, never hex.
        assert!(function(&mut b, "0x1").is_null());
        assert!(function(&mut b, "add").is_null() || function(&mut b, "add")["name"] == "add");
        let x = xrefs(&b, &addr);
        assert!(x["references"].as_array().unwrap().iter().all(|r| is_addr(&r["from"])));

        // New queries preserve hex-string address formatting.
        let inf = info(&b);
        assert!(is_addr(&inf["image_base"]));
        assert!(inf["toolchain"]["language"].is_string());
        let tr = triage(&b);
        assert!(tr["packer"]["level"].is_string());
        assert!(tr["functions"]["total"].as_u64().unwrap() > 0);
        let g = cfg(&b, &addr);
        assert_eq!(g["address"], addr.as_str());
        assert!(!g["blocks"].as_array().unwrap().is_empty());
        let raw = read_bytes(&b, "offset:0x0", 16);
        assert_eq!(raw["length"], 16);
        assert_eq!(raw["hex"].as_str().unwrap().len(), 32);
        assert!(types(&b)["structs"].is_array());
        assert!(annotations(&b)["names"].is_object());
    }
}
