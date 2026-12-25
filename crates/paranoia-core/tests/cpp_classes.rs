//! C++ class recovery, checked against what the compiler itself says. The test builds
//! `tests/data/classes.cpp` with clang for Windows (MSVC ABI, with a PDB) and with the host's C++
//! compiler (Itanium ABI), then compares the classes Terrako reads from RTTI and symbols with the
//! names in the PDB and the symbol table. It skips when the compilers are missing, unless
//! `PARANOIA_REQUIRE_CPP` is set (CI sets it).

use std::path::{Path, PathBuf};
use std::process::Command;

use paranoia_core::Binary;

fn source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/classes.cpp")
}

fn out_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("terrako-cpp-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn missing(what: &str) {
    assert!(std::env::var_os("PARANOIA_REQUIRE_CPP").is_none(), "{what} is required (PARANOIA_REQUIRE_CPP is set)");
    eprintln!("skipped: {what} not available");
}

/// Builds the MSVC-ABI test program for `target` (`x86_64` or `i686`); `None` when clang or lld is missing.
fn build_msvc(target: &str, dir: &Path, debug: bool) -> Option<(PathBuf, PathBuf)> {
    let exe = dir.join(format!("classes-{target}{}.exe", if debug { "-dbg" } else { "" }));
    let pdb = exe.with_extension("pdb");
    // The type descriptors point at `type_info`'s vtable, which a program without a runtime lacks.
    let purecall = if target == "i686" { "__purecall" } else { "_purecall" };
    let mut cmd = Command::new("clang++");
    cmd.args([
        &format!("--target={target}-pc-windows-msvc"),
        "-fuse-ld=lld",
        "-nostdlib",
        "-fno-exceptions",
        "-fno-threadsafe-statics",
        "-O1",
    ])
    .args(["-Wl,/entry:start", "-Wl,/subsystem:console", &format!("-Wl,/alternatename:??_7type_info@@6B@={purecall}")]);
    if debug {
        cmd.args(["-g", "-gcodeview", "-Wl,/debug", &format!("-Wl,/pdb:{}", pdb.display())]);
    }
    let status = cmd.arg("-o").arg(&exe).arg(source()).status().ok()?;
    status.success().then_some((exe, pdb))
}

fn names(bin: &Binary) -> Vec<String> {
    let mut v: Vec<String> = bin.classes().iter().map(|c| c.name.clone()).collect();
    v.sort();
    v
}

#[test]
fn msvc_rtti_classes_match_the_pdb() {
    let dir = out_dir();
    for target in ["x86_64", "i686"] {
        // A stripped build first: classes, bases and tables come from RTTI alone.
        let Some((exe, _)) = build_msvc(target, &dir, false) else { return missing("clang++ with lld for Windows targets") };
        let mut bin = Binary::load("classes.exe", std::fs::read(&exe).unwrap()).unwrap();
        bin.analyze();
        let found = names(&bin);
        for want in ["Box<int>", "Logger", "Tracked", "geo::Circle", "geo::Rect", "geo::Square"] {
            assert!(found.iter().any(|n| n == want), "{target}: {want} missing from {found:?}");
        }
        let class = |n: &str| bin.classes().iter().find(|c| c.name == n).unwrap().clone();
        assert_eq!(class("geo::Square").bases, ["geo::Rect", "geo::Shape"], "{target}");
        let tracked = class("Tracked");
        assert_eq!(tracked.bases, ["geo::Rect", "geo::Shape", "Logger"], "{target}");
        assert_eq!(tracked.vtables.len(), 2, "{target}: one table per polymorphic base");
        assert_eq!(tracked.vtables[0].offset, 0);
        assert!(tracked.vtables[1].offset > 0);
        // Every slot is a function after analysis, even though nothing calls it directly.
        let starts: std::collections::HashSet<u64> = bin.functions().iter().map(|f| f.address).collect();
        for c in bin.classes() {
            for t in &c.vtables {
                for m in &t.methods {
                    assert!(starts.contains(m), "{target}: slot {m:#x} of {} is not a function", c.name);
                }
            }
        }

        // The debug build with its PDB: the class a virtual function is named after must be the
        // class the PDB says defines it.
        let (exe, pdb) = build_msvc(target, &dir, true).expect("the debug build");
        let mut bin = Binary::load("classes.exe", std::fs::read(&exe).unwrap()).unwrap();
        bin.analyze();
        let ours: Vec<(u64, String)> = bin
            .classes()
            .iter()
            .flat_map(|c| c.vtables.iter().flat_map(|t| t.methods.iter().copied()))
            .map(|m| (m, bin.name_at(m).unwrap_or_default()))
            .collect();
        bin.load_pdb(std::fs::read(&pdb).unwrap(), true).unwrap();
        let mut checked = 0;
        for (m, our) in &ours {
            let truth = bin.name_at(*m).unwrap_or_default();
            // The pure-virtual stub is the runtime's, not a method; here it also stands in for
            // `type_info`'s table (see build_msvc), so the PDB may give it either name.
            if truth == "_purecall" || truth.contains('`') {
                continue;
            }
            let Some((our_class, _)) = our.rsplit_once("::vfunc_") else { continue };
            let Some((true_class, _)) = truth.rsplit_once("::") else { continue };
            assert_eq!(our_class, true_class, "{target}: {m:#x} named {our}, the PDB says {truth}");
            checked += 1;
        }
        assert!(checked >= 8, "{target}: only {checked} virtual functions compared");
    }
}

/// A stripped position-independent Itanium binary: classes come from `type_info` objects and
/// tables read through the relative relocations. The unstripped twin's symbols are the reference
/// for the class each virtual function is named after.
#[test]
fn itanium_classes_in_a_stripped_pie() {
    let dir = out_dir();
    let exe = dir.join("classes-pie");
    let stripped = dir.join("classes-pie-stripped");
    let built = Command::new("c++")
        .args(["-O1", "-fno-exceptions", "-fno-threadsafe-statics", "-fPIE", "-pie", "-DTERRAKO_HOSTED", "-o"])
        .arg(&exe)
        .arg(source())
        .status()
        .is_ok_and(|s| s.success())
        && Command::new("strip").arg("-o").arg(&stripped).arg(&exe).status().is_ok_and(|s| s.success());
    if !built || !cfg!(target_os = "linux") {
        return missing("a C++ compiler and strip for this host");
    }
    let truth = {
        let mut bin = Binary::load("classes", std::fs::read(&exe).unwrap()).unwrap();
        bin.analyze();
        bin
    };
    let mut bin = Binary::load("classes", std::fs::read(&stripped).unwrap()).unwrap();
    bin.analyze();
    assert!(bin.symbols().iter().all(|s| !s.name.starts_with("_ZTV")), "the stripped copy still has vtable symbols");
    let found = names(&bin);
    for want in ["Box<int>", "Logger", "Tracked", "geo::Circle", "geo::Rect", "geo::Square"] {
        assert!(found.iter().any(|n| n == want), "{want} missing from {found:?}");
    }
    let tracked = bin.classes().iter().find(|c| c.name == "Tracked").unwrap();
    assert_eq!(tracked.vtables.len(), 2, "one table per polymorphic base");
    // With symbols the classes come from the same type_info objects: bases and both tables too.
    let twin = truth.classes().iter().find(|c| c.name == "Tracked").expect("Tracked in the unstripped copy");
    assert_eq!((twin.bases.len(), twin.vtables.len()), (tracked.bases.len(), 2), "{twin:?}");
    for b in ["geo::Rect", "geo::Shape", "Logger"] {
        assert!(tracked.bases.iter().any(|x| x == b), "Tracked lacks base {b}: {:?}", tracked.bases);
    }
    // Owners: the class in our name must be the class in the symbol, except where the defining
    // class has no table of its own (nothing then shows the tables that it defines the function).
    let (mut same, mut unknowable) = (0, 0);
    for c in bin.classes() {
        for m in c.vtables.iter().flat_map(|t| t.methods.iter()) {
            let ours = bin.name_at(*m).unwrap_or_default();
            let real = truth.name_at(*m).unwrap_or_default();
            let Some((our_class, _)) = ours.rsplit_once("::vfunc_") else { continue };
            let real = real.trim_start_matches("non-virtual thunk to ");
            let Some((real_class, _)) = real.split_once('(').map_or(real, |(a, _)| a).rsplit_once("::") else { continue };
            if our_class == real_class {
                same += 1;
            } else {
                assert!(bin.classes().iter().all(|k| k.name != real_class), "{m:#x} named {ours}, the symbol says {real}");
                unknowable += 1;
            }
        }
    }
    assert!(same >= 8, "only {same} owners agree ({unknowable} defined by a class without a table)");
}

/// The pseudocode of the stripped program: `this` has its class, fields have names, and a virtual call on an object of
/// a known class names the slot.
#[test]
fn classes_in_pseudocode() {
    let dir = out_dir();
    let exe = dir.join("shop");
    let built = Command::new("c++")
        .args(["-O1", "-fno-devirtualize", "-s", "-o"])
        .arg(&exe)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/shop.cpp"))
        .status()
        .is_ok_and(|s| s.success());
    if !built || !cfg!(target_os = "linux") {
        return missing("a C++ compiler for this host");
    }
    let mut bin = Binary::load("shop", std::fs::read(&exe).unwrap()).unwrap();
    bin.analyze();
    let text = |bin: &Binary, va: u64| -> String {
        let p = bin.pseudocode_from_ssa(va).unwrap();
        p.lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>() + "\n").collect()
    };
    let class = |n: &str| bin.classes().iter().find(|c| c.name == n).unwrap_or_else(|| panic!("no class {n}")).clone();
    // Slots 0 and 1 are the two destructors, 2 is `price`, 3 is `label`.
    let price = text(&bin, class("Book").vtables[0].methods[2]);
    assert!(price.contains("(Book * a1, "), "{price}");
    assert!(price.contains("a1->field_"), "members have names:\n{price}");
    let fields: Vec<(String, u64)> = bin.class_fields("Book").into_iter().map(|f| (f.name, f.elem_size)).collect();
    let field = |n: &str, size: u64| fields.contains(&(n.to_string(), size));
    assert!(field("vftable", 8) && field("field_8", 4) && field("field_10", 8) && field("field_18", 4), "{fields:?}");
    // Slot 4, `card`, returns a structure: on x86-64 and ARM the hidden buffer is not `this`.
    if cfg!(target_arch = "x86_64") {
        let card = text(&bin, class("Book").vtables[0].methods[4]);
        assert!(!card.contains("Book * a1"), "the buffer for the result is not the object:\n{card}");
    }
    // `main` builds both objects and deletes them through their tables.
    let main = bin.xrefs_to(class("Pen").vtables[0].address).iter().find_map(|x| x.function).expect("a function that uses the table");
    let main = text(&bin, main);
    assert!(main.contains("->vftable = &Book::vftable;") && main.contains("->vftable = &Pen::vftable;"), "{main}");
    assert!(main.contains("->vfunc_1();"), "a virtual call on a known object names the slot:\n{main}");
}

/// A shared library exports its classes, so `type_info` objects and tables are filled by symbolic relocations.
#[test]
fn itanium_classes_in_a_stripped_shared_library() {
    let dir = out_dir();
    let so = dir.join("libclasses.so");
    let built = Command::new("c++")
        .args(["-O1", "-fno-exceptions", "-fno-threadsafe-statics", "-fPIC", "-shared", "-s", "-DTERRAKO_HOSTED", "-o"])
        .arg(&so)
        .arg(source())
        .status()
        .is_ok_and(|s| s.success());
    if !built || !cfg!(target_os = "linux") {
        return missing("a C++ compiler for this host");
    }
    let mut bin = Binary::load("libclasses.so", std::fs::read(&so).unwrap()).unwrap();
    bin.analyze();
    let found = names(&bin);
    for want in ["Logger", "Tracked", "geo::Circle", "geo::Rect", "geo::Square"] {
        assert!(found.iter().any(|n| n == want), "{want} missing from {found:?}");
    }
    let class = |n: &str| bin.classes().iter().find(|c| c.name == n).unwrap();
    assert_eq!(class("geo::Rect").vtables[0].methods.len(), 3, "area, sides, name");
    for b in ["geo::Rect", "geo::Shape", "Logger"] {
        assert!(class("Tracked").bases.iter().any(|x| x == b), "Tracked lacks base {b}");
    }
}

#[test]
fn itanium_classes_from_symbols() {
    let dir = out_dir();
    let exe = dir.join("classes-itanium");
    let ok = Command::new("c++")
        .args(["-O1", "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics", "-nostdlib", "-static", "-Wl,-e,start", "-o"])
        .arg(&exe)
        .arg(source())
        .status()
        .is_ok_and(|s| s.success());
    if !ok || !cfg!(target_os = "linux") {
        return missing("a C++ compiler for this host");
    }
    let mut bin = Binary::load("classes", std::fs::read(&exe).unwrap()).unwrap();
    bin.analyze();
    let found = names(&bin);
    for want in ["Logger", "Tracked", "geo::Circle", "geo::Rect", "geo::Square"] {
        assert!(found.iter().any(|n| n == want), "{want} missing from {found:?}");
    }
    let rect = bin.classes().iter().find(|c| c.name == "geo::Rect").unwrap();
    assert_eq!(rect.vtables[0].methods.len(), 3, "area, sides, name");
}
