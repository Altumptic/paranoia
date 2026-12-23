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
            let Some((our_class, _)) = our.rsplit_once("::vfunc_") else { continue };
            let Some((true_class, _)) = truth.rsplit_once("::") else { continue };
            assert_eq!(our_class, true_class, "{target}: {m:#x} named {our}, the PDB says {truth}");
            checked += 1;
        }
        assert!(checked >= 8, "{target}: only {checked} virtual functions compared");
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
