//! A PE, ELF or Mach-O file from an untrusted source: load it, analyse it and use the views an
//! analyst opens first. Must never panic, hang or exhaust memory.
#![no_main]

use libfuzzer_sys::fuzz_target;
use paranoia_core::Binary;

fuzz_target!(|data: &[u8]| {
    let Ok(mut bin) = Binary::load("fuzz", data.to_vec()) else { return };
    bin.analyze();
    let entry = bin.info().entry;
    let _ = bin.disassemble(entry, 64);
    let _ = bin.function_graph(entry);
    let _ = bin.xrefs_to(entry);
    let _ = bin.search("a", 16);
    for f in bin.functions().iter().take(4) {
        let _ = bin.pseudocode(f.address);
        let _ = bin.pseudocode_from_ssa(f.address);
        let _ = bin.frame(f.address);
        let _ = bin.address_info(f.address);
    }
    let _ = bin.make_pat(false);
});
