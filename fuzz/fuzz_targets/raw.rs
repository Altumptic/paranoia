//! Firmware and raw images: Intel HEX, S-record or a flat `.bin`, for every CPU the loader takes.
//! The first byte picks the CPU so the corpus explores all of them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use paranoia_core::firmware::{self, RawOptions, ARCH_NAMES};
use paranoia_core::Binary;

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else { return };
    let _ = firmware::guess(rest);
    let name = ARCH_NAMES[pick as usize % ARCH_NAMES.len()];
    let Ok(mut opts) = RawOptions::for_arch(name, 0x0800_0000) else { return };
    opts.big_endian ^= pick & 0x80 != 0;
    let Ok(mut bin) = Binary::load_raw("fuzz.bin", rest.to_vec(), &opts) else { return };
    bin.analyze();
    let entry = bin.info().entry;
    let _ = bin.disassemble(entry, 64);
    let _ = bin.function_graph(entry);
    for f in bin.functions().iter().take(4) {
        let _ = bin.pseudocode(f.address);
    }
});
