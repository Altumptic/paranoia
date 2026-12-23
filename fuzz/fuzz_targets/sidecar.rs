//! Files an analyst loads next to a binary, often found with a sample: a PDB, an IDA `.sig` or
//! `.pat` signature file, a CMSIS-SVD file, or C type declarations. The first byte picks which.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use paranoia_core::firmware::RawOptions;
use paranoia_core::Binary;

/// A small x86-64 image to apply the side files to: `push rbp; mov rbp, rsp; call +0; pop rbp; ret`.
fn host() -> Binary {
    static CODE: OnceLock<Vec<u8>> = OnceLock::new();
    let code = CODE.get_or_init(|| {
        let mut v = vec![0x55, 0x48, 0x89, 0xe5, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3];
        v.resize(256, 0xcc);
        v
    });
    let opts = RawOptions::for_arch("x86-64", 0x1000).expect("x86-64 is a known CPU");
    let mut bin = Binary::load_raw("host.bin", code.clone(), &opts).expect("the host image loads");
    bin.analyze();
    bin
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else { return };
    let mut bin = host();
    match pick % 5 {
        0 => {
            let _ = bin.load_pdb(rest.to_vec(), true);
        }
        1 => {
            let _ = bin.apply_sig(rest);
        }
        2 => {
            let _ = bin.apply_pat(&String::from_utf8_lossy(rest));
        }
        3 => {
            let _ = bin.load_svd(rest);
        }
        _ => {
            let _ = bin.set_types(&String::from_utf8_lossy(rest));
        }
    }
    let _ = bin.pseudocode(0x1000);
    let _ = bin.disassemble(0x1000, 8);
});
