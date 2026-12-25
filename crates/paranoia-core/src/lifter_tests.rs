//! Stores, calls and delay slots of the RISC-V, MIPS and PowerPC lifters. The comparison with compiled code
//! (`compiled_diff`) generates functions that only read memory and call nothing, so these are checked here.

use crate::{firmware::RawOptions, Binary};

const BASE: u64 = 0x1000;
/// Where the function that the tests call starts.
const CALLEE: u64 = 0x1040;

/// The C·SSA text of the function at `BASE`; `callee` is placed at [`CALLEE`].
fn c_text(arch: &str, code: &[u32], callee: &[u32]) -> String {
    let opts = RawOptions { entry: Some(BASE), ..RawOptions::for_arch(arch, BASE).unwrap() };
    let word = |w: &u32| if opts.big_endian { w.to_be_bytes() } else { w.to_le_bytes() };
    let mut image: Vec<u8> = code.iter().flat_map(word).collect();
    assert!(image.len() <= (CALLEE - BASE) as usize);
    image.resize((CALLEE - BASE) as usize, 0);
    image.extend(callee.iter().flat_map(word));
    let mut bin = Binary::load_raw("raw.bin", image, &opts).unwrap();
    bin.analyze();
    let mut a = bin.annotations().clone();
    a.functions.insert(BASE);
    if !callee.is_empty() {
        a.functions.insert(CALLEE);
    }
    bin.set_annotations(a);
    let index = bin.functions().iter().position(|f| f.address == BASE).unwrap();
    let lines = bin.ssa_c(index, "f").expect("pseudocode");
    lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>() + "\n").collect()
}

/// One store through the first argument, `width` bytes wide at `offset`.
#[track_caller]
fn assert_store(c: &str, width: u32, offset: u32) {
    let ty = format!("uint{}_t *)", width * 8);
    let at = match offset {
        0 => "a1".to_string(),
        1..=9 => format!("a1 + {offset})"),
        _ => format!("a1 + {offset:#x})"),
    };
    let found =
        c.lines().filter_map(|l| l.split_once(" = ")).any(|(left, right)| left.contains(&ty) && left.contains(&at) && right.contains("a2"));
    assert!(found, "no {width}-byte store at {offset}:\n{c}");
}

fn riscv_store(width: u32, offset: u32) -> u32 {
    // s{b,h,w,d} a1, offset(a0)
    (offset >> 5) << 25 | 11 << 20 | 10 << 15 | width.trailing_zeros() << 12 | (offset & 31) << 7 | 0x23
}

fn mips_store(width: u32, offset: u32) -> u32 {
    // s{b,h,w} $a1, offset($a0)
    let op = [0x28, 0x29, 0x2b][width.trailing_zeros() as usize];
    op << 26 | 4 << 21 | 5 << 16 | offset
}

fn ppc_store(width: u32, offset: u32) -> u32 {
    // st{b,h,w} r4, offset(r3)
    let op = [38, 44, 36][width.trailing_zeros() as usize];
    op << 26 | 4 << 21 | 3 << 16 | offset
}

const PPC_BLR: u32 = 0x4e80_0020;

#[test]
fn stores_have_the_width_of_the_instruction() {
    for (width, offset) in [(1, 0), (1, 5), (2, 6), (4, 8)] {
        for arch in ["riscv32", "riscv64"] {
            assert_store(&c_text(arch, &[riscv_store(width, offset), 0x0000_8067], &[]), width, offset);
        }
        // The store sits in the delay slot of the return: it still happens.
        assert_store(&c_text("mips", &[0x03e0_0008, mips_store(width, offset)], &[]), width, offset);
        assert_store(&c_text("ppc", &[ppc_store(width, offset), PPC_BLR], &[]), width, offset);
    }
    assert_store(&c_text("riscv64", &[riscv_store(8, 40), 0x0000_8067], &[]), 8, 40);
}

#[test]
fn a_powerpc_store_with_update_moves_its_base() {
    // stwu r4, 8(r3); blr: the address is written back to r3, which is also the result.
    let c = c_text("ppc", &[37 << 26 | 4 << 21 | 3 << 16 | 8, PPC_BLR], &[]);
    assert_store(&c, 4, 8);
    assert!(c.lines().any(|l| l.contains("return") && l.contains("a1 + 8")), "{c}");
}

#[test]
fn an_argument_set_in_a_delay_slot_reaches_the_call() {
    let jal = 0x0c00_0000 | (CALLEE as u32 >> 2);
    // addiu $sp, -32; sw $ra, 28($sp); jal callee; li $a0, 77; lw $ra, 28($sp); jr $ra; addiu $sp, 32
    let code = [0x27bd_ffe0, 0xafbf_001c, jal, 0x2404_004d, 0x8fbf_001c, 0x03e0_0008, 0x27bd_0020];
    // The callee returns its argument plus one: jr $ra; addiu $v0, $a0, 1
    let c = c_text("mips", &code, &[0x03e0_0008, 0x2482_0001]);
    assert!(c.contains("(77)") || c.contains("(0x4d)"), "{c}");
}

#[test]
fn calls_pass_their_arguments() {
    // addi sp, sp, -16; sd ra, 8(sp); li a0, 77; jal ra, callee; ld ra, 8(sp); addi sp, sp, 16; ret
    let offset = (CALLEE - BASE - 12) as u32;
    let jal = (offset & 0x7fe) << 20 | 1 << 7 | 0x6f;
    let code = [0xff01_0113, 0x0011_3423, 0x04d0_0513, jal, 0x0081_3083, 0x0101_0113, 0x0000_8067];
    // addi a0, a0, 1; ret
    let c = c_text("riscv64", &code, &[0x0015_0513, 0x0000_8067]);
    assert!(c.contains("(77)") || c.contains("(0x4d)"), "{c}");

    // stwu r1, -16(r1); mflr r0; stw r0, 20(r1); li r3, 77; bl callee; lwz r0, 20(r1); mtlr r0; addi r1, r1, 16; blr
    let bl = 0x4800_0001 | (CALLEE - BASE - 16) as u32;
    let code = [0x9421_fff0, 0x7c08_02a6, 0x9001_0014, 0x3860_004d, bl, 0x8001_0014, 0x7c08_03a6, 0x3821_0010, PPC_BLR];
    // addi r3, r3, 1; blr
    let c = c_text("ppc", &code, &[0x3863_0001, PPC_BLR]);
    assert!(c.contains("(77)") || c.contains("(0x4d)"), "{c}");
}
