//! Tests for the instruction disassembler.
//!
//! The expected encodings were checked against GNU objdump/assemblers for
//! x86, AArch64, s390x and RISC-V, and against capstone for the remaining
//! architectures.

use hexcraft::disasm::{
    Arch, Decoder, DisasmError, Endian, Instruction, MAX_INSTRUCTION_LENGTH, MipsDecoder,
    PpcDecoder, decode_one, decoder_for, disassemble,
};

fn hex(text: &str) -> Vec<u8> {
    let digits: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    assert!(digits.len().is_multiple_of(2), "odd hex string {text:?}");
    digits
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn decode(text: &str, arch: Arch, address: u64) -> Instruction {
    decode_one(&hex(text), arch, address)
        .unwrap_or_else(|error| panic!("{text}: {error}"))
        .unwrap_or_else(|| panic!("{text}: not decoded"))
}

fn decode_with(decoder: &dyn Decoder, text: &str, address: u64) -> Instruction {
    decoder
        .decode(&hex(text), address)
        .unwrap_or_else(|error| panic!("{text}: {error}"))
        .unwrap_or_else(|| panic!("{text}: not decoded"))
}

fn render(instruction: &Instruction) -> String {
    if instruction.operands.is_empty() {
        instruction.mnemonic.clone()
    } else {
        format!("{} {}", instruction.mnemonic, instruction.operands)
    }
}

fn check(text: &str, arch: Arch, address: u64, expected: &str) {
    let instruction = decode(text, arch, address);
    assert_eq!(render(&instruction), expected, "bytes {text}");
    assert_eq!(instruction.length, instruction.bytes.len());
    assert!(instruction.length <= MAX_INSTRUCTION_LENGTH);
}

#[test]
fn arch_list_mirrors_alf_targets() {
    let expected = [
        "X86_64",
        "I386",
        "AArch64",
        "AArch64BigEndian",
        "AArch32",
        "AArch32BigEndian",
        "Rv64",
        "Rv64BigEndian",
        "Rv32",
        "Rv32BigEndian",
        "LoongArch64",
        "LoongArch32",
        "Nds32",
        "Nds32LittleEndian",
        "NanoMips",
        "Mips",
        "MipsLittleEndian",
        "Ppc32",
        "Ppc32LittleEndian",
        "Ppc64",
        "Ppc64LittleEndian",
        "S390x",
        "Alpha",
    ];
    assert_eq!(Arch::ALL.len(), expected.len());
    for (arch, name) in Arch::ALL.iter().zip(expected) {
        assert_eq!(format!("{arch:?}"), name);
    }
    // No duplicates and every variant listed exactly once.
    for arch in Arch::ALL {
        assert_eq!(Arch::ALL.iter().filter(|&&entry| entry == arch).count(), 1);
    }
}

#[test]
fn every_architecture_has_a_decoder_and_unsupported_errors_format() {
    for arch in Arch::ALL {
        assert!(arch.is_supported(), "{arch:?}");
        assert!(decoder_for(arch).is_some(), "{arch:?}");
        assert_eq!(
            DisasmError::Unsupported(arch).to_string(),
            format!("no decoder for {arch}")
        );
    }
}

#[test]
fn every_arch_decodes_a_known_instruction_or_reports_unsupported() {
    for arch in Arch::ALL {
        let bytes: Vec<u8> = match arch {
            Arch::X86_64 | Arch::I386 => vec![0x90],
            Arch::AArch64 => hex("1f 20 03 d5"),
            Arch::AArch64BigEndian => hex("d5 03 20 1f"),
            Arch::AArch32 => hex("00 00 a0 e1"),
            Arch::AArch32BigEndian => hex("e1 a0 00 00"),
            Arch::Rv64 | Arch::Rv32 => hex("13 00 00 00"),
            Arch::Rv64BigEndian | Arch::Rv32BigEndian => hex("00 00 00 13"),
            Arch::Mips | Arch::MipsLittleEndian => hex("00 00 00 00"),
            Arch::Ppc32 | Arch::Ppc64 => hex("60 00 00 00"),
            Arch::Ppc32LittleEndian | Arch::Ppc64LittleEndian => hex("00 00 00 60"),
            Arch::S390x => hex("07 fe"),
            Arch::Alpha => hex("01 80 fa 6b"),
            Arch::LoongArch64 | Arch::LoongArch32 => hex("00 00 40 03"),
            Arch::Nds32 => hex("40 00 00 09"),
            Arch::Nds32LittleEndian => hex("09 00 00 40"),
            Arch::NanoMips => hex("08 90"),
        };
        match decode_one(&bytes, arch, 0x1000) {
            Ok(Some(instruction)) => {
                assert_eq!(instruction.length, instruction.bytes.len());
                assert!(instruction.length <= MAX_INSTRUCTION_LENGTH);
            }
            Err(DisasmError::Unsupported(unsupported)) => assert_eq!(unsupported, arch),
            other => panic!("{arch:?}: unexpected {other:?}"),
        }
    }
}

#[test]
fn decoder_trait_reports_the_architecture() {
    for arch in Arch::ALL {
        match decoder_for(arch) {
            Some(decoder) => {
                assert_eq!(decoder.arch(), arch);
                assert!(arch.is_supported());
            }
            None => assert!(!arch.is_supported()),
        }
    }
}

#[test]
fn x86_64_decodes_common_instructions() {
    let cases = [
        ("55", "push rbp"),
        ("48 89 e5", "mov rbp, rsp"),
        ("48 83 ec 10", "sub rsp, 0x10"),
        ("83 c0 ff", "add eax, -0x1"),
        ("81 c0 34 12 00 00", "add eax, 0x1234"),
        ("b8 01 00 00 00", "mov eax, 0x1"),
        (
            "48 b8 88 77 66 55 44 33 22 11",
            "mov rax, 0x1122334455667788",
        ),
        ("66 b8 34 12", "mov ax, 0x1234"),
        ("41 50", "push r8"),
        ("4d 89 c8", "mov r8, r9"),
        ("48 8b 44 8b 10", "mov rax, [rbx+rcx*4+0x10]"),
        ("48 8b 05 34 12 00 00", "mov rax, [rip+0x1234]"),
        ("f7 d8", "neg eax"),
        ("0f 1f 44 00 00", "nop [rax+rax]"),
        ("90", "nop"),
        ("cc", "int3"),
        ("c3", "ret"),
        ("f3 a4", "rep movsb"),
        ("f0 01 08", "lock add [rax], ecx"),
        ("ff d0", "call rax"),
    ];
    for (text, expected) in cases {
        check(text, Arch::X86_64, 0x1000, expected);
    }
}

#[test]
fn i386_decodes_32_bit_forms() {
    let cases = [
        ("55", "push ebp"),
        ("89 e5", "mov ebp, esp"),
        ("83 ec 10", "sub esp, 0x10"),
        ("b8 01 00 00 00", "mov eax, 0x1"),
        ("66 b8 34 12", "mov ax, 0x1234"),
        ("8b 05 78 56 34 12", "mov eax, [0x12345678]"),
        ("67 8b 00", "mov eax, [bx+si]"),
        ("40", "inc eax"),
        ("48", "dec eax"),
        ("f3 a4", "rep movsb"),
        ("c3", "ret"),
    ];
    for (text, expected) in cases {
        check(text, Arch::I386, 0x1000, expected);
    }
}

#[test]
fn x86_relative_targets_are_absolute() {
    check("e8 00 00 00 00", Arch::X86_64, 0x1000, "call 0x1005");
    check("74 05", Arch::X86_64, 0x1000, "je 0x1007");
    check("0f 84 05 00 00 00", Arch::X86_64, 0x1000, "je 0x100b");
    check("e9 fb ff ff ff", Arch::X86_64, 0x1000, "jmp 0x1000");
    check("eb fe", Arch::X86_64, 0x1000, "jmp 0x1000");
    check("e8 00 00 00 00", Arch::I386, 0x1000, "call 0x1005");
}

#[test]
fn x86_handles_truncated_invalid_and_overlong_input() {
    assert_eq!(decode_one(&[], Arch::X86_64, 0), Ok(None));
    assert_eq!(decode_one(&[0x48], Arch::X86_64, 0), Ok(None));
    assert_eq!(decode_one(&[0x0f], Arch::X86_64, 0), Ok(None));
    // Segment push is not implemented, and 0x82 is a 32-bit-only alias.
    assert_eq!(decode_one(&[0x06], Arch::X86_64, 0), Ok(None));
    assert_eq!(decode_one(&[0x82, 0x00, 0x00], Arch::X86_64, 0), Ok(None));
    assert!(
        decode_one(&[0x82, 0x00, 0x00], Arch::I386, 0)
            .unwrap()
            .is_some()
    );

    let mut overlong = vec![0x66; MAX_INSTRUCTION_LENGTH];
    overlong.push(0x90);
    assert_eq!(
        decode_one(&overlong, Arch::X86_64, 0x1000),
        Err(DisasmError::InstructionTooLong {
            address: 0x1000,
            limit: MAX_INSTRUCTION_LENGTH
        })
    );
    assert_eq!(
        DisasmError::InstructionTooLong {
            address: 0x1000,
            limit: MAX_INSTRUCTION_LENGTH
        }
        .to_string(),
        "instruction at 0x1000 exceeds the 15-byte limit"
    );
}

#[test]
fn aarch32_decodes_arm_and_thumb() {
    let arm = [
        ("01 00 a0 e3", "mov r0, #0x1"),
        ("02 00 81 e0", "add r0, r1, r2"),
        ("00 00 a0 e1", "mov r0, r0"),
        ("1e ff 2f e1", "bx lr"),
        ("10 40 2d e9", "push {r4, lr}"),
        ("10 80 bd e8", "pop {r4, pc}"),
        ("00 00 00 eb", "bl 0x8"),
        ("00 00 00 1a", "bne 0x8"),
    ];
    for (text, expected) in arm {
        check(text, Arch::AArch32, 0, expected);
    }

    // An odd address carries the Thumb bit, so it selects Thumb state and is
    // aligned down for the instruction address.
    let thumb = [
        ("00 bf", "nop"),
        ("10 b5", "push {r4, lr}"),
        ("10 bd", "pop {r4, pc}"),
        ("70 47", "bx lr"),
        ("a0 47", "blx r4"),
        ("01 20", "movs r0, #1"),
        ("00 f0 00 f8", "bl 0x1004"),
        ("00 e0", "b 0x1004"),
    ];
    for (text, expected) in thumb {
        check(text, Arch::AArch32, 0x1001, expected);
    }
    let instruction = decode("70 47", Arch::AArch32, 0x1001);
    assert_eq!(instruction.address, 0x1000);
}

#[test]
fn aarch64_decodes_common_instructions() {
    let cases = [
        ("1f 20 03 d5", "nop"),
        ("3f 20 03 d5", "yield"),
        ("df 3f 03 d5", "isb"),
        ("01 00 00 d4", "svc #0x0"),
        ("20 8c 04 91", "add x0, x1, #0x123"),
        ("62 10 00 11", "add w2, w3, #0x4"),
        ("a4 20 00 d1", "sub x4, x5, #0x8"),
        ("5f 81 00 f1", "cmp x10, #0x20"),
        ("20 00 02 8b", "add x0, x1, x2"),
        ("83 0c 05 0b", "add w3, w4, w5, lsl #3"),
        ("9f 01 0d eb", "cmp x12, x13"),
        ("20 00 02 8a", "and x0, x1, x2"),
        ("20 1c 40 92", "and x0, x1, #0xff"),
        ("e0 03 01 aa", "mov x0, x1"),
        ("84 46 82 d2", "movz x4, #0x1234"),
        ("20 7c 02 9b", "mul x0, x1, x2"),
        ("83 18 05 1b", "madd w3, w4, w5, w6"),
        ("20 08 c2 9a", "udiv x0, x1, x2"),
        ("6a 09 40 f9", "ldr x10, [x11, #0x10]"),
        ("62 10 40 39", "ldrb w2, [x3, #0x4]"),
        ("fd 7b bf a9", "stp x29, x30, [sp, #-0x10]!"),
        ("e2 0f c1 a8", "ldp x2, x3, [sp], #0x10"),
        ("20 80 5f f8", "ldur x0, [x1, #-0x8]"),
        ("00 00 00 58", "ldr x0, 0x0"),
        ("c0 03 5f d6", "ret"),
        ("80 00 1f d6", "br x4"),
    ];
    for (text, expected) in cases {
        check(text, Arch::AArch64, 0, expected);
    }
    check(
        "fd 7b bf a9",
        Arch::AArch64,
        0x400000,
        "stp x29, x30, [sp, #-0x10]!",
    );
}

#[test]
fn riscv_decodes_rv32i_subset() {
    let cases = [
        ("13 00 00 00", "nop"),
        ("67 80 00 00", "ret"),
        ("13 85 c5 ff", "addi a0, a1, -4"),
        ("13 95 35 00", "slli a0, a1, 3"),
        ("03 25 81 00", "lw a0, 8(sp)"),
        ("23 24 a1 00", "sw a0, 8(sp)"),
        ("33 85 c5 00", "add a0, a1, a2"),
        ("63 00 b5 00", "beq a0, a1, 0x0"),
        ("6f 00 00 00", "j 0x0"),
        ("ef 00 00 00", "jal ra, 0x0"),
        ("37 55 34 12", "lui a0, 0x12345"),
        ("73 00 00 00", "ecall"),
        ("73 00 10 00", "ebreak"),
        ("0f 00 f0 0f", "fence"),
    ];
    for (text, expected) in cases {
        check(text, Arch::Rv32, 0, expected);
    }
    // 64-bit-only encodings.
    check("1b 85 f5 ff", Arch::Rv64, 0, "addiw a0, a1, -1");
    check("3b 85 c5 00", Arch::Rv64, 0, "addw a0, a1, a2");
    assert_eq!(decode_one(&hex("1b 85 f5 ff"), Arch::Rv32, 0), Ok(None));
    // A compressed instruction is not part of RV32I.
    assert_eq!(decode_one(&hex("01 00 00 00"), Arch::Rv32, 0), Ok(None));
}

#[test]
fn mips_decodes_both_byte_orders() {
    let big = MipsDecoder::new(Endian::Big);
    let little = MipsDecoder::new(Endian::Little);
    assert_eq!(big.endian(), Endian::Big);
    assert_eq!(little.endian(), Endian::Little);

    assert_eq!(
        render(&decode_with(&big, "27 bd ff e0", 0)),
        "addiu $sp, $sp, -0x20"
    );
    assert_eq!(
        render(&decode_with(&little, "e0 ff bd 27", 0)),
        "addiu $sp, $sp, -0x20"
    );
    // Arch::Mips selects the big-endian decoder.
    check("27 bd ff e0", Arch::Mips, 0, "addiu $sp, $sp, -0x20");

    let cases = [
        ("03 e0 00 08", "jr $ra"),
        ("00 00 00 00", "nop"),
        ("00 00 00 0c", "syscall"),
        ("3c 1d 80 00", "lui $sp, 0x8000"),
        ("24 02 00 01", "addiu $v0, $zero, 0x1"),
        ("0c 00 00 00", "jal 0x0"),
        ("08 00 00 01", "j 0x4"),
        ("10 00 00 05", "b 0x18"),
    ];
    for (text, expected) in cases {
        assert_eq!(
            render(&decode_with(&big, text, 0)),
            expected,
            "bytes {text}"
        );
    }
}

#[test]
fn powerpc_decodes_common_instructions() {
    let cases = [
        ("60 00 00 00", "nop"),
        ("38 60 00 01", "li r3, 0x1"),
        ("80 64 00 04", "lwz r3, 0x4(r4)"),
        ("7c 08 02 a6", "mflr r0"),
        ("7c 64 1b 78", "mr r4, r3"),
        ("7c 64 2a 14", "add r3, r4, r5"),
        ("2c 03 00 05", "cmpwi r3, 0x5"),
        ("4e 80 00 20", "blr"),
        ("4c 00 01 2c", "isync"),
        ("44 00 00 02", "sc"),
    ];
    for (text, expected) in cases {
        check(text, Arch::Ppc32, 0, expected);
    }
    check("e8 01 00 08", Arch::Ppc64, 0, "ld r0, 0x8(r1)");
    check("48 00 00 00", Arch::Ppc32, 0x1000, "b 0x1000");

    // A ppc64le file keeps the same words in the other byte order.
    let little = PpcDecoder::new(64, Endian::Little);
    assert_eq!(little.bits(), 64);
    assert_eq!(little.endian(), Endian::Little);
    assert_eq!(render(&decode_with(&little, "00 00 00 60", 0)), "nop");
}

#[test]
fn s390x_decodes_common_instructions() {
    let cases = [
        ("07 fe", "br r14"),
        ("07 00", "nop"),
        ("0a 03", "svc 0x3"),
        ("18 12", "lr r1, r2"),
        ("b9 04 00 12", "lgr r1, r2"),
        ("e3 70 80 08 00 04", "lg r7, 0x8(r8)"),
        ("e3 10 23 45 12 04", "lg r1, 0x12345(r2)"),
        ("a7 29 12 34", "lghi r2, 0x1234"),
        ("41 34 50 04", "la r3, 0x4(r4,r5)"),
        ("c0 e5 00 00 00 00", "brasl r14, 0x0"),
    ];
    for (text, expected) in cases {
        check(text, Arch::S390x, 0, expected);
    }
}

#[test]
fn instruction_display_renders_address_bytes_and_text() {
    let instruction = Instruction::new(0x1000, &[0x55], "push", "rbp");
    assert_eq!(instruction.length, 1);
    assert_eq!(instruction.end_address(), 0x1001);
    let expected = format!(
        "00001000  55{}  push rbp",
        "   ".repeat(MAX_INSTRUCTION_LENGTH - 1)
    );
    assert_eq!(instruction.to_string(), expected);

    let nop = Instruction::new(0x20, &[0x90], "nop", "");
    let expected = format!(
        "00000020  90{}  nop",
        "   ".repeat(MAX_INSTRUCTION_LENGTH - 1)
    );
    assert_eq!(nop.to_string(), expected);
    assert_eq!(nop.end_address(), 0x21);
}

#[test]
fn disassemble_sweeps_caps_and_stops() {
    let bytes = hex("90 90 90 90 90");
    let instructions = disassemble(&bytes, Arch::X86_64, 0x1000, 10);
    assert_eq!(instructions.len(), 5);
    for (index, instruction) in instructions.iter().enumerate() {
        assert_eq!(instruction.address, 0x1000 + index as u64);
    }

    assert_eq!(disassemble(&bytes, Arch::X86_64, 0, 2).len(), 2);
    assert!(disassemble(&bytes, Arch::X86_64, 0, 0).is_empty());

    let with_invalid = hex("90 06 90");
    assert_eq!(disassemble(&with_invalid, Arch::X86_64, 0, 10).len(), 1);

    let truncated = hex("48");
    assert!(disassemble(&truncated, Arch::X86_64, 0, 10).is_empty());

    // An address that overflows after the first instruction stops the sweep.
    let overflow = disassemble(&hex("90 90"), Arch::X86_64, u64::MAX, 10);
    assert_eq!(overflow.len(), 1);
    assert_eq!(overflow[0].address, u64::MAX);
}

#[test]
fn hostile_input_never_panics() {
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u32
    };

    for arch in Arch::ALL {
        // Every single byte, including truncated multi-byte instructions.
        for byte in 0..=255u8 {
            let _ = decode_one(&[byte], arch, 0);
        }
        for length in [0usize, 1, 2, 3, 4, 5, 6, 8, 15, 16] {
            for _ in 0..200 {
                let bytes: Vec<u8> = (0..length).map(|_| next() as u8).collect();
                let address = 0xFFFF_FFFF_FFFF_FFF0u64;
                match decode_one(&bytes, arch, address) {
                    Ok(Some(instruction)) => {
                        assert_eq!(instruction.length, instruction.bytes.len());
                        assert!(instruction.length <= MAX_INSTRUCTION_LENGTH);
                        assert!(instruction.length <= bytes.len());
                        assert_eq!(instruction.bytes, bytes[..instruction.length]);
                    }
                    Ok(None)
                    | Err(DisasmError::Unsupported(_))
                    | Err(DisasmError::InstructionTooLong { .. }) => {}
                }
                let swept = disassemble(&bytes, arch, address, 16);
                assert!(swept.len() <= 16);
                for instruction in swept {
                    assert!(instruction.length > 0);
                    assert!(instruction.length <= MAX_INSTRUCTION_LENGTH);
                }
            }
        }
    }
}

/// Expected texts are what `alpha-linux-gnu-objdump` 2.42 prints for the same
/// words, in this module's operand style.
#[test]
fn alpha_decodes_like_objdump() {
    for (word, expected) in [
        (0x2022_0000_u32, "lda t0, 0x0(t1)"),
        (0x23ff_0000, "lda zero, 0x0"),
        (0x2fff_0000, "unop"),
        (0x8c22_0000, "ldt $f1, 0x0(t1)"),
        (0xc000_0000, "br v0, 0x1004"),
        (0xe400_0000, "beq v0, 0x1004"),
        (0x6bfa_8001, "ret"),
        (0x6bfa_c000, "jcr zero, (ra)"),
        (0x0000_0083, "callsys"),
        (0x6d51_9035, "pal1b 0x1519035"),
        (0x4022_0403, "addq t0, t1, t2"),
        (0x47e4_0405, "mov t3, t4"),
        (0x47ff_041f, "nop"),
        (0x47e4_0505, "not t3, t4"),
        (0x4422_0903, "eqv t0, t1, t2"),
        (0x43e4_0525, "negq t3, t4"),
        (0x4822_0623, "zapnot t0, t1, t2"),
        (0x73ff_0e1f, "ftoit $f31, zero"),
        (0x58c6_b407, "addt/su $f6, $f6, $f7"),
        (0x5be4_05e5, "cvttq/c $f4, $f5"),
        (0x6022_c000, "rpcc t0, t1"),
        (0x44c6_0407, "mov t5, t6"),
        (0x5be4_1425, "negt $f4, $f5"),
        (0x57ff_9028, "negf/s $f31, $f8"),
        (0x6be1_0000, "jmp (t0)"),
        (0x0000_0002, "draina"),
    ] {
        let decoded = decode_one(&word.to_le_bytes(), Arch::Alpha, 0x1000)
            .unwrap()
            .unwrap_or_else(|| panic!("{word:#010x} not decoded"));
        let text = format!("{} {}", decoded.mnemonic, decoded.operands);
        assert_eq!(text.trim(), expected, "{word:#010x}");
    }
    // Words `objdump` leaves as data.
    for word in [
        0x4022_0023_u32,
        0x57ff_1da8,
        0x7022_0003,
        // `amask` takes one operand, `ctpop` no literal, `fetch` no `ra`.
        0x4422_0c23,
        0x73f9_1605,
        0x6022_8000,
    ] {
        assert_eq!(
            decode_one(&word.to_le_bytes(), Arch::Alpha, 0x1000),
            Ok(None),
            "{word:#010x}"
        );
    }
}

#[test]
fn mips_little_endian_arch_matches_big_endian_text() {
    // The same words in both byte orders decode to the same text; only the
    // Arch variant (and therefore the registered decoder) differs.
    let pairs = [
        (
            ("27 bd ff e0", "addiu $sp, $sp, -0x20"),
            ("e0 ff bd 27", "addiu $sp, $sp, -0x20"),
        ),
        (
            ("8f a2 00 08", "lw $v0, 0x8($sp)"),
            ("08 00 a2 8f", "lw $v0, 0x8($sp)"),
        ),
        (
            ("af bf 00 0c", "sw $ra, 0xc($sp)"),
            ("0c 00 bf af", "sw $ra, 0xc($sp)"),
        ),
        (
            ("00 64 10 20", "add $v0, $v1, $a0"),
            ("20 10 64 00", "add $v0, $v1, $a0"),
        ),
        (("03 e0 00 08", "jr $ra"), ("08 00 e0 03", "jr $ra")),
    ];
    for ((big, expected), (little, _)) in pairs {
        check(big, Arch::Mips, 0, expected);
        check(little, Arch::MipsLittleEndian, 0, expected);
    }
    assert_eq!(
        decoder_for(Arch::MipsLittleEndian).unwrap().arch(),
        Arch::MipsLittleEndian
    );
    assert_eq!(decoder_for(Arch::Mips).unwrap().arch(), Arch::Mips);
}

#[test]
fn loongarch64_decodes_common_instructions() {
    let cases = [
        ("00 00 40 03", "nop"),
        ("a4 f0 bf 02", "addi.w $a0, $a1, -0x4"),
        ("a4 90 c1 02", "addi.d $a0, $a1, 0x64"),
        ("a4 18 10 00", "add.w $a0, $a1, $a2"),
        ("a4 98 10 00", "add.d $a0, $a1, $a2"),
        ("a4 18 11 00", "sub.w $a0, $a1, $a2"),
        ("a4 18 12 00", "slt $a0, $a1, $a2"),
        ("a4 98 12 00", "sltu $a0, $a1, $a2"),
        ("a4 98 14 00", "and $a0, $a1, $a2"),
        ("a4 18 15 00", "or $a0, $a1, $a2"),
        ("a4 98 15 00", "xor $a0, $a1, $a2"),
        ("a4 18 14 00", "nor $a0, $a1, $a2"),
        ("a4 98 16 00", "andn $a0, $a1, $a2"),
        ("a4 18 16 00", "orn $a0, $a1, $a2"),
        ("a4 fc 3f 02", "slti $a0, $a1, -0x1"),
        ("a4 04 40 02", "sltui $a0, $a1, 0x1"),
        ("a4 fc 43 03", "andi $a0, $a1, 0xff"),
        ("a4 fc 83 03", "ori $a0, $a1, 0xff"),
        ("a4 fc c3 03", "xori $a0, $a1, 0xff"),
        ("a4 68 24 14", "lu12i.w $a0, 0x12345"),
        ("a4 68 24 16", "lu32i.d $a0, 0x12345"),
        ("a4 8c 04 03", "lu52i.d $a0, $a1, 0x123"),
        ("04 01 00 18", "pcaddi $a0, 0x8"),
        ("04 01 00 1a", "pcalau12i $a0, 0x8"),
        ("04 01 00 1c", "pcaddu12i $a0, 0x8"),
        ("04 01 00 1e", "pcaddu18i $a0, 0x8"),
        ("a4 8c 40 00", "slli.w $a0, $a1, 3"),
        ("a4 8c 44 00", "srli.w $a0, $a1, 3"),
        ("a4 8c 48 00", "srai.w $a0, $a1, 3"),
        ("a4 a0 41 00", "slli.d $a0, $a1, 40"),
        ("a4 a0 45 00", "srli.d $a0, $a1, 40"),
        ("a4 a0 49 00", "srai.d $a0, $a1, 40"),
        ("a4 8c 4c 00", "rotri.w $a0, $a1, 3"),
        ("a4 a0 4d 00", "rotri.d $a0, $a1, 40"),
        ("a4 18 17 00", "sll.w $a0, $a1, $a2"),
        ("a4 98 17 00", "srl.w $a0, $a1, $a2"),
        ("a4 18 18 00", "sra.w $a0, $a1, $a2"),
        ("a4 98 18 00", "sll.d $a0, $a1, $a2"),
        ("a4 18 1b 00", "rotr.w $a0, $a1, $a2"),
        ("a4 98 1b 00", "rotr.d $a0, $a1, $a2"),
        ("a4 18 1c 00", "mul.w $a0, $a1, $a2"),
        ("a4 98 1d 00", "mul.d $a0, $a1, $a2"),
        ("a4 98 1c 00", "mulh.w $a0, $a1, $a2"),
        ("a4 18 1d 00", "mulh.wu $a0, $a1, $a2"),
        ("a4 18 1e 00", "mulh.d $a0, $a1, $a2"),
        ("a4 98 1e 00", "mulh.du $a0, $a1, $a2"),
        ("a4 18 20 00", "div.w $a0, $a1, $a2"),
        ("a4 18 21 00", "div.wu $a0, $a1, $a2"),
        ("a4 18 22 00", "div.d $a0, $a1, $a2"),
        ("a4 98 23 00", "mod.du $a0, $a1, $a2"),
        ("a4 98 20 00", "mod.w $a0, $a1, $a2"),
        ("a4 f0 ff 13", "addu16i.d $a0, $a1, -0x4"),
        ("a4 00 15 00", "move $a0, $a1"),
        ("a0 00 00 4c", "jr $a1"),
        ("20 00 00 4c", "ret"),
        ("a4 08 00 4c", "jirl $a0, $a1, 0x8"),
        ("a4 fc 3f 28", "ld.b $a0, $a1, -0x1"),
        ("a4 08 40 28", "ld.h $a0, $a1, 0x2"),
        ("64 20 80 28", "ld.w $a0, $sp, 0x8"),
        ("a4 20 c0 28", "ld.d $a0, $a1, 0x8"),
        ("a4 04 00 2a", "ld.bu $a0, $a1, 0x1"),
        ("a4 08 40 2a", "ld.hu $a0, $a1, 0x2"),
        ("a4 10 80 2a", "ld.wu $a0, $a1, 0x4"),
        ("a4 04 00 29", "st.b $a0, $a1, 0x1"),
        ("a4 08 40 29", "st.h $a0, $a1, 0x2"),
        ("64 20 80 29", "st.w $a0, $sp, 0x8"),
        ("a4 20 c0 29", "st.d $a0, $a1, 0x8"),
        ("a4 18 08 38", "ldx.w $a0, $a1, $a2"),
        ("a4 18 18 38", "stx.w $a0, $a1, $a2"),
        ("a4 18 0c 38", "ldx.d $a0, $a1, $a2"),
        ("a4 08 00 20", "ll.w $a0, $a1, 0x8"),
        ("a4 08 00 21", "sc.w $a0, $a1, 0x8"),
        ("a0 20 c0 2a", "preld 0x0, $a1, 0x8"),
        ("a0 20 00 06", "cacop 0x0, $a1, 0x8"),
        ("04 04 00 04", "csrrd $a0, 0x1"),
        ("24 04 00 04", "csrwr $a0, 0x1"),
        ("a4 04 00 04", "csrxchg $a0, $a1, 0x1"),
        ("00 00 72 38", "dbar 0x0"),
        ("00 80 72 38", "ibar 0x0"),
        ("05 80 48 06", "idle 0x5"),
        ("05 00 2a 00", "break 0x5"),
        ("05 00 2b 00", "syscall 0x5"),
        ("00 38 48 06", "ertn"),
        ("a4 14 00 00", "clz.w $a0, $a1"),
        ("a4 20 00 00", "clo.d $a0, $a1"),
        ("a4 1c 00 00", "ctz.w $a0, $a1"),
        ("a4 50 00 00", "bitrev.w $a0, $a1"),
        ("a4 3c 00 00", "revb.d $a0, $a1"),
        ("a4 5c 00 00", "ext.w.b $a0, $a1"),
        ("a4 8c 6a 00", "bstrpick.w $a0, $a1, 0xa, 0x3"),
        ("a4 0c 6a 00", "bstrins.w $a0, $a1, 0xa, 0x3"),
        ("a4 0c e8 00", "bstrpick.d $a0, $a1, 0x28, 0x3"),
        ("a4 0c a8 00", "bstrins.d $a0, $a1, 0x28, 0x3"),
        ("a4 98 04 00", "alsl.w $a0, $a1, $a2, 0x2"),
        ("a4 98 08 00", "bytepick.w $a0, $a1, $a2, 0x1"),
        ("a4 6c 00 00", "cpucfg $a0, $a1"),
        ("a4 68 00 00", "rdtime.d $a0, $a1"),
        ("a4 18 13 00", "maskeqz $a0, $a1, $a2"),
    ];
    for (text, expected) in cases {
        check(text, Arch::LoongArch64, 0, expected);
    }
    let branches = [
        ("85 10 00 58", "beq $a0, $a1, 0x1010"),
        ("85 10 00 5c", "bne $a0, $a1, 0x1010"),
        ("85 f0 ff 63", "blt $a0, $a1, 0xff0"),
        ("85 20 00 6c", "bgeu $a0, $a1, 0x1020"),
        ("80 10 00 40", "beqz $a0, 0x1010"),
        ("80 10 00 44", "bnez $a0, 0x1010"),
        ("04 00 00 50", "b 0x1010"),
        ("04 00 00 54", "bl 0x1010"),
    ];
    for (text, expected) in branches {
        check(text, Arch::LoongArch64, 0x1000, expected);
    }
}

#[test]
fn loongarch32_decodes_common_instructions() {
    let cases = [
        ("00 00 40 03", "nop"),
        ("a4 f0 bf 02", "addi.w $a0, $a1, -0x4"),
        ("a4 90 c1 02", "addi.d $a0, $a1, 0x64"),
        ("a4 18 10 00", "add.w $a0, $a1, $a2"),
        ("a4 98 10 00", "add.d $a0, $a1, $a2"),
        ("a4 18 11 00", "sub.w $a0, $a1, $a2"),
        ("a4 18 12 00", "slt $a0, $a1, $a2"),
        ("a4 98 12 00", "sltu $a0, $a1, $a2"),
        ("a4 98 14 00", "and $a0, $a1, $a2"),
        ("a4 18 15 00", "or $a0, $a1, $a2"),
        ("a4 98 15 00", "xor $a0, $a1, $a2"),
        ("a4 18 14 00", "nor $a0, $a1, $a2"),
    ];
    for (text, expected) in cases {
        check(text, Arch::LoongArch32, 0, expected);
    }
    let branches = [
        ("85 10 00 58", "beq $a0, $a1, 0x1010"),
        ("85 10 00 5c", "bne $a0, $a1, 0x1010"),
    ];
    for (text, expected) in branches {
        check(text, Arch::LoongArch32, 0x1000, expected);
    }
}

#[test]
fn loongarch_handles_truncated_input() {
    for arch in [Arch::LoongArch64, Arch::LoongArch32] {
        assert_eq!(decode_one(&[], arch, 0), Ok(None));
        assert_eq!(decode_one(&[0x00, 0x00, 0x40], arch, 0), Ok(None));
        assert!(disassemble(&[0x00, 0x00, 0x40, 0x03, 0x00], arch, 0, 4).len() == 1);
    }
}

#[test]
fn loongarch64_decodes_scalar_fp_instructions() {
    let cases = [
        ("a4 98 00 01", "fadd.s $f4, $f5, $f6"),
        ("a4 18 01 01", "fadd.d $f4, $f5, $f6"),
        ("a4 98 02 01", "fsub.s $f4, $f5, $f6"),
        ("a4 18 03 01", "fsub.d $f4, $f5, $f6"),
        ("a4 98 04 01", "fmul.s $f4, $f5, $f6"),
        ("a4 18 05 01", "fmul.d $f4, $f5, $f6"),
        ("a4 98 06 01", "fdiv.s $f4, $f5, $f6"),
        ("a4 18 07 01", "fdiv.d $f4, $f5, $f6"),
        ("a4 98 08 01", "fmax.s $f4, $f5, $f6"),
        ("a4 18 09 01", "fmax.d $f4, $f5, $f6"),
        ("a4 98 0a 01", "fmin.s $f4, $f5, $f6"),
        ("a4 18 0b 01", "fmin.d $f4, $f5, $f6"),
        ("a4 98 0c 01", "fmaxa.s $f4, $f5, $f6"),
        ("a4 18 0d 01", "fmaxa.d $f4, $f5, $f6"),
        ("a4 98 0e 01", "fmina.s $f4, $f5, $f6"),
        ("a4 18 0f 01", "fmina.d $f4, $f5, $f6"),
        ("a4 98 10 01", "fscaleb.s $f4, $f5, $f6"),
        ("a4 18 11 01", "fscaleb.d $f4, $f5, $f6"),
        ("a4 98 12 01", "fcopysign.s $f4, $f5, $f6"),
        ("a4 18 13 01", "fcopysign.d $f4, $f5, $f6"),
        ("a4 18 15 01", "fcvt.d.ld $f4, $f5, $f6"),
        ("a4 04 14 01", "fabs.s $f4, $f5"),
        ("a4 08 14 01", "fabs.d $f4, $f5"),
        ("a4 14 14 01", "fneg.s $f4, $f5"),
        ("a4 18 14 01", "fneg.d $f4, $f5"),
        ("a4 44 14 01", "fsqrt.s $f4, $f5"),
        ("a4 48 14 01", "fsqrt.d $f4, $f5"),
        ("a4 94 14 01", "fmov.s $f4, $f5"),
        ("a4 98 14 01", "fmov.d $f4, $f5"),
        ("a4 24 14 01", "flogb.s $f4, $f5"),
        ("a4 28 14 01", "flogb.d $f4, $f5"),
        ("a4 54 14 01", "frecip.s $f4, $f5"),
        ("a4 78 14 01", "frecipe.d $f4, $f5"),
        ("a4 64 14 01", "frsqrt.s $f4, $f5"),
        ("a4 88 14 01", "frsqrte.d $f4, $f5"),
        ("a4 34 14 01", "fclass.s $f4, $f5"),
        ("a4 38 14 01", "fclass.d $f4, $f5"),
        ("a4 44 1e 01", "frint.s $f4, $f5"),
        ("a4 48 1e 01", "frint.d $f4, $f5"),
        ("a4 18 19 01", "fcvt.s.d $f4, $f5"),
        ("a4 24 19 01", "fcvt.d.s $f4, $f5"),
        ("a4 e0 14 01", "fcvt.ld.d $f4, $f5"),
        ("a4 e4 14 01", "fcvt.ud.d $f4, $f5"),
        ("a4 10 1d 01", "ffint.s.w $f4, $f5"),
        ("a4 18 1d 01", "ffint.s.l $f4, $f5"),
        ("a4 20 1d 01", "ffint.d.w $f4, $f5"),
        ("a4 28 1d 01", "ffint.d.l $f4, $f5"),
        ("a4 04 1b 01", "ftint.w.s $f4, $f5"),
        ("a4 08 1b 01", "ftint.w.d $f4, $f5"),
        ("a4 24 1b 01", "ftint.l.s $f4, $f5"),
        ("a4 28 1b 01", "ftint.l.d $f4, $f5"),
        ("a4 04 1a 01", "ftintrm.w.s $f4, $f5"),
        ("a4 28 1a 01", "ftintrm.l.d $f4, $f5"),
        ("a4 44 1a 01", "ftintrp.w.s $f4, $f5"),
        ("a4 68 1a 01", "ftintrp.l.d $f4, $f5"),
        ("a4 88 1a 01", "ftintrz.w.d $f4, $f5"),
        ("a4 a4 1a 01", "ftintrz.l.s $f4, $f5"),
        ("a4 c4 1a 01", "ftintrne.w.s $f4, $f5"),
        ("a4 e8 1a 01", "ftintrne.l.d $f4, $f5"),
        ("a4 a4 14 01", "movgr2fr.w $f4, $a1"),
        ("a4 a8 14 01", "movgr2fr.d $f4, $a1"),
        ("a4 ac 14 01", "movgr2frh.w $f4, $a1"),
        ("a4 b4 14 01", "movfr2gr.s $a0, $f5"),
        ("a4 b8 14 01", "movfr2gr.d $a0, $f5"),
        ("a4 bc 14 01", "movfrh2gr.s $a0, $f5"),
        ("a4 d0 14 01", "movfr2cf $fcc4, $f5"),
        ("a4 d4 14 01", "movcf2fr $f4, $fcc5"),
        ("a4 d8 14 01", "movgr2cf $fcc4, $a1"),
        ("a4 dc 14 01", "movcf2gr $a0, $fcc5"),
        ("a4 98 13 08", "fmadd.s $f4, $f5, $f6, $f7"),
        ("a4 98 23 08", "fmadd.d $f4, $f5, $f6, $f7"),
        ("a4 98 53 08", "fmsub.s $f4, $f5, $f6, $f7"),
        ("a4 98 63 08", "fmsub.d $f4, $f5, $f6, $f7"),
        ("a4 98 93 08", "fnmadd.s $f4, $f5, $f6, $f7"),
        ("a4 98 a3 08", "fnmadd.d $f4, $f5, $f6, $f7"),
        ("a4 98 d3 08", "fnmsub.s $f4, $f5, $f6, $f7"),
        ("a4 98 e3 08", "fnmsub.d $f4, $f5, $f6, $f7"),
        ("a0 18 12 0c", "fcmp.ceq.s $fcc0, $f5, $f6"),
        ("a0 18 11 0c", "fcmp.clt.s $fcc0, $f5, $f6"),
        ("a0 18 23 0c", "fcmp.cle.d $fcc0, $f5, $f6"),
        ("a0 18 18 0c", "fcmp.cne.s $fcc0, $f5, $f6"),
        ("a0 18 14 0c", "fcmp.cun.s $fcc0, $f5, $f6"),
        ("a0 18 25 0c", "fcmp.cult.d $fcc0, $f5, $f6"),
        ("a0 18 16 0c", "fcmp.cueq.s $fcc0, $f5, $f6"),
        ("a0 18 1a 0c", "fcmp.cor.s $fcc0, $f5, $f6"),
        ("a0 18 10 0c", "fcmp.caf.s $fcc0, $f5, $f6"),
        ("a0 18 2c 0c", "fcmp.cune.d $fcc0, $f5, $f6"),
        ("a0 98 12 0c", "fcmp.seq.s $fcc0, $f5, $f6"),
        ("a0 98 21 0c", "fcmp.slt.d $fcc0, $f5, $f6"),
        ("a0 98 10 0c", "fcmp.saf.s $fcc0, $f5, $f6"),
        ("a4 18 00 0d", "fsel $f4, $f5, $f6, $fcc0"),
        ("a4 98 03 0d", "fsel $f4, $f5, $f6, $fcc7"),
        ("a4 20 00 2b", "fld.s $f4, $a1, 0x8"),
        ("a4 20 40 2b", "fst.s $f4, $a1, 0x8"),
        ("a4 e0 bf 2b", "fld.d $f4, $a1, -0x8"),
        ("a4 20 c0 2b", "fst.d $f4, $a1, 0x8"),
        ("a4 18 30 38", "fldx.s $f4, $a1, $a2"),
        ("a4 18 34 38", "fldx.d $f4, $a1, $a2"),
        ("a4 18 38 38", "fstx.s $f4, $a1, $a2"),
        ("a4 18 3c 38", "fstx.d $f4, $a1, $a2"),
    ];
    for (text, expected) in cases {
        check(text, Arch::LoongArch64, 0, expected);
    }
    let branches = [
        ("00 10 00 48", "bceqz $fcc0, 0x1010"),
        ("a0 11 00 48", "bcnez $fcc5, 0x1010"),
        ("7f f8 ff 4b", "bceqz $fcc3, 0xff8"),
        ("7f fd ff 4b", "bcnez $fcc3, 0xffc"),
    ];
    for (text, expected) in branches {
        check(text, Arch::LoongArch64, 0x1000, expected);
    }
}

#[test]
fn loongarch32_decodes_scalar_fp_instructions() {
    let cases = [
        ("a4 98 00 01", "fadd.s $f4, $f5, $f6"),
        ("a4 98 23 08", "fmadd.d $f4, $f5, $f6, $f7"),
        ("a4 20 c0 2b", "fst.d $f4, $a1, 0x8"),
        ("a4 18 00 0d", "fsel $f4, $f5, $f6, $fcc0"),
        ("a4 d0 14 01", "movfr2cf $fcc4, $f5"),
    ];
    for (text, expected) in cases {
        check(text, Arch::LoongArch32, 0, expected);
    }
    check(
        "00 10 00 48",
        Arch::LoongArch32,
        0x1000,
        "bceqz $fcc0, 0x1010",
    );
}

#[test]
fn loongarch_leaves_vector_atomics_and_bad_fcc_undecoded() {
    for text in [
        "a4 98 13 09", // vfmadd.s
        "a4 98 23 0a", // xvfmadd.d
        "a4 18 0a 70", // vadd.b
        "a4 18 40 38", // vldx
        "a4 18 48 38", // xvldx
        "a4 18 52 0c", // vfcmp.ceq.s
        "a4 98 13 0d", // vbitsel.v
        "a4 18 60 38", // amswap.w
        "a4 18 74 38", // fldgt.s
        "a8 18 12 0c", // fcmp.ceq.s with fcc field 8
        "a4 18 04 0d", // fsel with bits 19..18 set
        "00 06 00 48", // jiscr0 space, bit 9 set
    ] {
        assert_eq!(
            decode_one(&hex(text), Arch::LoongArch64, 0),
            Ok(None),
            "{text}"
        );
    }
    assert_eq!(decode_one(&hex("a4 98 00"), Arch::LoongArch64, 0), Ok(None));
}

#[test]
fn nds32_decodes_32bit_instructions() {
    let cases = [
        ("50 42 ff ff", "addi $r4, $r5, -0x1"),
        ("50 4f 80 08", "addi $r4, $sp, 0x8"),
        ("52 42 80 00", "neg $r4, $r5"),
        ("52 42 80 05", "subri $r4, $r5, 0x5"),
        ("54 42 80 ff", "zeb $r4, $r5"),
        ("54 42 81 23", "andi $r4, $r5, 0x123"),
        ("58 42 81 23", "ori $r4, $r5, 0x123"),
        ("44 41 23 45", "movi $r4, 0x12345"),
        ("44 4f ff ff", "movi $r4, -0x1"),
        ("46 41 23 45", "sethi $r4, 0x12345"),
        ("40 42 98 00", "add $r4, $r5, $r6"),
        ("40 42 98 01", "sub $r4, $r5, $r6"),
        ("40 42 98 02", "and $r4, $r5, $r6"),
        ("40 42 98 04", "or $r4, $r5, $r6"),
        ("40 42 98 05", "nor $r4, $r5, $r6"),
        ("40 42 98 06", "slt $r4, $r5, $r6"),
        ("40 42 80 68", "slli $r4, $r5, 3"),
        ("40 42 80 69", "srli $r4, $r5, 3"),
        ("40 42 80 6a", "srai $r4, $r5, 3"),
        ("40 42 98 0c", "sll $r4, $r5, $r6"),
        ("40 42 80 10", "seb $r4, $r5"),
        ("40 42 80 13", "zeh $r4, $r5"),
        ("42 42 98 24", "mul $r4, $r5, $r6"),
        ("42 42 98 2f", "div $r4, $r5, $r6"),
        ("42 42 80 07", "clz $r4, $r5"),
        ("04 4f 80 04", "lwi $r4, [$sp+0x10]"),
        ("14 4f 80 04", "swi $r4, [$sp+0x10]"),
        ("0c 4f 80 04", "lwi.bi $r4, [$sp], 0x10"),
        ("00 42 80 00", "lbi $r4, [$r5]"),
        ("02 42 ff ff", "lhi $r4, [$r5-0x2]"),
        ("38 42 98 02", "lw $r4, [$r5+$r6]"),
        ("38 42 9a 02", "lw $r4, [$r5+($r6<<2)]"),
        ("38 42 98 04", "lb.bi $r4, [$r5], $r6"),
        ("5c 42 ff ff", "slti $r4, $r5, -0x1"),
        ("40 00 00 09", "nop"),
        ("64 00 00 ab", "syscall 0x5"),
        ("64 00 00 0a", "break"),
        ("64 00 00 08", "dsb"),
    ];
    for (text, expected) in cases {
        check(text, Arch::Nds32, 0, expected);
    }
    let branches = [
        ("4c 42 80 04", "beq $r4, $r5, 0x1008"),
        ("4c 42 c0 04", "bne $r4, $r5, 0x1008"),
        ("4e 42 00 04", "beqz $r4, 0x1008"),
        ("4e 43 ff fe", "bnez $r4, 0xffc"),
        ("4e 44 00 04", "bgez $r4, 0x1008"),
        ("48 00 00 04", "j 0x1008"),
        ("49 00 00 04", "jal 0x1008"),
        ("4a 00 18 00", "jr $r6"),
        ("4a 00 78 20", "ret"),
        ("4b e0 18 01", "jral $r6"),
        ("4a 40 18 01", "jral $r4, $r6"),
    ];
    for (text, expected) in branches {
        check(text, Arch::Nds32, 0x1000, expected);
    }
}

#[test]
fn nds32_decodes_16bit_instructions() {
    let cases = [
        ("92 00", "nop"),
        ("80 85", "mov55 $r4, $r5"),
        ("84 9f", "movi55 $r4, -0x1"),
        ("88 85", "add45 $r4, $r5"),
        ("8c 85", "addi45 $r4, 0x5"),
        ("95 2b", "slli333 $r4, $r5, 3"),
        ("99 2e", "add333 $r4, $r5, $r6"),
        ("9d 2b", "addi333 $r4, $r5, 0x3"),
        ("a1 2a", "lwi333 $r4, [$r5+0x8]"),
        ("a9 2a", "swi333 $r4, [$r5+0x8]"),
        ("97 28", "zeb33 $r4, $r5"),
        ("ff 2c", "mul33 $r4, $r5"),
        ("dd 05", "jr5 $r5"),
        ("dd 9e", "ret5"),
        ("f4 02", "lwi37.sp $r4, [$sp+0x8]"),
        ("f4 82", "swi37.sp $r4, [$sp+0x8]"),
        ("bc 02", "lwi37 $r4, [$fp+0x8]"),
        ("e6 85", "slti45 $r4, 0x5"),
        ("fc 02", "push25 0x10, {$r6, $fp, $gp, $lp}"),
        ("ef fc", "addi10.sp -0x4"),
        ("ea 03", "break16 0x3"),
    ];
    for (text, expected) in cases {
        check(text, Arch::Nds32, 0, expected);
    }
    let branches = [
        ("c4 04", "beqz38 $r4, 0x1008"),
        ("d5 04", "j8 0x1008"),
        ("e8 04", "beqzs8 0x1008"),
    ];
    for (text, expected) in branches {
        check(text, Arch::Nds32, 0x1000, expected);
    }
}

#[test]
fn nds32_handles_truncated_input() {
    assert_eq!(decode_one(&[], Arch::Nds32, 0), Ok(None));
    // A 32-bit opcode with only two bytes available.
    assert_eq!(decode_one(&[0x40, 0x00], Arch::Nds32, 0), Ok(None));
    // A complete 16-bit nop followed by a truncated 32-bit instruction:
    // the sweep keeps the one complete instruction.
    let swept = disassemble(&hex("92 00 40 00"), Arch::Nds32, 0, 4);
    assert_eq!(swept.len(), 1);
    assert_eq!(swept[0].mnemonic, "nop");
}

#[test]
fn nanomips_decodes_32bit_instructions() {
    let cases = [
        ("85 00 fc ff", "addiu $a0, $a1, -0x4"),
        ("00 80 00 c0", "nop"),
        ("45 20 50 21", "addu $a0, $a1, $t4"),
        ("45 20 10 21", "add $a0, $a1, $t4"),
        ("45 20 90 21", "sub $a0, $a1, $t4"),
        ("45 20 50 22", "and $a0, $a1, $t4"),
        ("45 20 90 22", "or $a0, $a1, $t4"),
        ("45 20 10 23", "xor $a0, $a1, $t4"),
        ("45 20 d0 22", "nor $a0, $a1, $t4"),
        ("45 20 50 23", "slt $a0, $a1, $t4"),
        ("45 20 90 23", "sltu $a0, $a1, $t4"),
        ("45 20 10 20", "sllv $a0, $a1, $t4"),
        ("45 20 18 20", "mul $a0, $a1, $t4"),
        ("45 20 18 21", "div $a0, $a1, $t4"),
        ("45 20 58 21", "mod $a0, $a1, $t4"),
        ("85 20 08 00", "seb $a0, $a1"),
        ("8c 20 30 18", "mfc0 $a0, $12, 3"),
        ("85 80 03 c0", "sll $a0, $a1, 3"),
        ("85 80 43 c0", "srl $a0, $a1, 3"),
        ("85 80 83 c0", "sra $a0, $a1, 3"),
        ("85 80 ff 00", "ori $a0, $a1, 0xff"),
        ("85 80 ff 20", "andi $a0, $a1, 0xff"),
        ("85 80 ff 10", "xori $a0, $a1, 0xff"),
        ("85 80 23 41", "slti $a0, $a1, 0x123"),
        ("85 80 04 80", "addiu $a0, $a1, -0x4"),
        ("9d 84 08 80", "lw $a0, 0x8($sp)"),
        ("9d 84 08 90", "sw $a0, 0x8($sp)"),
        ("9d 84 01 00", "lb $a0, 0x1($sp)"),
        ("9d 84 02 60", "lhu $a0, 0x2($sp)"),
        ("9d a4 f8 c0", "lw $a0, -0x8($sp)"),
        ("e4 4b 00 00", "jalrc $ra, $a0"),
        ("45 20 0f 24", "lsa $a0, $a1, $t4, 2"),
        ("85 20 3f 5b", "clz $a0, $a1"),
        ("85 80 c4 f1", "ext $a0, $a1, 4, 8"),
        ("85 80 c4 e1", "ins $a0, $a1, 4, 4"),
        ("94 e0 44 52", "lui $a0, 0x12345000"),
        ("04 00 00 00", "syscall"),
        ("08 00 23 01", "break 0x123"),
        ("8c 44 20 00", "addiu $a0, $gp, 0x20"),
        ("80 40 42 00", "lw $a0, 0x40($gp)"),
    ];
    for (text, expected) in cases {
        check(text, Arch::NanoMips, 0, expected);
    }
    let branches = [
        ("85 88 10 00", "beqc $a1, $a0, 0x1014"),
        ("85 a8 10 00", "bnec $a1, $a0, 0x1014"),
        ("00 28 10 00", "bc 0x1014"),
        ("00 2a 10 00", "balc 0x1014"),
        ("80 c8 10 28", "beqic $a0, 0x5, 0x1014"),
    ];
    for (text, expected) in branches {
        check(text, Arch::NanoMips, 0x1000, expected);
    }
}

#[test]
fn nanomips_decodes_16bit_instructions() {
    let cases = [
        ("08 90", "nop"),
        ("85 10", "move $a0, $a1"),
        ("bc 93", "addiu $sp, $sp, -0x4"),
        ("05 d0", "li $s0, 0x5"),
        ("52 16", "lw $a0, 0x8($a1)"),
        ("52 96", "sw $a0, 0x8($a1)"),
        ("82 34", "lw $a0, 0x8($sp)"),
        ("53 32", "sll $a0, $a1, 3"),
        ("58 32", "srl $a0, $a1, 8"),
        ("52 5e", "lb $a0, 0x2($a1)"),
        ("56 5e", "sb $a0, 0x2($a1)"),
        ("52 7e", "lh $a0, 0x2($a1)"),
        ("5c f2", "andi $a0, $a1, 0xff"),
        ("52 92", "addiu $a0, $a1, 0x8"),
        ("50 52", "not $a0, $a1"),
        ("54 52", "xor $a0, $a1"),
        ("cc b2", "addu $a2, $a0, $a1"),
        ("e0 db", "jrc $ra"),
        ("90 d8", "jalrc $a0"),
        ("02 da", "beqc $s0, $a0, 0x6"),
    ];
    for (text, expected) in cases {
        check(text, Arch::NanoMips, 0, expected);
    }
    let branches = [
        ("08 18", "bc 0x100a"),
        ("08 38", "balc 0x100a"),
        ("08 9a", "beqzc $a0, 0x100a"),
    ];
    for (text, expected) in branches {
        check(text, Arch::NanoMips, 0x1000, expected);
    }
}

#[test]
fn nanomips_handles_truncated_and_48bit_input() {
    assert_eq!(decode_one(&[], Arch::NanoMips, 0), Ok(None));
    assert_eq!(decode_one(&[0x08], Arch::NanoMips, 0), Ok(None));
    // A 32-bit opcode (bit 15 clear) with only the first halfword present.
    assert_eq!(decode_one(&[0x00, 0x00], Arch::NanoMips, 0), Ok(None));
    // The 48-bit pool (011000 in the first halfword) is not decoded.
    let pool48 = hex("00 60 00 00 00 00");
    assert_eq!(decode_one(&pool48, Arch::NanoMips, 0), Ok(None));
    // A 16-bit nop followed by a truncated 32-bit instruction sweeps one.
    let swept = disassemble(&hex("08 90 00 00"), Arch::NanoMips, 0, 4);
    assert_eq!(swept.len(), 1);
    assert_eq!(swept[0].mnemonic, "nop");
}

#[test]
fn elf_disassembly_arch_uses_data_encoding_for_mips() {
    fn elf(machine: u16, little: bool, is64: bool) -> Vec<u8> {
        let mut bytes = vec![0u8; if is64 { 64 } else { 52 }];
        bytes[0] = 0x7f;
        bytes[1] = b'E';
        bytes[2] = b'L';
        bytes[3] = b'F';
        bytes[4] = if is64 { 2 } else { 1 };
        bytes[5] = if little { 1 } else { 2 };
        bytes[6] = 1;
        let put16 = |bytes: &mut [u8], at: usize, value: u16| {
            let raw = if little {
                value.to_le_bytes()
            } else {
                value.to_be_bytes()
            };
            bytes[at..at + 2].copy_from_slice(&raw);
        };
        put16(&mut bytes, 16, 2);
        put16(&mut bytes, 18, machine);
        bytes
    }

    let mipsel = hexcraft::elf::Elf::parse(&elf(8, true, false)).unwrap();
    assert_eq!(mipsel.disassembly_arch(), Some(Arch::MipsLittleEndian));
    let decoded = decode("08 00 a2 8f", Arch::MipsLittleEndian, 0);
    assert_eq!(render(&decoded), "lw $v0, 0x8($sp)");
    assert!(mipsel.decoder().is_some());

    let mips = hexcraft::elf::Elf::parse(&elf(8, false, false)).unwrap();
    assert_eq!(mips.disassembly_arch(), Some(Arch::Mips));

    let loong64 = hexcraft::elf::Elf::parse(&elf(258, true, true)).unwrap();
    assert_eq!(loong64.disassembly_arch(), Some(Arch::LoongArch64));
    let loong32 = hexcraft::elf::Elf::parse(&elf(258, true, false)).unwrap();
    assert_eq!(loong32.disassembly_arch(), Some(Arch::LoongArch32));

    let riscv32 = hexcraft::elf::Elf::parse(&elf(243, true, false)).unwrap();
    assert_eq!(riscv32.disassembly_arch(), Some(Arch::Rv32));
    let riscv64 = hexcraft::elf::Elf::parse(&elf(243, true, true)).unwrap();
    assert_eq!(riscv64.disassembly_arch(), Some(Arch::Rv64));

    let nds32 = hexcraft::elf::Elf::parse(&elf(167, false, false)).unwrap();
    assert_eq!(nds32.disassembly_arch(), Some(Arch::Nds32));
    let nds32le = hexcraft::elf::Elf::parse(&elf(167, true, false)).unwrap();
    assert_eq!(nds32le.disassembly_arch(), Some(Arch::Nds32LittleEndian));

    let aarch64be = hexcraft::elf::Elf::parse(&elf(183, false, true)).unwrap();
    assert_eq!(aarch64be.disassembly_arch(), Some(Arch::AArch64BigEndian));
    let armbe = hexcraft::elf::Elf::parse(&elf(40, false, false)).unwrap();
    assert_eq!(armbe.disassembly_arch(), Some(Arch::AArch32BigEndian));
    let riscv64be = hexcraft::elf::Elf::parse(&elf(243, false, true)).unwrap();
    assert_eq!(riscv64be.disassembly_arch(), Some(Arch::Rv64BigEndian));
    let riscv32be = hexcraft::elf::Elf::parse(&elf(243, false, false)).unwrap();
    assert_eq!(riscv32be.disassembly_arch(), Some(Arch::Rv32BigEndian));
    let ppcle = hexcraft::elf::Elf::parse(&elf(20, true, false)).unwrap();
    assert_eq!(ppcle.disassembly_arch(), Some(Arch::Ppc32LittleEndian));
    let ppc64le = hexcraft::elf::Elf::parse(&elf(21, true, true)).unwrap();
    assert_eq!(ppc64le.disassembly_arch(), Some(Arch::Ppc64LittleEndian));
    let ppc64be = hexcraft::elf::Elf::parse(&elf(21, false, true)).unwrap();
    assert_eq!(ppc64be.disassembly_arch(), Some(Arch::Ppc64));
}

#[test]
fn bi_endian_architectures_decode_both_word_orders() {
    fn swapped(bytes: &[u8], width: usize) -> Vec<u8> {
        bytes
            .chunks_exact(width)
            .flat_map(|chunk| chunk.iter().rev().copied())
            .collect()
    }
    // (little-endian arch, big-endian arch, little-endian bytes, word width, address)
    let cases: &[(Arch, Arch, &[u8], usize, u64)] = &[
        (
            Arch::AArch64,
            Arch::AArch64BigEndian,
            &[0x1f, 0x20, 0x03, 0xd5],
            4,
            0x1000,
        ),
        (
            Arch::AArch32,
            Arch::AArch32BigEndian,
            &[0x00, 0x00, 0xa0, 0xe1],
            4,
            0x1000,
        ),
        (
            Arch::AArch32,
            Arch::AArch32BigEndian,
            &[0x01, 0x20],
            2,
            0x1001,
        ),
        (
            Arch::Rv64,
            Arch::Rv64BigEndian,
            &[0x13, 0x00, 0x00, 0x00],
            4,
            0x1000,
        ),
        (
            Arch::Rv32,
            Arch::Rv32BigEndian,
            &[0x13, 0x00, 0x00, 0x00],
            4,
            0x1000,
        ),
        (
            Arch::Ppc32LittleEndian,
            Arch::Ppc32,
            &[0x00, 0x00, 0x00, 0x60],
            4,
            0x1000,
        ),
        (
            Arch::Ppc64LittleEndian,
            Arch::Ppc64,
            &[0x00, 0x00, 0x00, 0x60],
            4,
            0x1000,
        ),
        (
            Arch::Nds32LittleEndian,
            Arch::Nds32,
            &[0x09, 0x00, 0x00, 0x40],
            4,
            0x1000,
        ),
        (
            Arch::MipsLittleEndian,
            Arch::Mips,
            &[0x00, 0x00, 0x00, 0x00],
            4,
            0x1000,
        ),
    ];
    for &(little_arch, big_arch, little_bytes, width, address) in cases {
        let little = decode_one(little_bytes, little_arch, address)
            .expect("decode")
            .unwrap_or_else(|| panic!("{little_arch:?} did not decode"));
        let big_bytes = swapped(little_bytes, width);
        let big = decode_one(&big_bytes, big_arch, address)
            .expect("decode")
            .unwrap_or_else(|| panic!("{big_arch:?} did not decode"));
        assert_eq!(
            little.mnemonic, big.mnemonic,
            "{little_arch:?} vs {big_arch:?}"
        );
        assert_eq!(
            little.operands, big.operands,
            "{little_arch:?} vs {big_arch:?}"
        );
        assert_eq!(little.length, big.length, "{little_arch:?} vs {big_arch:?}");
    }
}

#[test]
fn coff_mips_decoder_follows_the_file_byte_order() {
    fn coff(little: bool) -> Vec<u8> {
        let mut bytes = vec![0u8; 128];
        let put16 = |bytes: &mut [u8], at: usize, value: u16| {
            let raw = if little {
                value.to_le_bytes()
            } else {
                value.to_be_bytes()
            };
            bytes[at..at + 2].copy_from_slice(&raw);
        };
        let put32 = |bytes: &mut [u8], at: usize, value: u32| {
            let raw = if little {
                value.to_le_bytes()
            } else {
                value.to_be_bytes()
            };
            bytes[at..at + 4].copy_from_slice(&raw);
        };
        // ECOFF magic for MIPS: 0x0166 little-endian, 0x0160 big-endian.
        if little {
            bytes[0] = 0x66;
            bytes[1] = 0x01;
        } else {
            bytes[0] = 0x01;
            bytes[1] = 0x60;
        }
        put16(&mut bytes, 2, 1);
        put32(&mut bytes, 36, 8);
        put32(&mut bytes, 40, 60);
        put32(&mut bytes, 56, 0x20);
        bytes[20..25].copy_from_slice(b".text");
        if little {
            bytes[60..68].copy_from_slice(&hex("08 00 a2 8f 08 00 a2 8f"));
        } else {
            bytes[60..68].copy_from_slice(&hex("8f a2 00 08 8f a2 00 08"));
        }
        bytes
    }

    for (little, arch) in [(true, Arch::MipsLittleEndian), (false, Arch::Mips)] {
        let bytes = coff(little);
        let parsed = hexcraft::coff::Coff::parse(&bytes).unwrap();
        assert_eq!(parsed.decoder().unwrap().arch(), arch, "little={little}");
        let listing = parsed.disassemble(&bytes, &parsed.sections[0], 4);
        assert_eq!(listing.len(), 2, "little={little}");
        assert_eq!(render(&listing[0]), "lw $v0, 0x8($sp)");
    }
}
