//! Instruction disassembly for the architectures found in firmware.
//!
//! [`disassemble`] performs a linear sweep: it decodes one instruction after
//! another and stops at the end of the input, at the first byte sequence the
//! chosen [`Arch`] cannot decode, or at the instruction cap. [`decode_one`]
//! decodes a single instruction and reports typed errors for input that cannot
//! be decoded at all.
//!
//! Every read is bounds-checked against the input and every instruction length
//! is capped at [`MAX_INSTRUCTION_LENGTH`] bytes, so hostile input yields a
//! short result, never a panic.

use std::fmt;

/// Longest instruction any decoder in this module emits, in bytes.
///
/// x86 allows at most 15 bytes per instruction; the fixed-width architectures
/// use 2 or 4.
pub const MAX_INSTRUCTION_LENGTH: usize = 15;

/// Architecture whose machine code can be disassembled.
///
/// The variants up to [`Arch::S390x`] mirror the targets of the `alf` ELF tool
/// (`/home/markus/alf/src/arch.rs`, `enum Target`) one for one, in the same
/// order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arch {
    /// x86-64 (AMD64/Intel 64). x86 has one byte order, little-endian; there
    /// is no big-endian x86-64.
    X86_64,
    /// 32-bit x86, little-endian only, like x86-64.
    I386,
    /// ARM AArch64, little-endian word storage.
    AArch64,
    /// ARM AArch64 with big-endian word storage.
    AArch64BigEndian,
    /// ARM AArch32, little-endian: A32 instructions at even addresses,
    /// Thumb/Thumb-2 at odd addresses (the Thumb bit of an ARM ELF symbol
    /// value).
    AArch32,
    /// ARM AArch32 with big-endian word storage.
    AArch32BigEndian,
    /// RISC-V RV64I, little-endian.
    Rv64,
    /// RISC-V RV64I, big-endian.
    Rv64BigEndian,
    /// RISC-V RV32I, little-endian.
    Rv32,
    /// RISC-V RV32I, big-endian.
    Rv32BigEndian,
    /// LoongArch 64-bit. LoongArch is little-endian only: the Reference
    /// Manual (Vol. 1, §2.1.6) defines bit designations as always
    /// little-endian, and the instruction encoding defines only the
    /// LSB-first order (clang rejects `-mbig-endian` for loongarch64).
    LoongArch64,
    /// LoongArch 32-bit, little-endian only, like LoongArch64.
    LoongArch32,
    /// Andes NDS32 with big-endian instruction storage.
    Nds32,
    /// Andes NDS32 with little-endian instruction storage: the form the
    /// `alf` target matrix lists (ELF32 LE toolchains); GNU and Capstone
    /// also define the big-endian storage of [`Arch::Nds32`].
    Nds32LittleEndian,
    /// nanoMIPS, little-endian (the mipsel form) only: only little-endian
    /// toolchains are in scope here.
    NanoMips,
    /// MIPS, 32- and 64-bit instruction sets, big-endian.
    Mips,
    /// MIPS, 32- and 64-bit instruction sets, little-endian.
    MipsLittleEndian,
    /// PowerPC 32-bit, big-endian.
    Ppc32,
    /// PowerPC 32-bit, little-endian.
    Ppc32LittleEndian,
    /// PowerPC 64-bit, big-endian.
    Ppc64,
    /// PowerPC 64-bit, little-endian.
    Ppc64LittleEndian,
    /// IBM z/Architecture (s390x). s390x has one byte order in Linux:
    /// big-endian.
    S390x,
    /// DEC Alpha, little-endian. `alf` has no such target; ECOFF files do.
    Alpha,
}

impl Arch {
    /// Every architecture, in the order of `alf`'s `Target` enum (each
    /// target's byte-order variants together), then the ones `alf` lacks.
    pub const ALL: [Arch; 23] = [
        Arch::X86_64,
        Arch::I386,
        Arch::AArch64,
        Arch::AArch64BigEndian,
        Arch::AArch32,
        Arch::AArch32BigEndian,
        Arch::Rv64,
        Arch::Rv64BigEndian,
        Arch::Rv32,
        Arch::Rv32BigEndian,
        Arch::LoongArch64,
        Arch::LoongArch32,
        Arch::Nds32,
        Arch::Nds32LittleEndian,
        Arch::NanoMips,
        Arch::Mips,
        Arch::MipsLittleEndian,
        Arch::Ppc32,
        Arch::Ppc32LittleEndian,
        Arch::Ppc64,
        Arch::Ppc64LittleEndian,
        Arch::S390x,
        Arch::Alpha,
    ];

    /// Short human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86-64",
            Arch::I386 => "x86 (i386)",
            Arch::AArch64 => "AArch64",
            Arch::AArch64BigEndian => "AArch64 (big-endian)",
            Arch::AArch32 => "AArch32",
            Arch::AArch32BigEndian => "AArch32 (big-endian)",
            Arch::Rv64 => "RISC-V RV64",
            Arch::Rv64BigEndian => "RISC-V RV64 (big-endian)",
            Arch::Rv32 => "RISC-V RV32",
            Arch::Rv32BigEndian => "RISC-V RV32 (big-endian)",
            Arch::LoongArch64 => "LoongArch64",
            Arch::LoongArch32 => "LoongArch32",
            Arch::Nds32 => "NDS32",
            Arch::Nds32LittleEndian => "NDS32 (little-endian)",
            Arch::NanoMips => "nanoMIPS",
            Arch::Mips => "MIPS",
            Arch::MipsLittleEndian => "MIPS (little-endian)",
            Arch::Ppc32 => "PowerPC 32-bit",
            Arch::Ppc32LittleEndian => "PowerPC 32-bit (little-endian)",
            Arch::Ppc64 => "PowerPC 64-bit",
            Arch::Ppc64LittleEndian => "PowerPC 64-bit (little-endian)",
            Arch::S390x => "s390x",
            Arch::Alpha => "Alpha",
        }
    }

    /// Whether a decoder exists for this architecture.
    pub fn is_supported(self) -> bool {
        self.decoder().is_some()
    }

    /// The decoder for this architecture, or `None` when it is not implemented.
    pub fn decoder(self) -> Option<&'static dyn Decoder> {
        match self {
            Arch::X86_64 => Some(&X86_64_DECODER),
            Arch::I386 => Some(&X86_32_DECODER),
            Arch::AArch64 => Some(&AARCH64_DECODER),
            Arch::AArch64BigEndian => Some(&AARCH64_BIG_ENDIAN_DECODER),
            Arch::AArch32 => Some(&AARCH32_DECODER),
            Arch::AArch32BigEndian => Some(&AARCH32_BIG_ENDIAN_DECODER),
            Arch::Rv64 => Some(&RISCV64_DECODER),
            Arch::Rv64BigEndian => Some(&RISCV64_BIG_ENDIAN_DECODER),
            Arch::Rv32 => Some(&RISCV32_DECODER),
            Arch::Rv32BigEndian => Some(&RISCV32_BIG_ENDIAN_DECODER),
            Arch::Mips => Some(&MIPS_BIG_ENDIAN_DECODER),
            Arch::MipsLittleEndian => Some(&MIPS_LITTLE_ENDIAN_DECODER),
            Arch::Ppc32 => Some(&PPC32_DECODER),
            Arch::Ppc32LittleEndian => Some(&PPC32_LITTLE_ENDIAN_DECODER),
            Arch::Ppc64 => Some(&PPC64_DECODER),
            Arch::Ppc64LittleEndian => Some(&PPC64_LITTLE_ENDIAN_DECODER),
            Arch::S390x => Some(&S390X_DECODER),
            Arch::Alpha => Some(&ALPHA_DECODER),
            Arch::LoongArch64 => Some(&LOONGARCH64_DECODER),
            Arch::LoongArch32 => Some(&LOONGARCH32_DECODER),
            Arch::Nds32 => Some(&NDS32_DECODER),
            Arch::Nds32LittleEndian => Some(&NDS32_LITTLE_ENDIAN_DECODER),
            Arch::NanoMips => Some(&NANOMIPS_DECODER),
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why a decode could not even be attempted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisasmError {
    /// No decoder exists for the architecture.
    Unsupported(Arch),
    /// The instruction would be longer than [`MAX_INSTRUCTION_LENGTH`].
    InstructionTooLong { address: u64, limit: usize },
}

impl fmt::Display for DisasmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DisasmError::Unsupported(arch) => write!(f, "no decoder for {arch}"),
            DisasmError::InstructionTooLong { address, limit } => {
                write!(
                    f,
                    "instruction at 0x{address:x} exceeds the {limit}-byte limit"
                )
            }
        }
    }
}

impl std::error::Error for DisasmError {}

/// One decoded instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    /// Virtual address of the first byte.
    pub address: u64,
    /// Instruction length in bytes; always `bytes.len()`.
    pub length: usize,
    /// Operation name, lower case, Intel-style (`mov`, `add`, `bne`).
    pub mnemonic: String,
    /// Comma-separated operands in Intel order (destination first), empty
    /// when the instruction takes none.
    pub operands: String,
    /// The raw instruction bytes.
    pub bytes: Vec<u8>,
}

impl Instruction {
    /// Builds an instruction from its bytes.
    pub fn new(
        address: u64,
        bytes: &[u8],
        mnemonic: impl Into<String>,
        operands: impl Into<String>,
    ) -> Self {
        Self {
            address,
            length: bytes.len(),
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            bytes: bytes.to_vec(),
        }
    }

    /// Address just past the instruction, saturating at the top of the space.
    pub fn end_address(&self) -> u64 {
        self.address.saturating_add(self.length as u64)
    }
}

impl fmt::Display for Instruction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:08x}  ", self.address)?;
        for (index, byte) in self.bytes.iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{byte:02x}")?;
        }
        // Keep the mnemonic column aligned across mixed-length instructions.
        for _ in self.bytes.len()..MAX_INSTRUCTION_LENGTH {
            f.write_str("   ")?;
        }
        f.write_str("  ")?;
        f.write_str(&self.mnemonic)?;
        if !self.operands.is_empty() {
            write!(f, " {}", self.operands)?;
        }
        Ok(())
    }
}

/// One architecture's instruction decoder.
pub trait Decoder {
    /// The architecture this decoder handles.
    fn arch(&self) -> Arch;

    /// Decodes the instruction at the start of `bytes`.
    ///
    /// `Ok(None)` means the bytes are not an instruction this decoder
    /// supports (or the input is too short); `Err` means the input cannot be
    /// decoded at all, such as an architecture without a decoder.
    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError>;
}

/// The decoder for `arch`, or `None` when the architecture is not implemented.
pub fn decoder_for(arch: Arch) -> Option<&'static dyn Decoder> {
    arch.decoder()
}

/// Decodes one instruction at `address`.
///
/// Returns `Ok(None)` for bytes that are not a supported instruction or that
/// end before the instruction does, and a typed [`DisasmError`] when the
/// architecture has no decoder or the encoding would exceed
/// [`MAX_INSTRUCTION_LENGTH`].
pub fn decode_one(
    bytes: &[u8],
    arch: Arch,
    address: u64,
) -> Result<Option<Instruction>, DisasmError> {
    match arch.decoder() {
        Some(decoder) => decoder.decode(bytes, address),
        None => Err(DisasmError::Unsupported(arch)),
    }
}

/// List at most `limit` instructions of the code of a section, loaded at
/// `address`.
///
/// `word` reads an instruction of a set whose instructions are all four bytes:
/// one the decoder does not know is then listed as `.word`. Without it the
/// listing ends there.
pub fn listing(
    decoder: &dyn Decoder,
    code: &[u8],
    address: u64,
    word: Option<fn([u8; 4]) -> u32>,
    limit: usize,
) -> Vec<Instruction> {
    let mut listing = Vec::new();
    let mut offset = 0;
    while offset < code.len() && listing.len() < limit {
        // An odd address selects Thumb in the AArch32 decoder.
        let at = address.wrapping_add(offset as u64);
        let instruction = match decoder.decode(&code[offset..], at) {
            Ok(Some(mut instruction)) => {
                let thumb_masked = matches!(decoder.arch(), Arch::AArch32 | Arch::AArch32BigEndian);
                instruction.address = at & !u64::from(thumb_masked);
                instruction
            }
            _ => match (word, code.get(offset..offset + 4)) {
                (Some(word), Some(bytes)) => {
                    let value = word([bytes[0], bytes[1], bytes[2], bytes[3]]);
                    Instruction::new(at, bytes, ".word", format!("{value:#010x}"))
                }
                _ => break,
            },
        };
        if instruction.length == 0 {
            break;
        }
        offset += instruction.length;
        listing.push(instruction);
    }
    listing
}

/// Linear sweep over `bytes`, decoded as `arch` starting at `base_address`.
///
/// Stops at the first byte sequence that cannot be decoded, at the end of the
/// input, or after `max_instructions` instructions. Architectures without a
/// decoder yield an empty vector.
pub fn disassemble(
    bytes: &[u8],
    arch: Arch,
    base_address: u64,
    max_instructions: usize,
) -> Vec<Instruction> {
    if max_instructions == 0 || bytes.is_empty() {
        return Vec::new();
    }
    let Some(decoder) = arch.decoder() else {
        return Vec::new();
    };
    let mut instructions = Vec::with_capacity(max_instructions.min(bytes.len()));
    let mut offset = 0;
    let mut address = base_address;
    while offset < bytes.len() && instructions.len() < max_instructions {
        let Ok(Some(instruction)) = decoder.decode(&bytes[offset..], address) else {
            break;
        };
        // A decoder must make progress and stay inside the slice; a broken
        // one stops the sweep instead of looping or panicking.
        if instruction.length == 0 || instruction.length > bytes.len() - offset {
            break;
        }
        offset += instruction.length;
        let next = address.checked_add(instruction.length as u64);
        instructions.push(instruction);
        match next {
            Some(next) => address = next,
            None => break,
        }
    }
    instructions
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Sign-extends the low `bits` of `value` to a 64-bit signed integer.
fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// Formats a signed value as `0x1f` or `-0x1f`.
fn signed_hex(value: i64) -> String {
    if value < 0 {
        format!("-0x{:x}", value.unsigned_abs())
    } else {
        format!("0x{value:x}")
    }
}

// ---------------------------------------------------------------------------
// x86 / x86-64
// ---------------------------------------------------------------------------

const X86_CONDITIONS: [&str; 16] = [
    "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g",
];

/// End of an internal decode attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecodeEnd {
    /// The input ended inside the instruction.
    Truncated,
    /// The instruction would exceed [`MAX_INSTRUCTION_LENGTH`].
    TooLong,
    /// The bytes are not an instruction this decoder supports.
    Invalid,
}

/// Bounds-checked, length-capped reader over the instruction bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn read_u8(&mut self) -> Result<u8, DecodeEnd> {
        if self.pos >= MAX_INSTRUCTION_LENGTH {
            return Err(DecodeEnd::TooLong);
        }
        let byte = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or(DecodeEnd::Truncated)?;
        self.pos += 1;
        Ok(byte)
    }

    /// Reads a little-endian unsigned integer of `width` bytes.
    fn read_uint(&mut self, width: usize) -> Result<u64, DecodeEnd> {
        debug_assert!((1..=8).contains(&width));
        let end = self.pos.checked_add(width).ok_or(DecodeEnd::TooLong)?;
        if end > MAX_INSTRUCTION_LENGTH {
            return Err(DecodeEnd::TooLong);
        }
        let slice = self.bytes.get(self.pos..end).ok_or(DecodeEnd::Truncated)?;
        self.pos = end;
        Ok(slice
            .iter()
            .enumerate()
            .fold(0u64, |value, (index, &byte)| {
                value | (u64::from(byte) << (8 * index))
            }))
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct X86Prefixes {
    operand_size: bool,
    address_size: bool,
    lock: bool,
    rep: Option<u8>,
    segment: Option<u8>,
    rex: Option<u8>,
}

#[derive(Clone, Copy, Debug)]
struct ModRm {
    raw: u8,
}

impl ModRm {
    fn mode(self) -> u8 {
        self.raw >> 6
    }

    fn reg(self) -> u8 {
        (self.raw >> 3) & 7
    }

    fn rm(self) -> u8 {
        self.raw & 7
    }
}

#[derive(Clone, Copy)]
struct X86Decoder {
    bits: u8,
}

static X86_32_DECODER: X86Decoder = X86Decoder { bits: 32 };
static X86_64_DECODER: X86Decoder = X86Decoder { bits: 64 };

impl Decoder for X86Decoder {
    fn arch(&self) -> Arch {
        if self.bits == 64 {
            Arch::X86_64
        } else {
            Arch::I386
        }
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        decode_x86(bytes, address, self.bits)
    }
}

fn decode_x86(bytes: &[u8], address: u64, bits: u8) -> Result<Option<Instruction>, DisasmError> {
    let mut machine = X86Machine {
        reader: Reader::new(bytes),
        address,
        bits,
        prefixes: X86Prefixes::default(),
        operand_size: 32,
        address_size: 32,
    };
    match machine.run() {
        Ok((mnemonic, operands)) => {
            let length = machine.reader.pos;
            Ok(Some(Instruction::new(
                address,
                &bytes[..length],
                mnemonic,
                operands,
            )))
        }
        Err(DecodeEnd::Truncated | DecodeEnd::Invalid) => Ok(None),
        Err(DecodeEnd::TooLong) => Err(DisasmError::InstructionTooLong {
            address,
            limit: MAX_INSTRUCTION_LENGTH,
        }),
    }
}

struct X86Machine<'a> {
    reader: Reader<'a>,
    address: u64,
    bits: u8,
    prefixes: X86Prefixes,
    operand_size: u8,
    address_size: u8,
}

impl<'a> X86Machine<'a> {
    fn run(&mut self) -> Result<(String, String), DecodeEnd> {
        self.read_prefixes()?;
        let opcode = self.reader.read_u8()?;
        let (mut mnemonic, operands) = match opcode {
            0x0F => {
                let second = self.reader.read_u8()?;
                self.two_byte(second)?
            }
            _ => self.one_byte(opcode)?,
        };
        if self.prefixes.lock {
            let lockable = matches!(
                mnemonic.as_str(),
                "add"
                    | "adc"
                    | "and"
                    | "dec"
                    | "inc"
                    | "neg"
                    | "not"
                    | "or"
                    | "sbb"
                    | "sub"
                    | "xor"
                    | "xchg"
            );
            if !lockable || !operands.contains('[') {
                return Err(DecodeEnd::Invalid);
            }
            mnemonic.insert_str(0, "lock ");
        }
        Ok((mnemonic, operands))
    }

    fn read_prefixes(&mut self) -> Result<(), DecodeEnd> {
        loop {
            let Some(byte) = self.reader.peek() else {
                return Err(DecodeEnd::Truncated);
            };
            match byte {
                0x66 => self.prefixes.operand_size = true,
                0x67 => self.prefixes.address_size = true,
                0xF0 => self.prefixes.lock = true,
                0xF2 | 0xF3 => self.prefixes.rep = Some(byte),
                0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 => self.prefixes.segment = Some(byte),
                0x40..=0x4F if self.bits == 64 => self.prefixes.rex = Some(byte & 0x0F),
                _ => break,
            }
            // A legacy prefix after REX makes the REX ineffective.
            if !(0x40..=0x4F).contains(&byte) {
                self.prefixes.rex = None;
            }
            self.reader.read_u8()?;
        }
        self.operand_size = if self.bits == 64 {
            if self.prefixes.rex.is_some_and(|rex| rex & 8 != 0) {
                64
            } else if self.prefixes.operand_size {
                16
            } else {
                32
            }
        } else if self.prefixes.operand_size {
            16
        } else {
            32
        };
        self.address_size = if self.bits == 64 {
            if self.prefixes.address_size { 32 } else { 64 }
        } else if self.prefixes.address_size {
            16
        } else {
            32
        };
        Ok(())
    }

    fn has_rex(&self) -> bool {
        self.prefixes.rex.is_some()
    }

    fn rex_r(&self) -> u8 {
        self.prefixes.rex.map_or(0, |rex| (rex & 4) << 1)
    }

    fn rex_x(&self) -> u8 {
        self.prefixes.rex.map_or(0, |rex| (rex & 2) << 2)
    }

    fn rex_b(&self) -> u8 {
        self.prefixes.rex.map_or(0, |rex| (rex & 1) << 3)
    }

    fn register(&self, index: u8, size: u8) -> String {
        let index = index & 0xF;
        const NAMES8: [&str; 8] = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"];
        const NAMES8_REX: [&str; 16] = [
            "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b",
            "r12b", "r13b", "r14b", "r15b",
        ];
        const NAMES16: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
        const NAMES32: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
        const NAMES64: [&str; 8] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
        match size {
            8 => {
                if self.has_rex() {
                    NAMES8_REX[index as usize].to_string()
                } else if index < 8 {
                    NAMES8[index as usize].to_string()
                } else {
                    format!("r{index}b")
                }
            }
            16 => {
                if index < 8 {
                    NAMES16[index as usize].to_string()
                } else {
                    format!("r{index}w")
                }
            }
            32 => {
                if index < 8 {
                    NAMES32[index as usize].to_string()
                } else {
                    format!("r{index}d")
                }
            }
            _ => {
                if index < 8 {
                    NAMES64[index as usize].to_string()
                } else {
                    format!("r{index}")
                }
            }
        }
    }

    fn read_modrm(&mut self) -> Result<ModRm, DecodeEnd> {
        Ok(ModRm {
            raw: self.reader.read_u8()?,
        })
    }

    /// Formats the r/m operand of `modrm`, reading SIB and displacement bytes.
    fn rm_operand(&mut self, modrm: ModRm, size: u8) -> Result<String, DecodeEnd> {
        if modrm.mode() == 3 {
            let index = modrm.rm() | self.rex_b();
            return Ok(self.register(index, size));
        }
        let mut text = String::new();
        if let Some(segment) = self.prefixes.segment {
            text.push_str(segment_name(segment));
            text.push(':');
        }
        match self.address_size {
            16 => self.address_16(modrm, &mut text)?,
            32 => self.address_3264(modrm, &mut text, false)?,
            64 => self.address_3264(modrm, &mut text, true)?,
            _ => return Err(DecodeEnd::Invalid),
        }
        Ok(text)
    }

    fn address_16(&mut self, modrm: ModRm, text: &mut String) -> Result<(), DecodeEnd> {
        let mode = modrm.mode();
        let rm = modrm.rm();
        let (base, index) = match rm {
            0 => ("bx", Some("si")),
            1 => ("bx", Some("di")),
            2 => ("bp", Some("si")),
            3 => ("bp", Some("di")),
            4 => ("si", None),
            5 => ("di", None),
            6 => ("bp", None),
            _ => ("bx", None),
        };
        let displacement = match mode {
            0 if rm == 6 => Some((self.reader.read_uint(2)? as u16 as i64, true)),
            0 => None,
            1 => Some((self.reader.read_uint(1)? as u8 as i8 as i64, false)),
            2 => Some((self.reader.read_uint(2)? as u16 as i16 as i64, false)),
            _ => return Err(DecodeEnd::Invalid),
        };
        text.push('[');
        let mut wrote = false;
        if !(mode == 0 && rm == 6) {
            text.push_str(base);
            wrote = true;
            if let Some(index) = index {
                text.push('+');
                text.push_str(index);
            }
        }
        if let Some((disp, absolute)) = displacement {
            if absolute {
                text.push_str(&format!("0x{:x}", disp as u64 & 0xFFFF));
            } else if disp < 0 {
                text.push_str(&format!("-0x{:x}", disp.unsigned_abs()));
            } else if disp > 0 {
                if wrote {
                    text.push('+');
                }
                text.push_str(&format!("0x{disp:x}"));
            }
        }
        text.push(']');
        Ok(())
    }

    fn address_3264(
        &mut self,
        modrm: ModRm,
        text: &mut String,
        long: bool,
    ) -> Result<(), DecodeEnd> {
        let mode = modrm.mode();
        let rm = modrm.rm();
        let register_size = if long { 64 } else { 32 };
        let mut base: Option<u8> = None;
        let mut index: Option<u8> = None;
        let mut scale = 1u8;
        let mut displacement = 0i64;
        let mut absolute = false;
        let mut rip = false;

        if rm == 4 {
            let sib = self.reader.read_u8()?;
            scale = 1 << (sib >> 6);
            let index_bits = (sib >> 3) & 7;
            if index_bits != 4 || self.rex_x() != 0 {
                index = Some(index_bits | self.rex_x());
            }
            let base_bits = sib & 7;
            if mode == 0 && base_bits == 5 {
                displacement = self.reader.read_uint(4)? as u32 as i32 as i64;
                absolute = true;
            } else {
                base = Some(base_bits | self.rex_b());
            }
        } else if mode == 0 && rm == 5 {
            displacement = self.reader.read_uint(4)? as u32 as i32 as i64;
            if long {
                rip = true;
            } else {
                absolute = true;
            }
        } else {
            base = Some(rm | self.rex_b());
        }

        match mode {
            1 => displacement = self.reader.read_uint(1)? as u8 as i8 as i64,
            2 => displacement = self.reader.read_uint(4)? as u32 as i32 as i64,
            _ => {}
        }

        text.push('[');
        let mut wrote = false;
        if rip {
            text.push_str("rip");
            wrote = true;
        } else if let Some(base) = base {
            text.push_str(&self.register(base, register_size));
            wrote = true;
        }
        if let Some(index) = index {
            if wrote {
                text.push('+');
            }
            text.push_str(&self.register(index, register_size));
            if scale != 1 {
                text.push_str(&format!("*{scale}"));
            }
            wrote = true;
        }
        if absolute {
            text.push_str(&format!("0x{:x}", displacement as u64 & 0xFFFF_FFFF));
        } else if displacement < 0 {
            text.push_str(&format!("-0x{:x}", displacement.unsigned_abs()));
        } else if displacement > 0 {
            if wrote {
                text.push('+');
            }
            text.push_str(&format!("0x{displacement:x}"));
        }
        text.push(']');
        Ok(())
    }

    fn branch_width(&self) -> usize {
        if self.bits == 64 {
            4
        } else if self.operand_size == 16 {
            2
        } else {
            4
        }
    }

    fn relative_8(&mut self, mnemonic: &str) -> Result<(String, String), DecodeEnd> {
        self.relative_displacement(mnemonic, 1)
    }

    fn relative_displacement(
        &mut self,
        mnemonic: &str,
        width: usize,
    ) -> Result<(String, String), DecodeEnd> {
        let displacement = match width {
            1 => self.reader.read_uint(1)? as u8 as i8 as i64,
            2 => self.reader.read_uint(2)? as u16 as i16 as i64,
            _ => self.reader.read_uint(4)? as u32 as i32 as i64,
        };
        let next = self.address.wrapping_add(self.reader.pos as u64);
        let target = next.wrapping_add(displacement as u64);
        Ok((mnemonic.to_string(), format!("0x{target:x}")))
    }

    fn accumulator(&mut self, opcode: u8) -> Result<(String, String), DecodeEnd> {
        const NAMES: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
        let mnemonic = NAMES[((opcode >> 3) & 7) as usize];
        if opcode & 7 == 4 {
            let immediate = self.reader.read_uint(1)?;
            Ok((
                mnemonic.to_string(),
                format!("{}, 0x{immediate:x}", self.register(0, 8)),
            ))
        } else {
            let size = self.operand_size;
            let width = if size == 64 { 4 } else { (size / 8) as usize };
            let immediate = self.reader.read_uint(width)?;
            Ok((
                mnemonic.to_string(),
                format!("{}, 0x{immediate:x}", self.register(0, size)),
            ))
        }
    }

    fn arithmetic(&mut self, opcode: u8) -> Result<(String, String), DecodeEnd> {
        const NAMES: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
        let mnemonic = NAMES[((opcode >> 3) & 7) as usize];
        let form = opcode & 7;
        // Forms 6 and 7 are the segment push/pop and BCD opcodes, not ALU.
        if form > 3 {
            return Err(DecodeEnd::Invalid);
        }
        let size = if form.is_multiple_of(2) {
            8
        } else {
            self.operand_size
        };
        let modrm = self.read_modrm()?;
        let register = self.register(modrm.reg() | self.rex_r(), size);
        let rm = self.rm_operand(modrm, size)?;
        let (destination, source) = if form < 2 {
            (rm, register)
        } else {
            (register, rm)
        };
        Ok((mnemonic.to_string(), format!("{destination}, {source}")))
    }

    fn push_pop(&mut self, opcode: u8, push: bool) -> Result<(String, String), DecodeEnd> {
        let size = if self.bits == 64 {
            if self.operand_size == 16 { 16 } else { 64 }
        } else {
            self.operand_size
        };
        let register = self.register((opcode & 7) | self.rex_b(), size);
        Ok((if push { "push" } else { "pop" }.to_string(), register))
    }

    fn movsxd_or_arpl(&mut self) -> Result<(String, String), DecodeEnd> {
        let modrm = self.read_modrm()?;
        if self.bits == 64 {
            let destination_size = if self.prefixes.rex.is_some_and(|rex| rex & 8 != 0) {
                64
            } else {
                32
            };
            let register = self.register(modrm.reg() | self.rex_r(), destination_size);
            let rm = self.rm_operand(modrm, 32)?;
            Ok(("movsxd".to_string(), format!("{register}, {rm}")))
        } else {
            let register = self.register(modrm.reg(), 16);
            let rm = self.rm_operand(modrm, 16)?;
            Ok(("arpl".to_string(), format!("{rm}, {register}")))
        }
    }

    fn imul_immediate(&mut self, opcode: u8) -> Result<(String, String), DecodeEnd> {
        let size = self.operand_size;
        let modrm = self.read_modrm()?;
        let register = self.register(modrm.reg() | self.rex_r(), size);
        let rm = self.rm_operand(modrm, size)?;
        let immediate = if opcode == 0x6B {
            signed_hex(self.reader.read_uint(1)? as u8 as i8 as i64)
        } else {
            let width = if size == 64 { 4 } else { (size / 8) as usize };
            format!("0x{:x}", self.reader.read_uint(width)?)
        };
        Ok(("imul".to_string(), format!("{register}, {rm}, {immediate}")))
    }

    fn group1(&mut self, opcode: u8) -> Result<(String, String), DecodeEnd> {
        const NAMES: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
        if opcode == 0x82 && self.bits == 64 {
            return Err(DecodeEnd::Invalid);
        }
        let modrm = self.read_modrm()?;
        let size = if opcode == 0x80 || opcode == 0x82 {
            8
        } else {
            self.operand_size
        };
        let mnemonic = NAMES[(modrm.reg() & 7) as usize];
        let rm = self.rm_operand(modrm, size)?;
        let immediate = match opcode {
            0x80 | 0x82 => format!("0x{:x}", self.reader.read_uint(1)?),
            0x83 => signed_hex(self.reader.read_uint(1)? as u8 as i8 as i64),
            _ => {
                let width = if size == 64 { 4 } else { (size / 8) as usize };
                format!("0x{:x}", self.reader.read_uint(width)?)
            }
        };
        Ok((mnemonic.to_string(), format!("{rm}, {immediate}")))
    }

    fn group2(&mut self, opcode: u8) -> Result<(String, String), DecodeEnd> {
        const NAMES: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"];
        let modrm = self.read_modrm()?;
        let size = if opcode & 1 == 0 {
            8
        } else {
            self.operand_size
        };
        let rm = self.rm_operand(modrm, size)?;
        let count = match opcode {
            0xC0 | 0xC1 => format!("0x{:x}", self.reader.read_uint(1)?),
            0xD0 | 0xD1 => "1".to_string(),
            0xD2 | 0xD3 => "cl".to_string(),
            _ => return Err(DecodeEnd::Invalid),
        };
        Ok((
            NAMES[(modrm.reg() & 7) as usize].to_string(),
            format!("{rm}, {count}"),
        ))
    }

    fn group3(&mut self, opcode: u8) -> Result<(String, String), DecodeEnd> {
        let modrm = self.read_modrm()?;
        let size = if opcode == 0xF6 { 8 } else { self.operand_size };
        let rm = self.rm_operand(modrm, size)?;
        let mnemonic = match modrm.reg() & 7 {
            0 | 1 => {
                let width = if size == 64 { 4 } else { (size / 8) as usize };
                let immediate = self.reader.read_uint(width)?;
                return Ok(("test".to_string(), format!("{rm}, 0x{immediate:x}")));
            }
            2 => "not",
            3 => "neg",
            4 => "mul",
            5 => "imul",
            6 => "div",
            _ => "idiv",
        };
        Ok((mnemonic.to_string(), rm))
    }

    fn group4(&mut self) -> Result<(String, String), DecodeEnd> {
        let modrm = self.read_modrm()?;
        let mnemonic = match modrm.reg() & 7 {
            0 => "inc",
            1 => "dec",
            _ => return Err(DecodeEnd::Invalid),
        };
        let rm = self.rm_operand(modrm, 8)?;
        Ok((mnemonic.to_string(), rm))
    }

    fn group5(&mut self) -> Result<(String, String), DecodeEnd> {
        let modrm = self.read_modrm()?;
        match modrm.reg() & 7 {
            0 | 1 => {
                let mnemonic = if modrm.reg() & 7 == 0 { "inc" } else { "dec" };
                let rm = self.rm_operand(modrm, self.operand_size)?;
                Ok((mnemonic.to_string(), rm))
            }
            2 | 4 => {
                let mnemonic = if modrm.reg() & 7 == 2 { "call" } else { "jmp" };
                let size = if self.bits == 64 {
                    64
                } else {
                    self.operand_size
                };
                let rm = self.rm_operand(modrm, size)?;
                Ok((mnemonic.to_string(), rm))
            }
            6 => {
                let size = if self.bits == 64 {
                    if self.operand_size == 16 { 16 } else { 64 }
                } else {
                    self.operand_size
                };
                let rm = self.rm_operand(modrm, size)?;
                Ok(("push".to_string(), rm))
            }
            _ => Err(DecodeEnd::Invalid),
        }
    }

    fn group1a(&mut self) -> Result<(String, String), DecodeEnd> {
        let modrm = self.read_modrm()?;
        if modrm.reg() != 0 {
            return Err(DecodeEnd::Invalid);
        }
        let size = if self.bits == 64 {
            if self.operand_size == 16 { 16 } else { 64 }
        } else {
            self.operand_size
        };
        let rm = self.rm_operand(modrm, size)?;
        Ok(("pop".to_string(), rm))
    }

    fn lea(&mut self) -> Result<(String, String), DecodeEnd> {
        let modrm = self.read_modrm()?;
        if modrm.mode() == 3 {
            return Err(DecodeEnd::Invalid);
        }
        let register = self.register(modrm.reg() | self.rex_r(), self.operand_size);
        let rm = self.rm_operand(modrm, self.operand_size)?;
        Ok(("lea".to_string(), format!("{register}, {rm}")))
    }

    fn move_op(&mut self, opcode: u8) -> Result<(String, String), DecodeEnd> {
        let size = if opcode & 1 == 0 {
            8
        } else {
            self.operand_size
        };
        let modrm = self.read_modrm()?;
        let register = self.register(modrm.reg() | self.rex_r(), size);
        let rm = self.rm_operand(modrm, size)?;
        let (destination, source) = if opcode & 2 == 0 {
            (rm, register)
        } else {
            (register, rm)
        };
        Ok(("mov".to_string(), format!("{destination}, {source}")))
    }

    fn xchg(&mut self, opcode: u8) -> Result<(String, String), DecodeEnd> {
        let size = if opcode & 1 == 0 {
            8
        } else {
            self.operand_size
        };
        let modrm = self.read_modrm()?;
        let register = self.register(modrm.reg() | self.rex_r(), size);
        let rm = self.rm_operand(modrm, size)?;
        Ok(("xchg".to_string(), format!("{rm}, {register}")))
    }

    fn string_op(&mut self, opcode: u8) -> (String, String) {
        let suffix = match self.operand_size {
            16 => "w",
            32 => "d",
            _ => "q",
        };
        let byte = opcode & 1 == 0;
        let base = match opcode & !1 {
            0xA4 => "movs",
            0xA6 => "cmps",
            0xAA => "stos",
            0xAC => "lods",
            _ => "scas",
        };
        let mut mnemonic = String::new();
        if let Some(rep) = self.prefixes.rep {
            match (rep, base) {
                (0xF3, "cmps" | "scas") => mnemonic.push_str("repe "),
                (0xF2, "cmps" | "scas") => mnemonic.push_str("repne "),
                (0xF3, _) => mnemonic.push_str("rep "),
                _ => {}
            }
        }
        mnemonic.push_str(base);
        if byte {
            mnemonic.push('b');
        } else {
            mnemonic.push_str(suffix);
        }
        (mnemonic, String::new())
    }

    fn one_byte(&mut self, opcode: u8) -> Result<(String, String), DecodeEnd> {
        match opcode {
            0x00..=0x3F if matches!(opcode & 7, 4 | 5) => self.accumulator(opcode),
            0x00..=0x3F => self.arithmetic(opcode),
            0x40..=0x4F => {
                let register = self.register(opcode & 7, self.operand_size);
                let mnemonic = if opcode & 8 == 0 { "inc" } else { "dec" };
                Ok((mnemonic.to_string(), register))
            }
            0x50..=0x57 => self.push_pop(opcode, true),
            0x58..=0x5F => self.push_pop(opcode, false),
            0x63 => self.movsxd_or_arpl(),
            0x68 => {
                let width = if self.bits == 64 {
                    4
                } else {
                    (self.operand_size / 8) as usize
                };
                let immediate = self.reader.read_uint(width)?;
                Ok(("push".to_string(), format!("0x{immediate:x}")))
            }
            0x6A => {
                let immediate = self.reader.read_uint(1)? as u8 as i8 as i64;
                Ok(("push".to_string(), signed_hex(immediate)))
            }
            0x69 | 0x6B => self.imul_immediate(opcode),
            0x70..=0x7F => {
                let mnemonic = format!("j{}", X86_CONDITIONS[(opcode - 0x70) as usize]);
                self.relative_8(&mnemonic)
            }
            0x80..=0x83 => self.group1(opcode),
            0x84 | 0x85 => {
                let size = if opcode == 0x84 { 8 } else { self.operand_size };
                let modrm = self.read_modrm()?;
                let register = self.register(modrm.reg() | self.rex_r(), size);
                let rm = self.rm_operand(modrm, size)?;
                Ok(("test".to_string(), format!("{rm}, {register}")))
            }
            0x86 | 0x87 => self.xchg(opcode),
            0x88..=0x8B => self.move_op(opcode),
            0x8D => self.lea(),
            0x8F => self.group1a(),
            0x90 => {
                if self.rex_b() != 0 {
                    let size = self.operand_size;
                    Ok((
                        "xchg".to_string(),
                        format!("{}, {}", self.register(0, size), self.register(8, size)),
                    ))
                } else {
                    Ok(("nop".to_string(), String::new()))
                }
            }
            0x91..=0x97 => {
                let size = self.operand_size;
                let other = (opcode & 7) | self.rex_b();
                Ok((
                    "xchg".to_string(),
                    format!("{}, {}", self.register(0, size), self.register(other, size)),
                ))
            }
            0x98 => {
                let mnemonic = match self.operand_size {
                    16 => "cbw",
                    32 => "cwde",
                    _ => "cdqe",
                };
                Ok((mnemonic.to_string(), String::new()))
            }
            0x99 => {
                let mnemonic = match self.operand_size {
                    16 => "cwd",
                    32 => "cdq",
                    _ => "cqo",
                };
                Ok((mnemonic.to_string(), String::new()))
            }
            0x9C => {
                let mnemonic = self.flag_mnemonic("pushf", "pushfd", "pushfq");
                Ok((mnemonic, String::new()))
            }
            0x9D => {
                let mnemonic = self.flag_mnemonic("popf", "popfd", "popfq");
                Ok((mnemonic, String::new()))
            }
            0x9E => Ok(("sahf".to_string(), String::new())),
            0x9F => Ok(("lahf".to_string(), String::new())),
            0xA4..=0xA7 | 0xAA..=0xAF => Ok(self.string_op(opcode)),
            0xA8 | 0xA9 => {
                let size = if opcode == 0xA8 { 8 } else { self.operand_size };
                let width = if size == 8 {
                    1
                } else if size == 16 {
                    2
                } else {
                    4
                };
                let immediate = self.reader.read_uint(width)?;
                Ok((
                    "test".to_string(),
                    format!("{}, 0x{immediate:x}", self.register(0, size)),
                ))
            }
            0xB0..=0xB7 => {
                let register = self.register(opcode & 7, 8);
                let immediate = self.reader.read_uint(1)?;
                Ok(("mov".to_string(), format!("{register}, 0x{immediate:x}")))
            }
            0xB8..=0xBF => {
                let size = self.operand_size;
                let register = self.register((opcode & 7) | self.rex_b(), size);
                let width = if size == 64 { 8 } else { (size / 8) as usize };
                let immediate = self.reader.read_uint(width)?;
                Ok(("mov".to_string(), format!("{register}, 0x{immediate:x}")))
            }
            0xC0 | 0xC1 | 0xD0..=0xD3 => self.group2(opcode),
            0xC2 => {
                let immediate = self.reader.read_uint(2)?;
                Ok(("ret".to_string(), format!("0x{immediate:x}")))
            }
            0xC3 => Ok(("ret".to_string(), String::new())),
            0xC6 | 0xC7 => {
                let modrm = self.read_modrm()?;
                if modrm.reg() != 0 {
                    return Err(DecodeEnd::Invalid);
                }
                let size = if opcode == 0xC6 { 8 } else { self.operand_size };
                let rm = self.rm_operand(modrm, size)?;
                let width = if size == 64 { 4 } else { (size / 8) as usize };
                let immediate = self.reader.read_uint(width)?;
                Ok(("mov".to_string(), format!("{rm}, 0x{immediate:x}")))
            }
            0xCC => Ok(("int3".to_string(), String::new())),
            0xCD => {
                let immediate = self.reader.read_uint(1)?;
                Ok(("int".to_string(), format!("0x{immediate:x}")))
            }
            0xE0..=0xE3 => {
                let mnemonic = match opcode {
                    0xE0 => "loopne",
                    0xE1 => "loope",
                    0xE2 => "loop",
                    _ => match self.address_size {
                        16 => "jcxz",
                        32 => "jecxz",
                        _ => "jrcxz",
                    },
                };
                self.relative_8(mnemonic)
            }
            0xE8 => {
                let width = self.branch_width();
                self.relative_displacement("call", width)
            }
            0xE9 => {
                let width = self.branch_width();
                self.relative_displacement("jmp", width)
            }
            0xEB => self.relative_8("jmp"),
            0xF4 => Ok(("hlt".to_string(), String::new())),
            0xF6 | 0xF7 => self.group3(opcode),
            0xFA => Ok(("cli".to_string(), String::new())),
            0xFB => Ok(("sti".to_string(), String::new())),
            0xFC => Ok(("cld".to_string(), String::new())),
            0xFD => Ok(("std".to_string(), String::new())),
            0xFE => self.group4(),
            0xFF => self.group5(),
            _ => Err(DecodeEnd::Invalid),
        }
    }

    fn flag_mnemonic(&self, short: &str, double: &str, quad: &str) -> String {
        if self.bits == 64 {
            if self.operand_size == 16 {
                short.to_string()
            } else {
                quad.to_string()
            }
        } else if self.operand_size == 16 {
            short.to_string()
        } else {
            double.to_string()
        }
    }

    fn two_byte(&mut self, opcode: u8) -> Result<(String, String), DecodeEnd> {
        match opcode {
            0x05 => Ok(("syscall".to_string(), String::new())),
            0x0B => Ok(("ud2".to_string(), String::new())),
            0x1F => {
                let modrm = self.read_modrm()?;
                let rm = self.rm_operand(modrm, self.operand_size)?;
                Ok(("nop".to_string(), rm))
            }
            0x31 => Ok(("rdtsc".to_string(), String::new())),
            0x34 => Ok(("sysenter".to_string(), String::new())),
            0x35 => Ok(("sysexit".to_string(), String::new())),
            0x40..=0x4F => {
                let size = self.operand_size;
                let modrm = self.read_modrm()?;
                let register = self.register(modrm.reg() | self.rex_r(), size);
                let rm = self.rm_operand(modrm, size)?;
                let mnemonic = format!("cmov{}", X86_CONDITIONS[(opcode - 0x40) as usize]);
                Ok((mnemonic, format!("{register}, {rm}")))
            }
            0x80..=0x8F => {
                let width = self.branch_width();
                let mnemonic = format!("j{}", X86_CONDITIONS[(opcode - 0x80) as usize]);
                self.relative_displacement(&mnemonic, width)
            }
            0x90..=0x9F => {
                let modrm = self.read_modrm()?;
                let rm = self.rm_operand(modrm, 8)?;
                let mnemonic = format!("set{}", X86_CONDITIONS[(opcode - 0x90) as usize]);
                Ok((mnemonic, rm))
            }
            0xA2 => Ok(("cpuid".to_string(), String::new())),
            0xAF => {
                let size = self.operand_size;
                let modrm = self.read_modrm()?;
                let register = self.register(modrm.reg() | self.rex_r(), size);
                let rm = self.rm_operand(modrm, size)?;
                Ok(("imul".to_string(), format!("{register}, {rm}")))
            }
            0xB6 | 0xB7 => {
                let destination = self.operand_size;
                let source = if opcode == 0xB6 { 8 } else { 16 };
                let modrm = self.read_modrm()?;
                let register = self.register(modrm.reg() | self.rex_r(), destination);
                let rm = self.rm_operand(modrm, source)?;
                Ok(("movzx".to_string(), format!("{register}, {rm}")))
            }
            0xBE | 0xBF => {
                let destination = self.operand_size;
                let source = if opcode == 0xBE { 8 } else { 16 };
                let modrm = self.read_modrm()?;
                let register = self.register(modrm.reg() | self.rex_r(), destination);
                let rm = self.rm_operand(modrm, source)?;
                Ok(("movsx".to_string(), format!("{register}, {rm}")))
            }
            0xC8..=0xCF => {
                let size = if self.operand_size == 64 { 64 } else { 32 };
                let register = self.register((opcode & 7) | self.rex_b(), size);
                Ok(("bswap".to_string(), register))
            }
            _ => Err(DecodeEnd::Invalid),
        }
    }
}

fn segment_name(byte: u8) -> &'static str {
    match byte {
        0x26 => "es",
        0x2E => "cs",
        0x36 => "ss",
        0x3E => "ds",
        0x64 => "fs",
        0x65 => "gs",
        _ => "",
    }
}

// ---------------------------------------------------------------------------
// ARM (A32)
// ---------------------------------------------------------------------------

fn arm_reg(index: u8) -> &'static str {
    const NAMES: [&str; 16] = [
        "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp",
        "lr", "pc",
    ];
    NAMES[index as usize & 0xF]
}

fn arm_condition(condition: u8) -> &'static str {
    const NAMES: [&str; 15] = [
        "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "",
    ];
    NAMES[condition as usize & 0xF]
}

fn arm_shift_name(shift: u32) -> &'static str {
    match shift & 3 {
        0 => "lsl",
        1 => "lsr",
        2 => "asr",
        _ => "ror",
    }
}

/// Formats `Rm {, shift}` for a shifted-register operand.
fn arm_shifted_register(word: u32) -> String {
    let rm = arm_reg((word & 0xF) as u8);
    let shift = (word >> 5) & 3;
    let amount = (word >> 7) & 0x1F;
    match (shift, amount) {
        (0, 0) => rm.to_string(),
        (1, 0) => format!("{rm}, lsr #32"),
        (2, 0) => format!("{rm}, asr #32"),
        (3, 0) => format!("{rm}, rrx"),
        _ => format!("{rm}, {} #{amount}", arm_shift_name(shift)),
    }
}

/// Formats the ARM operand-2 field: an immediate or a shifted register.
fn arm_operand2(word: u32) -> String {
    if word & (1 << 25) != 0 {
        let rotate = ((word >> 8) & 0xF) * 2;
        let value = (word & 0xFF).rotate_right(rotate);
        format!("#0x{value:x}")
    } else if word & (1 << 4) != 0 {
        let rm = arm_reg((word & 0xF) as u8);
        let shift = (word >> 5) & 3;
        let rs = arm_reg(((word >> 8) & 0xF) as u8);
        format!("{rm}, {} {rs}", arm_shift_name(shift))
    } else {
        arm_shifted_register(word)
    }
}

fn arm_register_list(list: u16) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut index = 0u16;
    while index < 16 {
        if list & (1 << index) != 0 {
            let start = index;
            while index + 1 < 16 && list & (1 << (index + 1)) != 0 {
                index += 1;
            }
            if index == start {
                parts.push(arm_reg(start as u8).to_string());
            } else {
                parts.push(format!("{}-{}", arm_reg(start as u8), arm_reg(index as u8)));
            }
        }
        index += 1;
    }
    format!("{{{}}}", parts.join(", "))
}

fn arm_address_operand(base: u8, offset: String, pre: bool, writeback: bool) -> String {
    if pre {
        if offset.is_empty() {
            format!("[{}]", arm_reg(base))
        } else {
            format!(
                "[{}, {}]{}",
                arm_reg(base),
                offset,
                if writeback { "!" } else { "" }
            )
        }
    } else {
        format!("[{}], {offset}", arm_reg(base))
    }
}

struct ArmDecoder {
    endian: Endian,
}

/// AArch32 entry point: A32 at even addresses, Thumb/Thumb-2 at odd ones.
///
/// An ARM ELF symbol whose value has bit 0 set is a Thumb function, so an odd
/// address is the natural selector when only one [`Arch`] variant covers both
/// instruction sets. The decoded instruction carries the aligned address.
struct AArch32Decoder {
    endian: Endian,
}

static AARCH32_DECODER: AArch32Decoder = AArch32Decoder {
    endian: Endian::Little,
};
static AARCH32_BIG_ENDIAN_DECODER: AArch32Decoder = AArch32Decoder {
    endian: Endian::Big,
};

impl Decoder for AArch32Decoder {
    fn arch(&self) -> Arch {
        match self.endian {
            Endian::Little => Arch::AArch32,
            Endian::Big => Arch::AArch32BigEndian,
        }
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        if address & 1 != 0 {
            ThumbDecoder {
                endian: self.endian,
            }
            .decode(bytes, address & !1)
        } else {
            ArmDecoder {
                endian: self.endian,
            }
            .decode(bytes, address)
        }
    }
}

impl Decoder for ArmDecoder {
    fn arch(&self) -> Arch {
        match self.endian {
            Endian::Little => Arch::AArch32,
            Endian::Big => Arch::AArch32BigEndian,
        }
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        let Some(word) = read_u32_endian(bytes, 0, self.endian) else {
            return Ok(None);
        };
        Ok(decode_arm_word(word, address)
            .map(|(mnemonic, operands)| Instruction::new(address, &bytes[..4], mnemonic, operands)))
    }
}

fn decode_arm_word(word: u32, address: u64) -> Option<(String, String)> {
    let condition = (word >> 28) as u8 & 0xF;
    if condition == 0xF {
        return decode_arm_unconditional(word, address);
    }
    let suffix = arm_condition(condition);

    // Hints share the MSR-immediate space.
    if word & 0x0FFF_FF00 == 0x0320_F000 {
        let hint = match word & 0xFF {
            0 => "nop",
            1 => "yield",
            2 => "wfe",
            3 => "wfi",
            4 => "sev",
            _ => return None,
        };
        return Some((format!("{hint}{suffix}"), String::new()));
    }

    if word & 0x0FFF_FFF0 == 0x012F_FF10 {
        return Some((
            format!("bx{suffix}"),
            arm_reg((word & 0xF) as u8).to_string(),
        ));
    }
    if word & 0x0FFF_FFF0 == 0x012F_FF20 {
        return Some((
            format!("bxj{suffix}"),
            arm_reg((word & 0xF) as u8).to_string(),
        ));
    }
    if word & 0x0FFF_FFF0 == 0x012F_FF30 {
        return Some((
            format!("blx{suffix}"),
            arm_reg((word & 0xF) as u8).to_string(),
        ));
    }

    if word & 0x0FBF_0FFF == 0x010F_0000 {
        let rd = ((word >> 12) & 0xF) as u8;
        let psr = if word & (1 << 22) != 0 {
            "spsr"
        } else {
            "cpsr"
        };
        return Some((format!("mrs{suffix}"), format!("{}, {psr}", arm_reg(rd))));
    }

    if word & 0x0FB0_FFF0 == 0x0120_F000 {
        let rm = arm_reg((word & 0xF) as u8);
        let psr = if word & (1 << 22) != 0 {
            "spsr"
        } else {
            "cpsr"
        };
        return Some((format!("msr{suffix}"), format!("{psr}, {rm}")));
    }

    if word & 0x0FB0_F000 == 0x0320_F000 {
        let rotate = ((word >> 8) & 0xF) * 2;
        let value = (word & 0xFF).rotate_right(rotate);
        let psr = if word & (1 << 22) != 0 {
            "spsr"
        } else {
            "cpsr"
        };
        return Some((format!("msr{suffix}"), format!("{psr}, #0x{value:x}")));
    }

    if word & 0x0FF0_0000 == 0x0300_0000 {
        let immediate = (((word >> 16) & 0xF) << 12) | (word & 0xFFF);
        let rd = ((word >> 12) & 0xF) as u8;
        return Some((
            format!("movw{suffix}"),
            format!("{}, #0x{immediate:x}", arm_reg(rd)),
        ));
    }
    if word & 0x0FF0_0000 == 0x0340_0000 {
        let immediate = (((word >> 16) & 0xF) << 12) | (word & 0xFFF);
        let rd = ((word >> 12) & 0xF) as u8;
        return Some((
            format!("movt{suffix}"),
            format!("{}, #0x{immediate:x}", arm_reg(rd)),
        ));
    }

    if word & 0x0FC0_00F0 == 0x0000_0090 {
        let accumulate = word & (1 << 21) != 0;
        let set_flags = word & (1 << 20) != 0;
        let rd = ((word >> 16) & 0xF) as u8;
        let rs = ((word >> 8) & 0xF) as u8;
        let rm = (word & 0xF) as u8;
        let rn = ((word >> 12) & 0xF) as u8;
        let mut mnemonic = if accumulate { "mla" } else { "mul" }.to_string();
        if set_flags {
            mnemonic.push('s');
        }
        mnemonic.push_str(suffix);
        let operands = if accumulate {
            format!(
                "{}, {}, {}, {}",
                arm_reg(rd),
                arm_reg(rm),
                arm_reg(rs),
                arm_reg(rn)
            )
        } else {
            format!("{}, {}, {}", arm_reg(rd), arm_reg(rm), arm_reg(rs))
        };
        return Some((mnemonic, operands));
    }

    if word & 0x0F80_00F0 == 0x0080_0090 {
        let signed = word & (1 << 22) != 0;
        let accumulate = word & (1 << 21) != 0;
        let set_flags = word & (1 << 20) != 0;
        let rd_hi = ((word >> 16) & 0xF) as u8;
        let rd_lo = ((word >> 12) & 0xF) as u8;
        let rs = ((word >> 8) & 0xF) as u8;
        let rm = (word & 0xF) as u8;
        let mnemonic = match (signed, accumulate) {
            (false, false) => "umull",
            (false, true) => "umlal",
            (true, false) => "smull",
            (true, true) => "smlal",
        };
        let mut mnemonic = mnemonic.to_string();
        if set_flags {
            mnemonic.push('s');
        }
        mnemonic.push_str(suffix);
        return Some((
            mnemonic,
            format!(
                "{}, {}, {}, {}",
                arm_reg(rd_lo),
                arm_reg(rd_hi),
                arm_reg(rm),
                arm_reg(rs)
            ),
        ));
    }

    if word & 0x0FB0_0FF0 == 0x0100_0090 {
        let byte = word & (1 << 22) != 0;
        let rd = ((word >> 12) & 0xF) as u8;
        let rm = (word & 0xF) as u8;
        let rn = ((word >> 16) & 0xF) as u8;
        let mnemonic = format!("swp{}{suffix}", if byte { "b" } else { "" });
        return Some((
            mnemonic,
            format!("{}, {}, [{}]", arm_reg(rd), arm_reg(rm), arm_reg(rn)),
        ));
    }

    // Extra load/store: halfword, signed byte and signed halfword.
    if word & 0x0E00_0090 == 0x0000_0090 {
        let op = (word >> 5) & 3;
        if op == 0 {
            return None;
        }
        let load = word & (1 << 20) != 0;
        let mnemonic = match (op, load) {
            (1, false) => "strh",
            (1, true) => "ldrh",
            (2, true) => "ldrsb",
            (3, true) => "ldrsh",
            _ => return None,
        };
        let pre = word & (1 << 24) != 0;
        let up = word & (1 << 23) != 0;
        let writeback = word & (1 << 21) != 0;
        let rn = ((word >> 16) & 0xF) as u8;
        let rd = ((word >> 12) & 0xF) as u8;
        let mut offset = if word & (1 << 22) != 0 {
            let immediate = ((word >> 4) & 0xF0) | (word & 0xF);
            if up {
                format!("#0x{immediate:x}")
            } else {
                format!("#-0x{immediate:x}")
            }
        } else {
            arm_reg((word & 0xF) as u8).to_string()
        };
        if !pre && offset.is_empty() {
            offset = "#0".to_string();
        }
        let address_text = arm_address_operand(rn, offset, pre, writeback);
        return Some((
            format!("{mnemonic}{suffix}"),
            format!("{}, {address_text}", arm_reg(rd)),
        ));
    }

    if word & 0x0C00_0000 == 0 {
        return decode_arm_data_processing(word);
    }

    if word & 0x0C00_0000 == 0x0400_0000 {
        let pre = word & (1 << 24) != 0;
        let up = word & (1 << 23) != 0;
        let byte = word & (1 << 22) != 0;
        let writeback = word & (1 << 21) != 0;
        let load = word & (1 << 20) != 0;
        let rn = ((word >> 16) & 0xF) as u8;
        let rd = ((word >> 12) & 0xF) as u8;
        let offset = word & 0xFFF;
        let mut offset_text = if word & (1 << 25) != 0 {
            if word & (1 << 4) != 0 {
                return None;
            }
            arm_shifted_register(word)
        } else if offset == 0 {
            String::new()
        } else if up {
            format!("#0x{offset:x}")
        } else {
            format!("#-0x{offset:x}")
        };
        if !pre && offset_text.is_empty() {
            offset_text = "#0".to_string();
        }
        let mnemonic = format!(
            "{}{}{suffix}",
            if load { "ldr" } else { "str" },
            if byte { "b" } else { "" }
        );
        let address_text = arm_address_operand(rn, offset_text, pre, writeback);
        return Some((mnemonic, format!("{}, {address_text}", arm_reg(rd))));
    }

    if word & 0x0E00_0000 == 0x0800_0000 {
        let pre = word & (1 << 24) != 0;
        let up = word & (1 << 23) != 0;
        let psr = word & (1 << 22) != 0;
        let writeback = word & (1 << 21) != 0;
        let load = word & (1 << 20) != 0;
        let rn = ((word >> 16) & 0xF) as u8;
        let list = arm_register_list((word & 0xFFFF) as u16);
        if rn == 13 && load && !pre && up && writeback {
            return Some((format!("pop{suffix}"), list));
        }
        if rn == 13 && !load && pre && !up && writeback {
            return Some((format!("push{suffix}"), list));
        }
        let mode = match (pre, up) {
            (false, true) => "ia",
            (true, true) => "ib",
            (false, false) => "da",
            (true, false) => "db",
        };
        let mnemonic = format!(
            "{}{}{}{suffix}",
            if load { "ldm" } else { "stm" },
            mode,
            if psr { "^" } else { "" }
        );
        return Some((
            mnemonic,
            format!(
                "{}{}, {list}",
                arm_reg(rn),
                if writeback { "!" } else { "" }
            ),
        ));
    }

    if word & 0x0E00_0000 == 0x0A00_0000 {
        let offset = sign_extend(((word & 0x00FF_FFFF) << 2) as u64, 26);
        let target = address.wrapping_add(8).wrapping_add(offset as u64);
        let link = word & (1 << 24) != 0;
        return Some((
            format!("{}{suffix}", if link { "bl" } else { "b" }),
            format!("0x{target:x}"),
        ));
    }

    if word & 0x0FF0_00F0 == 0x07F0_00F0 {
        let immediate = ((word >> 8) & 0xF000) | (word & 0xF);
        return Some((format!("udf{suffix}"), format!("#0x{immediate:x}")));
    }

    if word & 0x0F00_0000 == 0x0F00_0000 {
        return Some((
            format!("svc{suffix}"),
            format!("#0x{:x}", word & 0x00FF_FFFF),
        ));
    }

    None
}

fn decode_arm_data_processing(word: u32) -> Option<(String, String)> {
    const NAMES: [&str; 16] = [
        "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn", "orr",
        "mov", "bic", "mvn",
    ];
    let condition = (word >> 28) as u8 & 0xF;
    let suffix = arm_condition(condition);
    let opcode = ((word >> 21) & 0xF) as usize;
    let set_flags = word & (1 << 20) != 0;
    // TST/TEQ/CMP/CMN only exist with the S bit set; without it the
    // encoding is undefined.
    if (8..=11).contains(&opcode) && !set_flags {
        return None;
    }
    let rn = ((word >> 16) & 0xF) as u8;
    let rd = ((word >> 12) & 0xF) as u8;
    let mut mnemonic = NAMES[opcode].to_string();
    if set_flags && !(8..=11).contains(&opcode) {
        mnemonic.push('s');
    }
    mnemonic.push_str(suffix);
    let operand2 = arm_operand2(word);
    let operands = match opcode {
        8..=11 => format!("{}, {operand2}", arm_reg(rn)),
        13 | 15 => format!("{}, {operand2}", arm_reg(rd)),
        _ => format!("{}, {}, {operand2}", arm_reg(rd), arm_reg(rn)),
    };
    Some((mnemonic, operands))
}

fn decode_arm_unconditional(word: u32, address: u64) -> Option<(String, String)> {
    if word & 0x0E00_0000 == 0x0A00_0000 {
        let h = ((word >> 24) & 1) as u64;
        let immediate = (((word & 0x00FF_FFFF) as u64) << 2) | (h << 1);
        let offset = sign_extend(immediate, 26);
        let target = address.wrapping_add(8).wrapping_add(offset as u64);
        return Some(("blx".to_string(), format!("0x{target:x}")));
    }
    None
}

// ---------------------------------------------------------------------------
// Thumb / Thumb-2
// ---------------------------------------------------------------------------

struct ThumbDecoder {
    endian: Endian,
}

impl Decoder for ThumbDecoder {
    fn arch(&self) -> Arch {
        match self.endian {
            Endian::Little => Arch::AArch32,
            Endian::Big => Arch::AArch32BigEndian,
        }
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        let Some(first) = read_u16_endian(bytes, 0, self.endian) else {
            return Ok(None);
        };
        if first >> 11 >= 0b11101 {
            let Some(second) = read_u16_endian(bytes, 2, self.endian) else {
                return Ok(None);
            };
            Ok(
                decode_thumb32(first, second, address).map(|(mnemonic, operands)| {
                    Instruction::new(address, &bytes[..4], mnemonic, operands)
                }),
            )
        } else {
            Ok(decode_thumb16(first, address).map(|(mnemonic, operands)| {
                Instruction::new(address, &bytes[..2], mnemonic, operands)
            }))
        }
    }
}

fn thumb_register_list(list: u16) -> String {
    arm_register_list(list)
}

fn decode_thumb16(h: u16, address: u64) -> Option<(String, String)> {
    let rd = (h & 7) as u8;
    let rn = ((h >> 3) & 7) as u8;
    let rm = ((h >> 6) & 7) as u8;
    match h >> 11 {
        0b00000 => Some((
            "lsls".to_string(),
            format!("{}, {}, #{}", arm_reg(rd), arm_reg(rn), (h >> 6) & 0x1F),
        )),
        0b00001 => Some((
            "lsrs".to_string(),
            format!("{}, {}, #{}", arm_reg(rd), arm_reg(rn), (h >> 6) & 0x1F),
        )),
        0b00010 => Some((
            "asrs".to_string(),
            format!("{}, {}, #{}", arm_reg(rd), arm_reg(rn), (h >> 6) & 0x1F),
        )),
        0b00011 => {
            let subtract = h & 0x0200 != 0;
            let mnemonic = if subtract { "subs" } else { "adds" };
            if h & 0x0400 != 0 {
                let immediate = (h >> 6) & 7;
                Some((
                    mnemonic.to_string(),
                    format!("{}, {}, #{}", arm_reg(rd), arm_reg(rn), immediate),
                ))
            } else {
                Some((
                    mnemonic.to_string(),
                    format!("{}, {}, {}", arm_reg(rd), arm_reg(rn), arm_reg(rm)),
                ))
            }
        }
        0b00100..=0b00111 => {
            let mnemonic = match h >> 11 {
                0b00100 => "movs",
                0b00101 => "cmp",
                0b00110 => "adds",
                _ => "subs",
            };
            Some((
                mnemonic.to_string(),
                format!("{}, #{}", arm_reg(((h >> 8) & 7) as u8), h & 0xFF),
            ))
        }
        0b01000 => {
            // 0x4400-0x47FF is the high-register group, the rest is ALU.
            if h & 0xFC00 == 0x4400 {
                let op = (h >> 8) & 3;
                let destination = ((h & 7) | (((h >> 7) & 1) << 3)) as u8;
                let source = (((h >> 3) & 7) | (((h >> 6) & 1) << 3)) as u8;
                match op {
                    0 => Some((
                        "add".to_string(),
                        format!("{}, {}", arm_reg(destination), arm_reg(source)),
                    )),
                    1 => Some((
                        "cmp".to_string(),
                        format!("{}, {}", arm_reg(destination), arm_reg(source)),
                    )),
                    2 => Some((
                        "mov".to_string(),
                        format!("{}, {}", arm_reg(destination), arm_reg(source)),
                    )),
                    _ => {
                        if h & 0x0080 != 0 {
                            Some(("blx".to_string(), arm_reg(source).to_string()))
                        } else {
                            Some(("bx".to_string(), arm_reg(source).to_string()))
                        }
                    }
                }
            } else {
                const NAMES: [&str; 16] = [
                    "ands", "eors", "lsls", "lsrs", "asrs", "adcs", "sbcs", "rors", "tst", "rsbs",
                    "cmp", "cmn", "orrs", "muls", "bics", "mvns",
                ];
                let op = ((h >> 6) & 0xF) as usize;
                let operands = if op == 9 {
                    format!("{}, {}, #0", arm_reg(rd), arm_reg(rn))
                } else {
                    format!("{}, {}", arm_reg(rd), arm_reg(rn))
                };
                Some((NAMES[op].to_string(), operands))
            }
        }
        0b01001 => {
            let rt = ((h >> 8) & 7) as u8;
            let immediate = (h & 0xFF) as u32 * 4;
            Some((
                "ldr".to_string(),
                format!("{}, [pc, #0x{immediate:x}]", arm_reg(rt)),
            ))
        }
        0b01010 | 0b01011 => {
            const NAMES: [&str; 8] = [
                "str", "strh", "strb", "ldrsb", "ldr", "ldrh", "ldrb", "ldrsh",
            ];
            let op = ((h >> 9) & 7) as usize;
            Some((
                NAMES[op].to_string(),
                format!("{}, [{}, {}]", arm_reg(rd), arm_reg(rn), arm_reg(rm)),
            ))
        }
        0b01100..=0b01111 => {
            let load = h & 0x0800 != 0;
            let byte = h & 0x1000 != 0;
            let immediate = ((h >> 6) & 0x1F) as u32 * if byte { 1 } else { 4 };
            let mnemonic = match (load, byte) {
                (false, false) => "str",
                (true, false) => "ldr",
                (false, true) => "strb",
                (true, true) => "ldrb",
            };
            Some((
                mnemonic.to_string(),
                format!("{}, [{}, #0x{:x}]", arm_reg(rd), arm_reg(rn), immediate),
            ))
        }
        0b10000 | 0b10001 => {
            let load = h & 0x0800 != 0;
            let immediate = ((h >> 6) & 0x1F) as u32 * 2;
            Some((
                if load { "ldrh" } else { "strh" }.to_string(),
                format!("{}, [{}, #0x{:x}]", arm_reg(rd), arm_reg(rn), immediate),
            ))
        }
        0b10010 => Some((
            "str".to_string(),
            format!("{}, [sp, #0x{:x}]", arm_reg(rd), (h & 0xFF) as u32 * 4),
        )),
        0b10011 => Some((
            "ldr".to_string(),
            format!("{}, [sp, #0x{:x}]", arm_reg(rd), (h & 0xFF) as u32 * 4),
        )),
        0b10100 => {
            let immediate = (h & 0xFF) as u64 * 4;
            let target = (address.wrapping_add(4) & !3u64).wrapping_add(immediate);
            Some(("adr".to_string(), format!("{}, 0x{target:x}", arm_reg(rd))))
        }
        0b10101 => Some((
            "add".to_string(),
            format!("{}, sp, #0x{:x}", arm_reg(rd), (h & 0xFF) as u32 * 4),
        )),
        0b10110 | 0b10111 => decode_thumb_misc(h, address),
        0b11000 => Some((
            "stmia".to_string(),
            format!(
                "{}!, {}",
                arm_reg(((h >> 8) & 7) as u8),
                thumb_register_list(h & 0xFF)
            ),
        )),
        0b11001 => Some((
            "ldmia".to_string(),
            format!(
                "{}!, {}",
                arm_reg(((h >> 8) & 7) as u8),
                thumb_register_list(h & 0xFF)
            ),
        )),
        0b11010 | 0b11011 => {
            let condition = ((h >> 8) & 0xF) as u8;
            if condition == 0xE {
                return Some(("udf".to_string(), format!("#0x{:x}", h & 0xFF)));
            }
            if condition == 0xF {
                return Some(("svc".to_string(), format!("#0x{:x}", h & 0xFF)));
            }
            let offset = sign_extend(((h & 0xFF) as u64) << 1, 9);
            let target = address.wrapping_add(4).wrapping_add(offset as u64);
            Some((
                format!("b{}", arm_condition(condition)),
                format!("0x{target:x}"),
            ))
        }
        0b11100 => {
            let offset = sign_extend(((h & 0x7FF) as u64) << 1, 12);
            let target = address.wrapping_add(4).wrapping_add(offset as u64);
            Some(("b".to_string(), format!("0x{target:x}")))
        }
        _ => None,
    }
}

fn decode_thumb_misc(h: u16, address: u64) -> Option<(String, String)> {
    let rd = (h & 7) as u8;
    let rm = ((h >> 3) & 7) as u8;
    if h & 0xFF00 == 0xB000 {
        let subtract = h & 0x80 != 0;
        let immediate = (h & 0x7F) as u32 * 4;
        return Some((
            if subtract { "sub" } else { "add" }.to_string(),
            format!("sp, #0x{immediate:x}"),
        ));
    }
    if h & 0xFD00 == 0xB100 || h & 0xFD00 == 0xB900 {
        let mnemonic = if h & 0x0800 != 0 { "cbnz" } else { "cbz" };
        let offset = ((((h >> 9) & 1) as u64) << 6) | ((((h >> 3) & 0x1F) as u64) << 1);
        let target = address.wrapping_add(4).wrapping_add(offset);
        return Some((
            mnemonic.to_string(),
            format!("{}, 0x{target:x}", arm_reg(rd)),
        ));
    }
    if h & 0xFF00 == 0xB200 {
        const NAMES: [&str; 4] = ["sxth", "sxtb", "uxth", "uxtb"];
        let op = ((h >> 6) & 3) as usize;
        return Some((
            NAMES[op].to_string(),
            format!("{}, {}", arm_reg(rd), arm_reg(rm)),
        ));
    }
    if h & 0xFE00 == 0xB400 {
        let mut list = h & 0xFF;
        if h & 0x0100 != 0 {
            list |= 1 << 14;
        }
        return Some(("push".to_string(), thumb_register_list(list)));
    }
    if h & 0xFE00 == 0xBC00 {
        let mut list = h & 0xFF;
        if h & 0x0100 != 0 {
            list |= 1 << 15;
        }
        return Some(("pop".to_string(), thumb_register_list(list)));
    }
    if h & 0xFF00 == 0xBA00 {
        let op = ((h >> 6) & 3) as usize;
        let mnemonic = match op {
            0 => "rev",
            1 => "rev16",
            3 => "revsh",
            _ => return None,
        };
        return Some((mnemonic.to_string(), arm_reg(rd).to_string()));
    }
    if h & 0xFF0F == 0xBF00 {
        let mnemonic = match (h >> 4) & 0xF {
            0 => "nop",
            1 => "yield",
            2 => "wfe",
            3 => "wfi",
            4 => "sev",
            _ => return None,
        };
        return Some((mnemonic.to_string(), String::new()));
    }
    if h & 0xFF00 == 0xBE00 {
        return Some(("bkpt".to_string(), format!("#0x{:x}", h & 0xFF)));
    }
    None
}

fn decode_thumb32(h1: u16, h2: u16, address: u64) -> Option<(String, String)> {
    let s = u64::from((h1 >> 10) & 1);
    let j1 = u64::from((h2 >> 13) & 1);
    let j2 = u64::from((h2 >> 11) & 1);
    let i1 = u64::from((j1 ^ s) == 0);
    let i2 = u64::from((j2 ^ s) == 0);
    let imm10 = u64::from(h1 & 0x3FF);
    let imm11 = u64::from(h2 & 0x7FF);

    if h1 & 0xF800 == 0xF000 {
        // B.W T4
        if h2 & 0xD000 == 0x9000 {
            let offset = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
            let offset = sign_extend(offset, 25);
            let target = address.wrapping_add(4).wrapping_add(offset as u64);
            return Some(("b.w".to_string(), format!("0x{target:x}")));
        }
        // BL T1
        if h2 & 0xD000 == 0xD000 {
            let offset = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
            let offset = sign_extend(offset, 25);
            let target = address.wrapping_add(4).wrapping_add(offset as u64);
            return Some(("bl".to_string(), format!("0x{target:x}")));
        }
        // BLX T2
        if h2 & 0xD000 == 0xC000 {
            let imm10h = u64::from(h2 & 0x3FF);
            let offset = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm10h << 2);
            let offset = sign_extend(offset, 25);
            let target = (address.wrapping_add(4) & !3u64).wrapping_add(offset as u64);
            return Some(("blx".to_string(), format!("0x{target:x}")));
        }
    }
    if h1 == 0xF3AF && h2 == 0x8000 {
        return Some(("nop.w".to_string(), String::new()));
    }
    if h1 & 0xFFF0 == 0xF7F0 && h2 & 0xF000 == 0xA000 {
        let immediate = (u32::from(h1) & 0xF) << 12
            | (u32::from(h2) & 0xF) << 8
            | ((u32::from(h2) >> 8) & 0xF) << 4
            | (u32::from(h2) & 0xF);
        return Some(("udf.w".to_string(), format!("#0x{immediate:x}")));
    }
    None
}

// ---------------------------------------------------------------------------
// AArch64
// ---------------------------------------------------------------------------

fn a64_reg(index: u8, wide: bool) -> String {
    if index == 31 {
        if wide { "xzr" } else { "wzr" }.to_string()
    } else if wide {
        format!("x{index}")
    } else {
        format!("w{index}")
    }
}

/// Register name where 31 means the stack pointer rather than the zero
/// register, as in base registers and `add`/`sub` (immediate) operands.
fn a64_sp(index: u8, wide: bool) -> String {
    if index == 31 {
        "sp".to_string()
    } else {
        a64_reg(index, wide)
    }
}

fn a64_condition(condition: u8) -> &'static str {
    const NAMES: [&str; 16] = [
        "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al",
        "nv",
    ];
    NAMES[condition as usize & 0xF]
}

fn a64_shift(shift: u32) -> &'static str {
    match shift & 3 {
        0 => "lsl",
        1 => "lsr",
        2 => "asr",
        _ => "ror",
    }
}

fn a64_shift_suffix(shift: u32, amount: u32) -> String {
    if amount == 0 {
        String::new()
    } else {
        format!(", {} #{amount}", a64_shift(shift))
    }
}

/// Decodes the AArch64 bitmask immediate (`DecodeBitMasks` in the ARM ARM).
///
/// A 32-bit form has no element wider than 32 bits, which the ARM ARM
/// expresses as `len <= 5` for `sf == 0`.
fn a64_bitmask(n: u32, imms: u32, immr: u32, wide: bool) -> Option<u64> {
    let combined = (n << 6) | ((!imms) & 0x3F);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len < 1 || (!wide && len > 5) {
        return None;
    }
    let levels = (1u32 << len) - 1;
    if imms & levels == levels {
        return None;
    }
    let s = imms & levels;
    let r = immr & levels;
    let esize = 1u32 << len;
    let d = s + 1;
    if d > esize {
        return None;
    }
    let welem = if d >= 64 { u64::MAX } else { (1u64 << d) - 1 };
    let mask = if esize >= 64 {
        u64::MAX
    } else {
        (1u64 << esize) - 1
    };
    let r = r % esize;
    let element = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (esize - r))) & mask
    };
    let mut value = 0u64;
    let mut shift = 0;
    while shift < 64 {
        value |= element << shift;
        shift += esize;
    }
    Some(value)
}

struct AArch64Decoder {
    endian: Endian,
}

static AARCH64_DECODER: AArch64Decoder = AArch64Decoder {
    endian: Endian::Little,
};
static AARCH64_BIG_ENDIAN_DECODER: AArch64Decoder = AArch64Decoder {
    endian: Endian::Big,
};

impl Decoder for AArch64Decoder {
    fn arch(&self) -> Arch {
        match self.endian {
            Endian::Little => Arch::AArch64,
            Endian::Big => Arch::AArch64BigEndian,
        }
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        let Some(word) = read_u32_endian(bytes, 0, self.endian) else {
            return Ok(None);
        };
        Ok(decode_aarch64(word, address)
            .map(|(mnemonic, operands)| Instruction::new(address, &bytes[..4], mnemonic, operands)))
    }
}

fn decode_aarch64(word: u32, address: u64) -> Option<(String, String)> {
    let rd = (word & 0x1F) as u8;
    let rn = ((word >> 5) & 0x1F) as u8;
    let rm = ((word >> 16) & 0x1F) as u8;
    let ra = ((word >> 10) & 0x1F) as u8;
    let wide = word & 0x8000_0000 != 0;

    // Hints, barriers and permanent system instructions.
    match word {
        0xD503_201F => return Some(("nop".to_string(), String::new())),
        0xD503_203F => return Some(("yield".to_string(), String::new())),
        0xD503_205F => return Some(("wfe".to_string(), String::new())),
        0xD503_207F => return Some(("wfi".to_string(), String::new())),
        0xD503_209F => return Some(("sev".to_string(), String::new())),
        0xD503_20BF => return Some(("sevl".to_string(), String::new())),
        0xD503_3FBF => return Some(("dmb".to_string(), "sy".to_string())),
        0xD503_3F9F => return Some(("dsb".to_string(), "sy".to_string())),
        0xD503_3FDF => return Some(("isb".to_string(), String::new())),
        _ => {}
    }
    if word & 0xFFFF_0000 == 0 {
        return Some(("udf".to_string(), format!("#0x{:x}", word & 0xFFFF)));
    }
    if word & 0xFFE0_001F == 0xD400_0001 {
        return Some(("svc".to_string(), format!("#0x{:x}", (word >> 5) & 0xFFFF)));
    }
    if word & 0xFFE0_001F == 0xD420_0000 {
        return Some(("brk".to_string(), format!("#0x{:x}", (word >> 5) & 0xFFFF)));
    }
    if word & 0xFFE0_001F == 0xD440_0000 {
        return Some(("hlt".to_string(), format!("#0x{:x}", (word >> 5) & 0xFFFF)));
    }

    // Unconditional branch, B and BL.
    if word & 0x7C00_0000 == 0x1400_0000 {
        let offset = sign_extend(u64::from(word & 0x03FF_FFFF) << 2, 28);
        let target = address.wrapping_add(offset as u64);
        let mnemonic = if word & 0x8000_0000 != 0 { "bl" } else { "b" };
        return Some((mnemonic.to_string(), format!("0x{target:x}")));
    }
    // B.cond
    if word & 0xFF00_0010 == 0x5400_0000 {
        let offset = sign_extend(u64::from((word >> 5) & 0x7FFFF) << 2, 21);
        let target = address.wrapping_add(offset as u64);
        return Some((
            format!("b{}", a64_condition((word & 0xF) as u8)),
            format!("0x{target:x}"),
        ));
    }
    // CBZ / CBNZ
    if word & 0x7E00_0000 == 0x3400_0000 {
        let offset = sign_extend(u64::from((word >> 5) & 0x7FFFF) << 2, 21);
        let target = address.wrapping_add(offset as u64);
        let mnemonic = if word & 0x0100_0000 != 0 {
            "cbnz"
        } else {
            "cbz"
        };
        return Some((
            mnemonic.to_string(),
            format!("{}, 0x{target:x}", a64_reg((word & 0x1F) as u8, wide)),
        ));
    }
    // TBZ / TBNZ
    if word & 0x7E00_0000 == 0x3600_0000 {
        let bit = (((word >> 31) & 1) << 5) | ((word >> 19) & 0x1F);
        let offset = sign_extend(u64::from((word >> 5) & 0x3FFF) << 2, 16);
        let target = address.wrapping_add(offset as u64);
        let mnemonic = if word & 0x0100_0000 != 0 {
            "tbnz"
        } else {
            "tbz"
        };
        return Some((
            mnemonic.to_string(),
            format!(
                "{}, #{bit}, 0x{target:x}",
                a64_reg((word & 0x1F) as u8, wide)
            ),
        ));
    }
    // BR / BLR / RET
    if word & 0xFFFF_FC1F == 0xD61F_0000 {
        return Some(("br".to_string(), format!("x{rn}")));
    }
    if word & 0xFFFF_FC1F == 0xD63F_0000 {
        return Some(("blr".to_string(), format!("x{rn}")));
    }
    if word & 0xFFFF_FC1F == 0xD65F_0000 {
        return Some((
            "ret".to_string(),
            if rn == 30 {
                String::new()
            } else {
                format!("x{rn}")
            },
        ));
    }
    // ADR / ADRP
    if word & 0x1F00_0000 == 0x1000_0000 {
        let immediate = ((((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3)) as u64;
        let immediate = sign_extend(immediate, 21);
        if word & 0x8000_0000 != 0 {
            let page = (address & !0xFFF).wrapping_add((immediate << 12) as u64);
            return Some((
                "adrp".to_string(),
                format!("{}, 0x{page:x}", a64_reg(rd, true)),
            ));
        }
        let target = address.wrapping_add(immediate as u64);
        return Some((
            "adr".to_string(),
            format!("{}, 0x{target:x}", a64_reg(rd, true)),
        ));
    }

    // Add/subtract (immediate).
    if word & 0x1F80_0000 == 0x1100_0000 {
        let subtract = word & 0x4000_0000 != 0;
        let set_flags = word & 0x2000_0000 != 0;
        let shift = if word & (1 << 22) != 0 { 12 } else { 0 };
        let immediate = ((word >> 10) & 0xFFF) << shift;
        if set_flags && rd == 31 {
            let alias = if subtract { "cmp" } else { "cmn" };
            return Some((
                alias.to_string(),
                format!("{}, #0x{immediate:x}", a64_sp(rn, wide)),
            ));
        }
        let mnemonic = match (subtract, set_flags) {
            (false, false) => "add",
            (false, true) => "adds",
            (true, false) => "sub",
            (true, true) => "subs",
        };
        return Some((
            mnemonic.to_string(),
            format!(
                "{}, {}, #0x{:x}",
                if set_flags {
                    a64_reg(rd, wide)
                } else {
                    a64_sp(rd, wide)
                },
                a64_sp(rn, wide),
                immediate
            ),
        ));
    }

    // Add/subtract (shifted register).
    if word & 0x1F20_0000 == 0x0B00_0000 {
        let subtract = word & 0x4000_0000 != 0;
        let set_flags = word & 0x2000_0000 != 0;
        let shift = (word >> 22) & 3;
        if shift == 3 {
            return None;
        }
        let amount = (word >> 10) & 0x3F;
        if !wide && amount >= 32 {
            return None;
        }
        let shifted = format!("{}{}", a64_reg(rm, wide), a64_shift_suffix(shift, amount));
        if set_flags && rd == 31 {
            let alias = if subtract { "cmp" } else { "cmn" };
            return Some((
                alias.to_string(),
                format!("{}, {shifted}", a64_reg(rn, wide)),
            ));
        }
        let mnemonic = match (subtract, set_flags) {
            (false, false) => "add",
            (false, true) => "adds",
            (true, false) => "sub",
            (true, true) => "subs",
        };
        return Some((
            mnemonic.to_string(),
            format!("{}, {}, {shifted}", a64_reg(rd, wide), a64_reg(rn, wide)),
        ));
    }

    // Logical (shifted register).
    if word & 0x1F00_0000 == 0x0A00_0000 {
        let opc = (word >> 29) & 3;
        let shift = (word >> 22) & 3;
        let negate = word & (1 << 21) != 0;
        let amount = (word >> 10) & 0x3F;
        if !wide && amount >= 32 {
            return None;
        }
        let mnemonic = match (opc, negate) {
            (0, false) => "and",
            (0, true) => "bic",
            (1, false) => "orr",
            (1, true) => "orn",
            (2, false) => "eor",
            (2, true) => "eon",
            (3, false) => "ands",
            _ => "bics",
        };
        let shifted = format!("{}{}", a64_reg(rm, wide), a64_shift_suffix(shift, amount));
        if opc == 3 && rd == 31 {
            return Some((
                "tst".to_string(),
                format!("{}, {shifted}", a64_reg(rn, wide)),
            ));
        }
        if opc == 1 && !negate && rn == 31 {
            return Some((
                "mov".to_string(),
                format!("{}, {shifted}", a64_reg(rd, wide)),
            ));
        }
        return Some((
            mnemonic.to_string(),
            format!("{}, {}, {shifted}", a64_reg(rd, wide), a64_reg(rn, wide)),
        ));
    }

    // Logical (immediate).
    if word & 0x1F80_0000 == 0x1200_0000 {
        let opc = (word >> 29) & 3;
        let value = a64_bitmask(
            (word >> 22) & 1,
            (word >> 10) & 0x3F,
            (word >> 16) & 0x3F,
            wide,
        )?;
        let value = if wide { value } else { value & 0xFFFF_FFFF };
        let mnemonic = match opc {
            0 => "and",
            1 => "orr",
            2 => "eor",
            _ => "ands",
        };
        if opc == 3 && rd == 31 {
            return Some((
                "tst".to_string(),
                format!("{}, #0x{value:x}", a64_reg(rn, wide)),
            ));
        }
        return Some((
            mnemonic.to_string(),
            format!("{}, {}, #0x{value:x}", a64_reg(rd, wide), a64_reg(rn, wide)),
        ));
    }

    // Move (wide immediate): MOVN, MOVZ, MOVK.
    if word & 0x1F80_0000 == 0x1280_0000 {
        let opc = (word >> 29) & 3;
        let mnemonic = match opc {
            0 => "movn",
            2 => "movz",
            3 => "movk",
            _ => return None,
        };
        let hw = (word >> 21) & 3;
        if !wide && hw > 1 {
            return None;
        }
        let shift = hw * 16;
        let immediate = (word >> 5) & 0xFFFF;
        let mut operands = format!("{}, #0x{immediate:x}", a64_reg(rd, wide));
        if shift != 0 {
            operands.push_str(&format!(", lsl #{shift}"));
        }
        return Some((mnemonic.to_string(), operands));
    }

    // Multiply-add / multiply-subtract.
    if word & 0x7FE0_0000 == 0x1B00_0000 {
        if ra == 31 {
            return Some((
                "mul".to_string(),
                format!(
                    "{}, {}, {}",
                    a64_reg(rd, wide),
                    a64_reg(rn, wide),
                    a64_reg(rm, wide)
                ),
            ));
        }
        let mnemonic = if word & (1 << 15) != 0 {
            "msub"
        } else {
            "madd"
        };
        return Some((
            mnemonic.to_string(),
            format!(
                "{}, {}, {}, {}",
                a64_reg(rd, wide),
                a64_reg(rn, wide),
                a64_reg(rm, wide),
                a64_reg(ra, wide)
            ),
        ));
    }

    // UDIV / SDIV.
    if word & 0x7FE0_FC00 == 0x1AC0_0800 || word & 0x7FE0_FC00 == 0x1AC0_0C00 {
        let signed = word & 0x400 != 0;
        return Some((
            if signed { "sdiv" } else { "udiv" }.to_string(),
            format!(
                "{}, {}, {}",
                a64_reg(rd, wide),
                a64_reg(rn, wide),
                a64_reg(rm, wide)
            ),
        ));
    }

    // Load/store (unsigned immediate).
    if word & 0x3F00_0000 == 0x3900_0000 {
        let size = (word >> 30) & 3;
        let load = word & (1 << 22) != 0;
        if word & (1 << 23) != 0 {
            // PRFM and the unallocated opc values.
            return None;
        }
        let mnemonic = match (size, load) {
            (0, false) => "strb",
            (0, true) => "ldrb",
            (1, false) => "strh",
            (1, true) => "ldrh",
            (_, false) => "str",
            (_, true) => "ldr",
        };
        let immediate = u64::from((word >> 10) & 0xFFF) << size;
        return Some((
            mnemonic.to_string(),
            format!(
                "{}, [{}, #0x{:x}]",
                a64_reg((word & 0x1F) as u8, size == 3),
                a64_sp(rn, true),
                immediate
            ),
        ));
    }

    // Load/store (unscaled, pre/post-indexed, unprivileged).
    if word & 0x3F20_0000 == 0x3800_0000 {
        let size = (word >> 30) & 3;
        let load = word & (1 << 22) != 0;
        if word & (1 << 23) != 0 {
            return None;
        }
        let immediate = sign_extend(u64::from((word >> 12) & 0x1FF), 9);
        let mode = (word >> 10) & 3;
        let size_suffix = match size {
            0 => "b",
            1 => "h",
            _ => "",
        };
        let mode_suffix = match mode {
            0 => "ur",
            2 => "tr",
            _ => "r",
        };
        let mnemonic = format!(
            "{}{}{}",
            if load { "ld" } else { "st" },
            mode_suffix,
            size_suffix
        );
        let base = a64_sp(rn, true);
        // 00 unscaled, 01 post-index, 10 unprivileged, 11 pre-index.
        let address_text = match mode {
            1 => format!("[{base}], #{}", signed_hex(immediate)),
            3 => format!("[{base}, #{}]!", signed_hex(immediate)),
            _ => format!("[{base}, #{}]", signed_hex(immediate)),
        };
        return Some((
            mnemonic.to_string(),
            format!(
                "{}, {address_text}",
                a64_reg((word & 0x1F) as u8, size == 3)
            ),
        ));
    }

    // Load/store pair.
    if word & 0x3E00_0000 == 0x2800_0000 {
        let opc = word >> 30;
        let load = word & (1 << 22) != 0;
        let (mnemonic, wide_pair) = match (opc, load) {
            (1, true) => ("ldpsw", true),
            (0, false) => ("stp", false),
            (0, true) => ("ldp", false),
            (2, false) => ("stp", true),
            (2, true) => ("ldp", true),
            _ => return None,
        };
        let mode = (word >> 23) & 3;
        if mode == 0 {
            return None;
        }
        let scale = if wide_pair && opc == 2 { 3 } else { 2 };
        let immediate = sign_extend(u64::from((word >> 15) & 0x7F), 7) << scale;
        let base = a64_sp(rn, true);
        let address_text = match mode {
            1 => format!("[{base}], #{}", signed_hex(immediate)),
            3 => format!("[{base}, #{}]!", signed_hex(immediate)),
            _ => format!("[{base}, #{}]", signed_hex(immediate)),
        };
        return Some((
            mnemonic.to_string(),
            format!(
                "{}, {}, {address_text}",
                a64_reg((word & 0x1F) as u8, wide_pair),
                a64_reg(((word >> 10) & 0x1F) as u8, wide_pair)
            ),
        ));
    }

    // Load register (literal).
    if word & 0x3F00_0000 == 0x1800_0000 {
        let opc = word >> 30;
        let offset = sign_extend(u64::from((word >> 5) & 0x7FFFF) << 2, 21);
        let target = address.wrapping_add(offset as u64);
        let (mnemonic, wide_literal) = match opc {
            0 => ("ldr", false),
            1 => ("ldr", true),
            2 => ("ldrsw", true),
            _ => ("prfm", true),
        };
        if opc == 3 {
            return Some((
                "prfm".to_string(),
                format!("#0x{:x}, 0x{target:x}", word & 0x1F),
            ));
        }
        return Some((
            mnemonic.to_string(),
            format!(
                "{}, 0x{target:x}",
                a64_reg((word & 0x1F) as u8, wide_literal)
            ),
        ));
    }

    None
}

// ---------------------------------------------------------------------------
// RISC-V
// ---------------------------------------------------------------------------

fn riscv_reg(index: u8) -> &'static str {
    const NAMES: [&str; 32] = [
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
        "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
        "t5", "t6",
    ];
    NAMES[index as usize & 0x1F]
}

fn riscv_i_immediate(word: u32) -> i64 {
    (word as i32 as i64) >> 20
}

fn riscv_s_immediate(word: u32) -> i64 {
    let value = ((word >> 25) << 5) | ((word >> 7) & 0x1F);
    sign_extend(u64::from(value), 12)
}

fn riscv_b_immediate(word: u32) -> i64 {
    let value = (((word >> 31) & 1) << 12)
        | (((word >> 7) & 1) << 11)
        | (((word >> 25) & 0x3F) << 5)
        | (((word >> 8) & 0xF) << 1);
    sign_extend(u64::from(value), 13)
}

fn riscv_j_immediate(word: u32) -> i64 {
    let value = (((word >> 31) & 1) << 20)
        | (((word >> 12) & 0xFF) << 12)
        | (((word >> 20) & 1) << 11)
        | (((word >> 21) & 0x3FF) << 1);
    sign_extend(u64::from(value), 21)
}

#[derive(Clone, Copy)]
struct RiscVDecoder {
    bits: u8,
    endian: Endian,
}

static RISCV32_DECODER: RiscVDecoder = RiscVDecoder {
    bits: 32,
    endian: Endian::Little,
};
static RISCV32_BIG_ENDIAN_DECODER: RiscVDecoder = RiscVDecoder {
    bits: 32,
    endian: Endian::Big,
};
static RISCV64_DECODER: RiscVDecoder = RiscVDecoder {
    bits: 64,
    endian: Endian::Little,
};
static RISCV64_BIG_ENDIAN_DECODER: RiscVDecoder = RiscVDecoder {
    bits: 64,
    endian: Endian::Big,
};

impl Decoder for RiscVDecoder {
    fn arch(&self) -> Arch {
        match (self.bits, self.endian) {
            (64, Endian::Little) => Arch::Rv64,
            (64, Endian::Big) => Arch::Rv64BigEndian,
            (_, Endian::Little) => Arch::Rv32,
            (_, Endian::Big) => Arch::Rv32BigEndian,
        }
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        Ok(decode_riscv(bytes, address, self.bits, self.endian)
            .map(|(mnemonic, operands)| Instruction::new(address, &bytes[..4], mnemonic, operands)))
    }
}

fn decode_riscv(bytes: &[u8], address: u64, bits: u8, endian: Endian) -> Option<(String, String)> {
    let word = read_u32_endian(bytes, 0, endian)?;
    if word & 0b11 != 0b11 {
        return None;
    }
    let opcode = word & 0x7F;
    let rd = ((word >> 7) & 0x1F) as u8;
    let funct3 = (word >> 12) & 7;
    let rs1 = ((word >> 15) & 0x1F) as u8;
    let rs2 = ((word >> 20) & 0x1F) as u8;
    let funct7 = word >> 25;
    let target = |immediate: i64| address.wrapping_add(immediate as u64);

    match opcode {
        0x37 | 0x17 => Some((
            if opcode == 0x37 { "lui" } else { "auipc" }.to_string(),
            format!("{}, 0x{:x}", riscv_reg(rd), (word >> 12) & 0xFFFFF),
        )),
        0x6F => {
            let immediate = riscv_j_immediate(word);
            if rd == 0 {
                Some(("j".to_string(), format!("0x{:x}", target(immediate))))
            } else {
                Some((
                    "jal".to_string(),
                    format!("{}, 0x{:x}", riscv_reg(rd), target(immediate)),
                ))
            }
        }
        0x67 => {
            if funct3 != 0 {
                return None;
            }
            let immediate = riscv_i_immediate(word);
            if rd == 0 && rs1 == 1 && immediate == 0 {
                Some(("ret".to_string(), String::new()))
            } else if rd == 0 {
                Some(("jr".to_string(), riscv_reg(rs1).to_string()))
            } else {
                Some((
                    "jalr".to_string(),
                    format!("{}, {}, {}", riscv_reg(rd), riscv_reg(rs1), immediate),
                ))
            }
        }
        0x63 => {
            let mnemonic = match funct3 {
                0 => "beq",
                1 => "bne",
                4 => "blt",
                5 => "bge",
                6 => "bltu",
                7 => "bgeu",
                _ => return None,
            };
            let immediate = riscv_b_immediate(word);
            Some((
                mnemonic.to_string(),
                format!(
                    "{}, {}, 0x{:x}",
                    riscv_reg(rs1),
                    riscv_reg(rs2),
                    target(immediate)
                ),
            ))
        }
        0x03 => {
            let mnemonic = match (funct3, bits) {
                (0, _) => "lb",
                (1, _) => "lh",
                (2, _) => "lw",
                (3, 64) => "ld",
                (4, _) => "lbu",
                (5, _) => "lhu",
                (6, 64) => "lwu",
                _ => return None,
            };
            let immediate = riscv_i_immediate(word);
            Some((
                mnemonic.to_string(),
                format!("{}, {}({})", riscv_reg(rd), immediate, riscv_reg(rs1)),
            ))
        }
        0x23 => {
            let mnemonic = match (funct3, bits) {
                (0, _) => "sb",
                (1, _) => "sh",
                (2, _) => "sw",
                (3, 64) => "sd",
                _ => return None,
            };
            let immediate = riscv_s_immediate(word);
            Some((
                mnemonic.to_string(),
                format!("{}, {}({})", riscv_reg(rs2), immediate, riscv_reg(rs1)),
            ))
        }
        0x13 => {
            let immediate = riscv_i_immediate(word);
            let mnemonic = match funct3 {
                0 => {
                    if rd == 0 && rs1 == 0 && immediate == 0 {
                        return Some(("nop".to_string(), String::new()));
                    }
                    if rd != 0 && rs1 == 0 {
                        return Some((
                            "li".to_string(),
                            format!("{}, {}", riscv_reg(rd), immediate),
                        ));
                    }
                    if rd != 0 && immediate == 0 {
                        return Some((
                            "mv".to_string(),
                            format!("{}, {}", riscv_reg(rd), riscv_reg(rs1)),
                        ));
                    }
                    "addi"
                }
                2 => "slti",
                3 => "sltiu",
                4 => "xori",
                6 => "ori",
                7 => "andi",
                1 => {
                    if bits == 32 {
                        if funct7 != 0 {
                            return None;
                        }
                    } else if word >> 26 != 0 {
                        return None;
                    }
                    return Some((
                        "slli".to_string(),
                        format!(
                            "{}, {}, {}",
                            riscv_reg(rd),
                            riscv_reg(rs1),
                            (word >> 20) & if bits == 64 { 0x3F } else { 0x1F }
                        ),
                    ));
                }
                5 => {
                    let mnemonic = if bits == 32 {
                        match funct7 {
                            0 => "srli",
                            0x20 => "srai",
                            _ => return None,
                        }
                    } else {
                        match word >> 26 {
                            0 => "srli",
                            0x10 => "srai",
                            _ => return None,
                        }
                    };
                    return Some((
                        mnemonic.to_string(),
                        format!(
                            "{}, {}, {}",
                            riscv_reg(rd),
                            riscv_reg(rs1),
                            (word >> 20) & if bits == 64 { 0x3F } else { 0x1F }
                        ),
                    ));
                }
                _ => return None,
            };
            Some((
                mnemonic.to_string(),
                format!("{}, {}, {}", riscv_reg(rd), riscv_reg(rs1), immediate),
            ))
        }
        0x33 => {
            let mnemonic = match (funct7, funct3) {
                (0x00, 0) => "add",
                (0x20, 0) => "sub",
                (0x00, 1) => "sll",
                (0x00, 2) => "slt",
                (0x00, 3) => "sltu",
                (0x00, 4) => "xor",
                (0x00, 5) => "srl",
                (0x20, 5) => "sra",
                (0x00, 6) => "or",
                (0x00, 7) => "and",
                _ => return None,
            };
            Some((
                mnemonic.to_string(),
                format!("{}, {}, {}", riscv_reg(rd), riscv_reg(rs1), riscv_reg(rs2)),
            ))
        }
        0x1B if bits == 64 => {
            let mnemonic = match funct3 {
                0 => "addiw",
                1 => {
                    if funct7 != 0 {
                        return None;
                    }
                    "slliw"
                }
                5 => match funct7 {
                    0 => "srliw",
                    0x20 => "sraiw",
                    _ => return None,
                },
                _ => return None,
            };
            if funct3 == 0 {
                Some((
                    mnemonic.to_string(),
                    format!(
                        "{}, {}, {}",
                        riscv_reg(rd),
                        riscv_reg(rs1),
                        riscv_i_immediate(word)
                    ),
                ))
            } else {
                Some((
                    mnemonic.to_string(),
                    format!(
                        "{}, {}, {}",
                        riscv_reg(rd),
                        riscv_reg(rs1),
                        (word >> 20) & 0x1F
                    ),
                ))
            }
        }
        0x3B if bits == 64 => {
            let mnemonic = match (funct7, funct3) {
                (0x00, 0) => "addw",
                (0x20, 0) => "subw",
                (0x00, 1) => "sllw",
                (0x00, 5) => "srlw",
                (0x20, 5) => "sraw",
                _ => return None,
            };
            Some((
                mnemonic.to_string(),
                format!("{}, {}, {}", riscv_reg(rd), riscv_reg(rs1), riscv_reg(rs2)),
            ))
        }
        0x0F => match funct3 {
            0 => Some(("fence".to_string(), String::new())),
            1 => Some(("fence.i".to_string(), String::new())),
            _ => None,
        },
        0x73 => {
            match word {
                0x0000_0073 => return Some(("ecall".to_string(), String::new())),
                0x0010_0073 => return Some(("ebreak".to_string(), String::new())),
                0x1020_0073 => return Some(("sret".to_string(), String::new())),
                0x3020_0073 => return Some(("mret".to_string(), String::new())),
                0x1050_0073 => return Some(("wfi".to_string(), String::new())),
                _ => {}
            }
            let csr = word >> 20;
            let mnemonic = match funct3 {
                1 => "csrrw",
                2 => "csrrs",
                3 => "csrrc",
                5 => "csrrwi",
                6 => "csrrsi",
                7 => "csrrci",
                _ => return None,
            };
            let source = if funct3 >= 5 {
                format!("0x{:x}", rs1)
            } else {
                riscv_reg(rs1).to_string()
            };
            Some((
                mnemonic.to_string(),
                format!("{}, 0x{csr:x}, {source}", riscv_reg(rd)),
            ))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// MIPS
// ---------------------------------------------------------------------------

/// Byte order of instruction words for the bi-endian architectures.
///
/// `Arch` names an instruction set, not a byte order: a MIPS or PowerPC file
/// can be either way round. `alf` reads it from the ELF header; here it is a
/// property of the decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endian {
    Little,
    Big,
}

fn read_u16_endian(bytes: &[u8], offset: usize, endian: Endian) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    let pair = [slice[0], slice[1]];
    Some(match endian {
        Endian::Little => u16::from_le_bytes(pair),
        Endian::Big => u16::from_be_bytes(pair),
    })
}

fn read_u32_endian(bytes: &[u8], offset: usize, endian: Endian) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let quad = [slice[0], slice[1], slice[2], slice[3]];
    Some(match endian {
        Endian::Little => u32::from_le_bytes(quad),
        Endian::Big => u32::from_be_bytes(quad),
    })
}

fn mips_reg(index: u8) -> &'static str {
    const NAMES: [&str; 32] = [
        "$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3", "$t0", "$t1", "$t2", "$t3",
        "$t4", "$t5", "$t6", "$t7", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7", "$t8",
        "$t9", "$k0", "$k1", "$gp", "$sp", "$fp", "$ra",
    ];
    NAMES[index as usize & 0x1F]
}

/// MIPS decoder for one byte order.
///
/// It covers the MIPS32/MIPS64 common integer core in both instruction sets.
#[derive(Clone, Copy, Debug)]
pub struct MipsDecoder {
    endian: Endian,
}

impl MipsDecoder {
    pub const fn new(endian: Endian) -> Self {
        Self { endian }
    }

    pub const fn endian(self) -> Endian {
        self.endian
    }
}

static MIPS_BIG_ENDIAN_DECODER: MipsDecoder = MipsDecoder::new(Endian::Big);
static MIPS_LITTLE_ENDIAN_DECODER: MipsDecoder = MipsDecoder::new(Endian::Little);

impl Decoder for MipsDecoder {
    fn arch(&self) -> Arch {
        match self.endian {
            Endian::Big => Arch::Mips,
            Endian::Little => Arch::MipsLittleEndian,
        }
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        let Some(word) = read_u32_endian(bytes, 0, self.endian) else {
            return Ok(None);
        };
        Ok(decode_mips(word, address)
            .map(|(mnemonic, operands)| Instruction::new(address, &bytes[..4], mnemonic, operands)))
    }
}

fn decode_mips(word: u32, address: u64) -> Option<(String, String)> {
    let opcode = word >> 26;
    let rs = ((word >> 21) & 0x1F) as u8;
    let rt = ((word >> 16) & 0x1F) as u8;
    let rd = ((word >> 11) & 0x1F) as u8;
    let sa = (word >> 6) & 0x1F;
    let funct = word & 0x3F;
    let immediate = (word & 0xFFFF) as u16;
    let signed_immediate = immediate as i16 as i64;
    let branch_target = address
        .wrapping_add(4)
        .wrapping_add((signed_immediate * 4) as u64);
    let jump_target =
        (address.wrapping_add(4) & !0x0FFF_FFFF) | (u64::from(word & 0x03FF_FFFF) << 2);
    let memory =
        |base: u8, displacement: i64| format!("{}({})", signed_hex(displacement), mips_reg(base));

    if opcode == 0 {
        let alu = |mnemonic: &str| {
            Some((
                mnemonic.to_string(),
                format!("{}, {}, {}", mips_reg(rd), mips_reg(rs), mips_reg(rt)),
            ))
        };
        let shift = |mnemonic: &str| {
            Some((
                mnemonic.to_string(),
                format!("{}, {}, {}", mips_reg(rd), mips_reg(rt), sa),
            ))
        };
        let shift_variable = |mnemonic: &str| {
            Some((
                mnemonic.to_string(),
                format!("{}, {}, {}", mips_reg(rd), mips_reg(rt), mips_reg(rs)),
            ))
        };
        return match funct {
            0x00 => {
                if word == 0 {
                    Some(("nop".to_string(), String::new()))
                } else {
                    shift("sll")
                }
            }
            0x02 => shift("srl"),
            0x03 => shift("sra"),
            0x04 => shift_variable("sllv"),
            0x06 => shift_variable("srlv"),
            0x07 => shift_variable("srav"),
            0x08 => {
                if rt != 0 {
                    return None;
                }
                Some(("jr".to_string(), mips_reg(rs).to_string()))
            }
            0x09 => {
                if rt != 0 {
                    return None;
                }
                if rd == 31 {
                    Some(("jalr".to_string(), mips_reg(rs).to_string()))
                } else {
                    Some((
                        "jalr".to_string(),
                        format!("{}, {}", mips_reg(rd), mips_reg(rs)),
                    ))
                }
            }
            0x0C => {
                let code = (word >> 6) & 0xFFFFF;
                Some((
                    "syscall".to_string(),
                    if code == 0 {
                        String::new()
                    } else {
                        format!("0x{code:x}")
                    },
                ))
            }
            0x0D => {
                let code = (word >> 6) & 0xFFFFF;
                Some((
                    "break".to_string(),
                    if code == 0 {
                        String::new()
                    } else {
                        format!("0x{code:x}")
                    },
                ))
            }
            0x10 => {
                if rs != 0 || rt != 0 || sa != 0 {
                    return None;
                }
                Some(("mfhi".to_string(), mips_reg(rd).to_string()))
            }
            0x11 => {
                if rd != 0 || rt != 0 || sa != 0 {
                    return None;
                }
                Some(("mthi".to_string(), mips_reg(rs).to_string()))
            }
            0x12 => {
                if rs != 0 || rt != 0 || sa != 0 {
                    return None;
                }
                Some(("mflo".to_string(), mips_reg(rd).to_string()))
            }
            0x13 => {
                if rd != 0 || rt != 0 || sa != 0 {
                    return None;
                }
                Some(("mtlo".to_string(), mips_reg(rs).to_string()))
            }
            0x18 => {
                if rd != 0 || sa != 0 {
                    return None;
                }
                Some((
                    "mult".to_string(),
                    format!("{}, {}", mips_reg(rs), mips_reg(rt)),
                ))
            }
            0x19 => {
                if rd != 0 || sa != 0 {
                    return None;
                }
                Some((
                    "multu".to_string(),
                    format!("{}, {}", mips_reg(rs), mips_reg(rt)),
                ))
            }
            0x1A => {
                if rd != 0 || sa != 0 {
                    return None;
                }
                Some((
                    "div".to_string(),
                    format!("{}, {}", mips_reg(rs), mips_reg(rt)),
                ))
            }
            0x1B => {
                if rd != 0 || sa != 0 {
                    return None;
                }
                Some((
                    "divu".to_string(),
                    format!("{}, {}", mips_reg(rs), mips_reg(rt)),
                ))
            }
            0x20 => alu("add"),
            0x21 => alu("addu"),
            0x22 => alu("sub"),
            0x23 => alu("subu"),
            0x24 => alu("and"),
            0x25 => alu("or"),
            0x26 => alu("xor"),
            0x27 => alu("nor"),
            0x2A => alu("slt"),
            0x2B => alu("sltu"),
            0x2C => alu("dadd"),
            0x2D => alu("daddu"),
            0x2E => alu("dsub"),
            0x2F => alu("dsubu"),
            0x30 => Some((
                "tge".to_string(),
                format!("{}, {}", mips_reg(rs), mips_reg(rt)),
            )),
            0x31 => Some((
                "tgeu".to_string(),
                format!("{}, {}", mips_reg(rs), mips_reg(rt)),
            )),
            0x32 => Some((
                "tlt".to_string(),
                format!("{}, {}", mips_reg(rs), mips_reg(rt)),
            )),
            0x33 => Some((
                "tltu".to_string(),
                format!("{}, {}", mips_reg(rs), mips_reg(rt)),
            )),
            0x34 => Some((
                "teq".to_string(),
                format!("{}, {}", mips_reg(rs), mips_reg(rt)),
            )),
            0x36 => Some((
                "tne".to_string(),
                format!("{}, {}", mips_reg(rs), mips_reg(rt)),
            )),
            0x38 => shift("dsll"),
            0x3A => shift("dsrl"),
            0x3B => shift("dsra"),
            0x3C => shift("dsll32"),
            0x3E => shift("dsrl32"),
            0x3F => shift("dsra32"),
            _ => None,
        };
    }

    if opcode == 1 {
        let mnemonic = match rt {
            0x00 => "bltz",
            0x01 => "bgez",
            0x02 => "bltzl",
            0x03 => "bgezl",
            0x10 => "bltzal",
            0x11 => "bgezal",
            0x12 => "bltzall",
            0x13 => "bgezall",
            _ => return None,
        };
        if rt == 0x11 && rs == 0 {
            return Some(("bal".to_string(), format!("0x{branch_target:x}")));
        }
        return Some((
            mnemonic.to_string(),
            format!("{}, 0x{branch_target:x}", mips_reg(rs)),
        ));
    }

    if opcode == 2 || opcode == 3 {
        return Some((
            if opcode == 2 { "j" } else { "jal" }.to_string(),
            format!("0x{jump_target:x}"),
        ));
    }

    let branch = match opcode {
        4 => Some("beq"),
        5 => Some("bne"),
        6 => Some("blez"),
        7 => Some("bgtz"),
        20 => Some("beql"),
        21 => Some("bnel"),
        22 => Some("blezl"),
        23 => Some("bgtzl"),
        _ => None,
    };
    if let Some(mnemonic) = branch {
        if matches!(opcode, 6 | 7 | 22 | 23) && rt != 0 {
            return None;
        }
        if opcode == 4 && rs == 0 && rt == 0 {
            return Some(("b".to_string(), format!("0x{branch_target:x}")));
        }
        let operands = if matches!(opcode, 6 | 7 | 22 | 23) {
            format!("{}, 0x{branch_target:x}", mips_reg(rs))
        } else {
            format!("{}, {}, 0x{branch_target:x}", mips_reg(rs), mips_reg(rt))
        };
        return Some((mnemonic.to_string(), operands));
    }

    let alu_immediate = |mnemonic: &str| {
        Some((
            mnemonic.to_string(),
            format!(
                "{}, {}, {}",
                mips_reg(rt),
                mips_reg(rs),
                signed_hex(signed_immediate)
            ),
        ))
    };
    let logical_immediate = |mnemonic: &str| {
        Some((
            mnemonic.to_string(),
            format!("{}, {}, 0x{:x}", mips_reg(rt), mips_reg(rs), immediate),
        ))
    };
    let load_store = |mnemonic: &str| {
        Some((
            mnemonic.to_string(),
            format!("{}, {}", mips_reg(rt), memory(rs, signed_immediate)),
        ))
    };

    match opcode {
        8 => alu_immediate("addi"),
        9 => alu_immediate("addiu"),
        10 => alu_immediate("slti"),
        11 => alu_immediate("sltiu"),
        12 => logical_immediate("andi"),
        13 => logical_immediate("ori"),
        14 => logical_immediate("xori"),
        15 => {
            if rs != 0 {
                return None;
            }
            Some((
                "lui".to_string(),
                format!("{}, 0x{:x}", mips_reg(rt), immediate),
            ))
        }
        24 => alu_immediate("daddi"),
        25 => alu_immediate("daddiu"),
        32 => load_store("lb"),
        33 => load_store("lh"),
        34 => load_store("lwl"),
        35 => load_store("lw"),
        36 => load_store("lbu"),
        37 => load_store("lhu"),
        38 => load_store("lwr"),
        39 => load_store("lwu"),
        40 => load_store("sb"),
        41 => load_store("sh"),
        42 => load_store("swl"),
        43 => load_store("sw"),
        44 => load_store("sdl"),
        45 => load_store("sdr"),
        46 => load_store("swr"),
        48 => load_store("ll"),
        52 => load_store("lld"),
        55 => load_store("ld"),
        56 => load_store("sc"),
        60 => load_store("scd"),
        63 => load_store("sd"),
        0x10 => {
            if word == 0x4200_0018 {
                return Some(("eret".to_string(), String::new()));
            }
            if word & 0xFFE0_07FF == 0x4000_0000 {
                return Some(("mfc0".to_string(), format!("{}, ${}", mips_reg(rt), rd)));
            }
            if word & 0xFFE0_07FF == 0x4080_0000 {
                return Some(("mtc0".to_string(), format!("{}, ${}", mips_reg(rt), rd)));
            }
            None
        }
        0x1C => match funct {
            0x00 => Some((
                "madd".to_string(),
                format!("{}, {}", mips_reg(rs), mips_reg(rt)),
            )),
            0x01 => Some((
                "maddu".to_string(),
                format!("{}, {}", mips_reg(rs), mips_reg(rt)),
            )),
            0x02 => Some((
                "mul".to_string(),
                format!("{}, {}, {}", mips_reg(rd), mips_reg(rs), mips_reg(rt)),
            )),
            0x04 => Some((
                "msub".to_string(),
                format!("{}, {}", mips_reg(rs), mips_reg(rt)),
            )),
            0x05 => Some((
                "msubu".to_string(),
                format!("{}, {}", mips_reg(rs), mips_reg(rt)),
            )),
            0x20 => Some((
                "clz".to_string(),
                format!("{}, {}", mips_reg(rd), mips_reg(rs)),
            )),
            0x21 => Some((
                "clo".to_string(),
                format!("{}, {}", mips_reg(rd), mips_reg(rs)),
            )),
            _ => None,
        },
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// PowerPC
// ---------------------------------------------------------------------------

/// PowerPC decoder for one word size and byte order.
#[derive(Clone, Copy, Debug)]
pub struct PpcDecoder {
    bits: u8,
    endian: Endian,
}

impl PpcDecoder {
    pub const fn new(bits: u8, endian: Endian) -> Self {
        Self { bits, endian }
    }

    pub const fn bits(self) -> u8 {
        self.bits
    }

    pub const fn endian(self) -> Endian {
        self.endian
    }
}

static PPC32_DECODER: PpcDecoder = PpcDecoder::new(32, Endian::Big);
static PPC32_LITTLE_ENDIAN_DECODER: PpcDecoder = PpcDecoder::new(32, Endian::Little);
static PPC64_DECODER: PpcDecoder = PpcDecoder::new(64, Endian::Big);
static PPC64_LITTLE_ENDIAN_DECODER: PpcDecoder = PpcDecoder::new(64, Endian::Little);

impl Decoder for PpcDecoder {
    fn arch(&self) -> Arch {
        match (self.bits, self.endian) {
            (64, Endian::Little) => Arch::Ppc64LittleEndian,
            (64, Endian::Big) => Arch::Ppc64,
            (_, Endian::Little) => Arch::Ppc32LittleEndian,
            (_, Endian::Big) => Arch::Ppc32,
        }
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        let Some(word) = read_u32_endian(bytes, 0, self.endian) else {
            return Ok(None);
        };
        Ok(decode_ppc(word, address, self.bits)
            .map(|(mnemonic, operands)| Instruction::new(address, &bytes[..4], mnemonic, operands)))
    }
}

fn decode_ppc(word: u32, address: u64, bits: u8) -> Option<(String, String)> {
    let opcode = word >> 26;
    let rt = ((word >> 21) & 0x1F) as u8;
    let ra = ((word >> 16) & 0x1F) as u8;
    let rb = ((word >> 11) & 0x1F) as u8;
    let simm = (word & 0xFFFF) as i16 as i64;
    let uimm = word & 0xFFFF;
    let reg = |index: u8| format!("r{index}");
    let mem = |base: u8, displacement: i64| {
        if base == 0 {
            format!("0x{:x}", displacement as u64 & 0xFFFF)
        } else {
            format!("{}({})", signed_hex(displacement), reg(base))
        }
    };

    match opcode {
        18 => {
            let displacement = sign_extend(u64::from(word & 0x03FF_FFFC), 26);
            let absolute = word & 2 != 0;
            let link = word & 1 != 0;
            let target = if absolute {
                u64::from(word & 0x03FF_FFFC)
            } else {
                address.wrapping_add(displacement as u64)
            };
            let mnemonic = match (absolute, link) {
                (false, false) => "b",
                (false, true) => "bl",
                (true, false) => "ba",
                _ => "bla",
            };
            Some((mnemonic.to_string(), format!("0x{target:x}")))
        }
        16 => {
            let bo = ((word >> 21) & 0x1F) as u8;
            let bi = ((word >> 16) & 0x1F) as u8;
            let displacement = sign_extend(u64::from(word & 0xFFFC), 16);
            let absolute = word & 2 != 0;
            let link = word & 1 != 0;
            let target = if absolute {
                u64::from(word & 0xFFFC)
            } else {
                address.wrapping_add(displacement as u64)
            };
            let alias = match (bo, bi) {
                (20, 0) => Some("b"),
                (12, 0) => Some("blt"),
                (12, 1) => Some("bgt"),
                (12, 2) => Some("beq"),
                (12, 3) => Some("bso"),
                (4, 0) => Some("bge"),
                (4, 1) => Some("ble"),
                (4, 2) => Some("bne"),
                (4, 3) => Some("bns"),
                (16, _) => Some("bdnz"),
                (18, _) => Some("bdz"),
                _ => None,
            };
            if let Some(alias) = alias {
                let mnemonic = if link {
                    format!("{alias}l")
                } else {
                    alias.to_string()
                };
                Some((mnemonic, format!("0x{target:x}")))
            } else {
                Some(("bc".to_string(), format!("{bo}, {bi}, 0x{target:x}")))
            }
        }
        19 => {
            if word & 0xFFFF_FFFE == 0x4E80_0020 {
                return Some((
                    if word & 1 != 0 { "blrl" } else { "blr" }.to_string(),
                    String::new(),
                ));
            }
            if word & 0xFFFF_FFFE == 0x4E80_0420 {
                return Some((
                    if word & 1 != 0 { "bctrl" } else { "bctr" }.to_string(),
                    String::new(),
                ));
            }
            if word == 0x4C00_012C {
                return Some(("isync".to_string(), String::new()));
            }
            if word == 0x4C00_0064 {
                return Some(("rfi".to_string(), String::new()));
            }
            None
        }
        17 => {
            if word == 0x4400_0002 {
                Some(("sc".to_string(), String::new()))
            } else {
                None
            }
        }
        31 => {
            // mfspr / mtspr
            if word & 0xFC00_07FE == 0x7C00_02A6 {
                let spr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5);
                return Some(match spr {
                    1 => ("mfxer".to_string(), reg(rt)),
                    8 => ("mflr".to_string(), reg(rt)),
                    9 => ("mfctr".to_string(), reg(rt)),
                    _ => ("mfspr".to_string(), format!("{}, {spr}", reg(rt))),
                });
            }
            if word & 0xFC00_07FE == 0x7C00_03A6 {
                let spr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5);
                return Some(match spr {
                    1 => ("mtxer".to_string(), reg(rt)),
                    8 => ("mtlr".to_string(), reg(rt)),
                    9 => ("mtctr".to_string(), reg(rt)),
                    _ => ("mtspr".to_string(), format!("{spr}, {}", reg(rt))),
                });
            }
            // Compare
            if word & 0xFC00_07FE == 0x7C00_0000 || word & 0xFC00_07FE == 0x7C00_0040 {
                let logical = word & 0x40 != 0;
                let field = ((word >> 23) & 7) as u8;
                let wide = word & (1 << 21) != 0;
                let mnemonic = match (logical, wide) {
                    (false, false) => "cmpw",
                    (false, true) => "cmpd",
                    (true, false) => "cmplw",
                    (true, true) => "cmpld",
                };
                let operands = if field == 0 {
                    format!("{}, {}", reg(ra), reg(rb))
                } else {
                    format!("cr{field}, {}, {}", reg(ra), reg(rb))
                };
                return Some((mnemonic.to_string(), operands));
            }
            // Logical X-form: destination is rA, sources are rS (21:25) and rB.
            let logical = match word & 0xFC00_07FE {
                0x7C00_0038 => Some("and"),
                0x7C00_0378 => Some("or"),
                0x7C00_0278 => Some("xor"),
                0x7C00_00F8 => Some("nor"),
                0x7C00_03B8 => Some("nand"),
                _ => None,
            };
            if let Some(mnemonic) = logical {
                if mnemonic == "or" && rt == rb {
                    return Some(("mr".to_string(), format!("{}, {}", reg(ra), reg(rt))));
                }
                return Some((
                    mnemonic.to_string(),
                    format!("{}, {}, {}", reg(ra), reg(rt), reg(rb)),
                ));
            }
            // Count leading zeros and sign extensions (source rS, destination rA).
            match word & 0xFC00_07FE {
                0x7C00_0034 => {
                    return Some(("cntlzw".to_string(), format!("{}, {}", reg(ra), reg(rt))));
                }
                0x7C00_0734 => {
                    return Some(("extsh".to_string(), format!("{}, {}", reg(ra), reg(rt))));
                }
                0x7C00_0774 => {
                    return Some(("extsb".to_string(), format!("{}, {}", reg(ra), reg(rt))));
                }
                0x7C00_07B4 if bits == 64 => {
                    return Some(("extsw".to_string(), format!("{}, {}", reg(ra), reg(rt))));
                }
                _ => {}
            }
            // Shifts (destination rA, source rS, shift rB).
            let shift = match word & 0xFC00_07FE {
                0x7C00_0030 => Some("slw"),
                0x7C00_0430 => Some("srw"),
                0x7C00_0630 => Some("sraw"),
                _ => None,
            };
            if let Some(mnemonic) = shift {
                return Some((
                    mnemonic.to_string(),
                    format!("{}, {}, {}", reg(ra), reg(rt), reg(rb)),
                ));
            }
            // Three-register arithmetic (destination rD = 21:25).
            let arithmetic = match word & 0xFC00_07FE {
                0x7C00_0214 => Some("add"),
                0x7C00_0050 => Some("subf"),
                0x7C00_0096 => Some("mulhw"),
                0x7C00_01D6 => Some("mullw"),
                0x7C00_03D6 => Some("divw"),
                0x7C00_0396 => Some("divwu"),
                _ => None,
            };
            if let Some(mnemonic) = arithmetic {
                return Some((
                    mnemonic.to_string(),
                    format!("{}, {}, {}", reg(rt), reg(ra), reg(rb)),
                ));
            }
            if word & 0xFC00_07FE == 0x7C00_00D0 {
                return Some(("neg".to_string(), format!("{}, {}", reg(rt), reg(ra))));
            }
            None
        }
        21 | 20 | 23 => {
            let shift = ((word >> 11) & 0x1F) as u8;
            let mask_begin = ((word >> 6) & 0x1F) as u8;
            let mask_end = ((word >> 1) & 0x1F) as u8;
            let (mnemonic, operands) = match opcode {
                21 => (
                    "rlwinm",
                    format!(
                        "{}, {}, {shift}, {mask_begin}, {mask_end}",
                        reg(ra),
                        reg(rt)
                    ),
                ),
                20 => (
                    "rlwimi",
                    format!(
                        "{}, {}, {shift}, {mask_begin}, {mask_end}",
                        reg(ra),
                        reg(rt)
                    ),
                ),
                _ => (
                    "rlwnm",
                    format!(
                        "{}, {}, {}, {mask_begin}, {mask_end}",
                        reg(ra),
                        reg(rt),
                        reg(rb)
                    ),
                ),
            };
            let mnemonic = if word & 1 != 0 {
                format!("{mnemonic}.")
            } else {
                mnemonic.to_string()
            };
            Some((mnemonic, operands))
        }
        14 | 15 => {
            let mnemonic = match (opcode, ra) {
                (14, 0) => "li",
                (15, 0) => "lis",
                (14, _) => "addi",
                _ => "addis",
            };
            let operands = if ra == 0 {
                format!("{}, {}", reg(rt), signed_hex(simm))
            } else {
                format!("{}, {}, {}", reg(rt), reg(ra), signed_hex(simm))
            };
            Some((mnemonic.to_string(), operands))
        }
        24..=29 => {
            if word == 0x6000_0000 {
                return Some(("nop".to_string(), String::new()));
            }
            let mnemonic = match opcode {
                24 => "ori",
                25 => "oris",
                26 => "xori",
                27 => "xoris",
                28 => "andi.",
                _ => "andis.",
            };
            Some((
                mnemonic.to_string(),
                format!("{}, {}, 0x{uimm:x}", reg(ra), reg(rt)),
            ))
        }
        32..=47 => {
            let mnemonic = match opcode {
                32 => "lwz",
                33 => "lwzu",
                34 => "lbz",
                35 => "lbzu",
                36 => "stw",
                37 => "stwu",
                38 => "stb",
                39 => "stbu",
                40 => "lhz",
                41 => "lhzu",
                42 => "lha",
                43 => "lhau",
                44 => "sth",
                45 => "sthu",
                46 => "lmw",
                _ => "stmw",
            };
            Some((
                mnemonic.to_string(),
                format!("{}, {}", reg(rt), mem(ra, simm)),
            ))
        }
        58 | 62 if bits == 64 => {
            if word & 3 != 0 {
                return None;
            }
            let displacement = sign_extend(u64::from(word & 0xFFFC), 16);
            Some((
                if opcode == 58 { "ld" } else { "std" }.to_string(),
                format!("{}, {}", reg(rt), mem(ra, displacement)),
            ))
        }
        11 | 10 => {
            // Bit 22 is reserved; bit 21 selects the 64-bit compare.
            if word & (1 << 22) != 0 {
                return None;
            }
            let field = ((word >> 23) & 7) as u8;
            let wide = word & (1 << 21) != 0;
            let mnemonic = match (opcode, wide) {
                (11, false) => "cmpwi",
                (11, true) => "cmpdi",
                (_, false) => "cmplwi",
                (_, true) => "cmpldi",
            };
            let operands = if field == 0 {
                format!("{}, {}", reg(ra), signed_hex(simm))
            } else {
                format!("cr{field}, {}, {}", reg(ra), signed_hex(simm))
            };
            Some((mnemonic.to_string(), operands))
        }
        7 => Some((
            "mulli".to_string(),
            format!("{}, {}, {}", reg(rt), reg(ra), signed_hex(simm)),
        )),
        8 => Some((
            "subfic".to_string(),
            format!("{}, {}, {}", reg(rt), reg(ra), signed_hex(simm)),
        )),
        12 | 13 => Some((
            if opcode == 12 { "addic" } else { "addic." }.to_string(),
            format!("{}, {}, {}", reg(rt), reg(ra), signed_hex(simm)),
        )),
        3 => Some((
            "twi".to_string(),
            format!("{}, {}, {}", (word >> 21) & 0x1F, reg(ra), signed_hex(simm)),
        )),
        30 if bits == 64 => {
            let shift = ((word >> 11) & 0x1F) as u8;
            let mask_begin = ((word >> 6) & 0x1F) as u8;
            let mask_end = ((word >> 1) & 0x1F) as u8;
            let extended = word & 0x3E;
            let mnemonic = match extended {
                0x00 => "rldicl",
                0x02 => "rldicr",
                0x04 => "rldic",
                0x06 => "rldimi",
                0x08 => "rldcl",
                0x0A => "rldcr",
                _ => return None,
            };
            Some((
                mnemonic.to_string(),
                format!(
                    "{}, {}, {shift}, {mask_begin}, {mask_end}",
                    reg(ra),
                    reg(rt)
                ),
            ))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// s390x
// ---------------------------------------------------------------------------

struct S390xDecoder;

static S390X_DECODER: S390xDecoder = S390xDecoder;

impl Decoder for S390xDecoder {
    fn arch(&self) -> Arch {
        Arch::S390x
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        let Some(first) = read_u16_endian(bytes, 0, Endian::Big) else {
            return Ok(None);
        };
        Ok(
            decode_s390x(bytes, first, address).map(|(mnemonic, operands, length)| {
                Instruction::new(address, &bytes[..length], mnemonic, operands)
            }),
        )
    }
}

fn decode_s390x(bytes: &[u8], first: u16, address: u64) -> Option<(String, String, usize)> {
    let opcode = (first >> 8) as u8;
    let second = (first & 0xFF) as u32;
    let r1 = (second >> 4) as u8;
    let r2 = (second & 0xF) as u8;

    // Two-byte E format.
    let rr = |mnemonic: &str| Some((mnemonic.to_string(), format!("r{r1}, r{r2}"), 2));
    match opcode {
        0x07 => {
            if second == 0x00 {
                return Some(("nop".to_string(), String::new(), 2));
            }
            if r1 == 15 {
                return Some(("br".to_string(), format!("r{r2}"), 2));
            }
            return Some((format!("bcr {r1}, r{r2}"), String::new(), 2));
        }
        0x0A => return Some(("svc".to_string(), format!("0x{second:x}"), 2)),
        0x0D => return Some(("basr".to_string(), format!("r{r1}, r{r2}"), 2)),
        0x18 => return rr("lr"),
        0x19 => return rr("cr"),
        0x1A => return rr("ar"),
        0x1B => return rr("sr"),
        0x14 => return rr("nr"),
        0x15 => return rr("clr"),
        0x16 => return rr("or"),
        0x17 => return rr("xr"),
        _ => {}
    }

    // Four-byte formats.
    if bytes.len() < 4 {
        return None;
    }
    let word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let third = (word >> 8) & 0xFF;
    let fourth = word & 0xFF;
    let x2 = (second & 0xF) as u8;
    let b2 = (third >> 4) as u8;
    let d2 = (((third & 0xF) << 8) | fourth) as i32;
    let mem = |displacement: i64, index: u8, base: u8| -> String {
        let displacement = signed_hex(displacement);
        match (index, base) {
            (0, 0) => displacement,
            (0, base) => format!("{displacement}(r{base})"),
            (index, base) => format!("{displacement}(r{index},r{base})"),
        }
    };

    match opcode {
        0x41 => {
            return Some((
                "la".to_string(),
                format!("r{r1}, {}", mem(d2 as i64, x2, b2)),
                4,
            ));
        }
        0x47 => {
            let target = address.wrapping_add((sign_extend(u64::from(d2 as u32), 12) * 2) as u64);
            if r1 == 0 && d2 == 0 {
                return Some(("nop".to_string(), String::new(), 4));
            }
            if r1 == 15 {
                return Some(("j".to_string(), format!("0x{target:x}"), 4));
            }
            return Some(("bc".to_string(), format!("{r1}, 0x{target:x}"), 4));
        }
        0x44 => {
            return Some((
                "ex".to_string(),
                format!("r{r1}, {}", mem(d2 as i64, x2, b2)),
                4,
            ));
        }
        0x45 => {
            let target = address.wrapping_add((sign_extend(u64::from(d2 as u32), 12) * 2) as u64);
            return Some(("bal".to_string(), format!("r{r1}, 0x{target:x}"), 4));
        }
        0x40 => {
            return Some((
                "sth".to_string(),
                format!("r{r1}, {}", mem(d2 as i64, x2, b2)),
                4,
            ));
        }
        0x48 => {
            return Some((
                "lh".to_string(),
                format!("r{r1}, {}", mem(d2 as i64, x2, b2)),
                4,
            ));
        }
        0x50 => {
            return Some((
                "st".to_string(),
                format!("r{r1}, {}", mem(d2 as i64, x2, b2)),
                4,
            ));
        }
        0x58 => {
            return Some((
                "l".to_string(),
                format!("r{r1}, {}", mem(d2 as i64, x2, b2)),
                4,
            ));
        }
        0x90 => {
            return Some((
                "stm".to_string(),
                format!("r{r1}, r{r2}, {}", mem(d2 as i64, 0, b2)),
                4,
            ));
        }
        0x98 => {
            return Some((
                "lm".to_string(),
                format!("r{r1}, r{r2}, {}", mem(d2 as i64, 0, b2)),
                4,
            ));
        }
        0x92 => {
            return Some((
                "mvi".to_string(),
                format!("{}, 0x{r1:x}", mem(d2 as i64, x2, b2)),
                4,
            ));
        }
        0x95 => {
            return Some((
                "cli".to_string(),
                format!("{}, 0x{r1:x}", mem(d2 as i64, x2, b2)),
                4,
            ));
        }
        0x94 => {
            return Some((
                "ni".to_string(),
                format!("{}, 0x{r1:x}", mem(d2 as i64, x2, b2)),
                4,
            ));
        }
        0x96 => {
            return Some((
                "oi".to_string(),
                format!("{}, 0x{r1:x}", mem(d2 as i64, x2, b2)),
                4,
            ));
        }
        0xA7 => {
            let sub = second & 0xF;
            let immediate = (word & 0xFFFF) as u16;
            let displacement = sign_extend(u64::from(immediate), 16) * 2;
            let target = address.wrapping_add(displacement as u64);
            return match sub {
                0x4 => {
                    if r1 == 15 {
                        Some(("j".to_string(), format!("0x{target:x}"), 4))
                    } else {
                        Some(("brc".to_string(), format!("{r1}, 0x{target:x}"), 4))
                    }
                }
                0x5 => Some(("bras".to_string(), format!("r{r1}, 0x{target:x}"), 4)),
                0x6 => Some(("brct".to_string(), format!("r{r1}, 0x{target:x}"), 4)),
                0x8 => Some(("lhi".to_string(), format!("r{r1}, 0x{immediate:x}"), 4)),
                0x9 => Some(("lghi".to_string(), format!("r{r1}, 0x{immediate:x}"), 4)),
                0xA => Some(("ahi".to_string(), format!("r{r1}, 0x{immediate:x}"), 4)),
                0xB => Some(("aghi".to_string(), format!("r{r1}, 0x{immediate:x}"), 4)),
                0xC => Some(("mhi".to_string(), format!("r{r1}, 0x{immediate:x}"), 4)),
                _ => None,
            };
        }
        0xB9 => {
            // RRE: B9 op2 00 R1R2
            let op2 = second as u8;
            let operands = format!("r{}, r{}", bytes[3] >> 4, bytes[3] & 0xF);
            let mnemonic = match op2 {
                0x04 => "lgr",
                0x08 => "agr",
                0x09 => "sgr",
                0x0A => "alr",
                0x0B => "slr",
                0x14 => "lgfr",
                0x16 => "llgfr",
                0x1C => "msgr",
                0x1D => "msgfr",
                0x20 => "cgfr",
                0x21 => "clgfr",
                0x28 => "lbr",
                0x2A => "lhr",
                0x31 => "lgf",
                0x80 => "ngr",
                0x81 => "ogr",
                0x82 => "xgr",
                0xF0 => "sgr",
                _ => return None,
            };
            return Some((mnemonic.to_string(), operands, 4));
        }
        0xE3 => {
            if bytes.len() < 6 {
                return None;
            }
            let op2 = bytes[5];
            let x2 = bytes[1] & 0xF;
            let b2 = bytes[2] >> 4;
            // 20-bit D2: bits 19:12 in byte 4, 11:8 in byte 2's low nibble,
            // 7:0 in byte 3 (s390x RXY format).
            let displacement =
                ((bytes[4] as i64) << 12) | (((bytes[2] & 0xF) as i64) << 8) | bytes[3] as i64;
            let displacement = sign_extend(displacement as u64, 20);
            let mnemonic = match op2 {
                0x04 => "lg",
                0x08 => "ag",
                0x09 => "sg",
                0x14 => "lgf",
                0x15 => "lgh",
                0x24 => "stg",
                0x50 => "sty",
                0x58 => "ly",
                0x71 => "lay",
                _ => return None,
            };
            return Some((
                mnemonic.to_string(),
                format!("r{r1}, {}", mem(displacement, x2, b2)),
                6,
            ));
        }
        0xC0 => {
            if bytes.len() < 6 {
                return None;
            }
            let immediate = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
            let sub = second & 0xF;
            let displacement = sign_extend(u64::from(immediate), 32) * 2;
            let target = address.wrapping_add(displacement as u64);
            return match sub {
                0x0 => Some(("larl".to_string(), format!("r{r1}, 0x{target:x}"), 6)),
                0x1 => Some(("lgfi".to_string(), format!("r{r1}, 0x{immediate:x}"), 6)),
                0x4 => {
                    if r1 == 15 {
                        Some(("j".to_string(), format!("0x{target:x}"), 6))
                    } else {
                        Some(("brcl".to_string(), format!("{r1}, 0x{target:x}"), 6))
                    }
                }
                0x5 => Some(("brasl".to_string(), format!("r{r1}, 0x{target:x}"), 6)),
                _ => None,
            };
        }
        _ => {}
    }
    None
}

// ---------------------------------------------------------------------------
// Alpha
// ---------------------------------------------------------------------------

fn alpha_reg(index: u32) -> &'static str {
    const NAMES: [&str; 32] = [
        "v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "s0", "s1", "s2", "s3", "s4", "s5",
        "fp", "a0", "a1", "a2", "a3", "a4", "a5", "t8", "t9", "t10", "t11", "ra", "t12", "at",
        "gp", "sp", "zero",
    ];
    NAMES[index as usize & 0x1F]
}

/// Register 31 reads as zero in both register files.
const ALPHA_ZERO: u32 = 31;

/// Alpha decoder: the integer, memory, branch and floating point instructions
/// of the architecture with its BWX, FIX, CIX and MVI extensions. Alpha code
/// is always little-endian.
#[derive(Clone, Copy, Debug)]
pub struct AlphaDecoder;

static ALPHA_DECODER: AlphaDecoder = AlphaDecoder;

impl Decoder for AlphaDecoder {
    fn arch(&self) -> Arch {
        Arch::Alpha
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        let Some(word) = read_u32_le(bytes, 0) else {
            return Ok(None);
        };
        Ok(decode_alpha(word, address)
            .map(|(mnemonic, operands)| Instruction::new(address, &bytes[..4], mnemonic, operands)))
    }
}

fn decode_alpha(word: u32, address: u64) -> Option<(String, String)> {
    let opcode = word >> 26;
    match opcode {
        0x00 => Some(alpha_pal_call(word & 0x03FF_FFFF)),
        0x08..=0x0F | 0x20..=0x2F => Some(alpha_memory(word)),
        0x10..=0x13 | 0x1C => alpha_operate(word),
        0x14..=0x17 => alpha_float(word),
        0x18 => alpha_miscellaneous(word),
        0x1A => Some(alpha_jump(word)),
        0x30..=0x3F => Some(alpha_branch(word, address)),
        // Opcodes reserved for PALcode's own instructions.
        0x19 | 0x1B | 0x1D..=0x1F => Some((
            format!("pal{opcode:x}"),
            format!("{:#x}", word & 0x03FF_FFFF),
        )),
        _ => None,
    }
}

fn alpha_pal_call(function: u32) -> (String, String) {
    let name = match function {
        0x00 => "halt",
        0x02 => "draina",
        0x80 => "bpt",
        0x81 => "bugchk",
        0x83 => "callsys",
        0x86 => "imb",
        0x9E => "rduniq",
        0x9F => "wruniq",
        0xAA => "gentrap",
        _ => return ("call_pal".to_string(), format!("{function:#x}")),
    };
    (name.to_string(), String::new())
}

/// Loads, stores and address arithmetic: `register, displacement(base)`.
fn alpha_memory(word: u32) -> (String, String) {
    const LOW: [&str; 8] = [
        "lda", "ldah", "ldbu", "ldq_u", "ldwu", "stw", "stb", "stq_u",
    ];
    const HIGH: [&str; 16] = [
        "ldf", "ldg", "lds", "ldt", "stf", "stg", "sts", "stt", "ldl", "ldq", "ldl_l", "ldq_l",
        "stl", "stq", "stl_c", "stq_c",
    ];
    let opcode = word >> 26;
    let ra = (word >> 21) & 0x1F;
    let rb = (word >> 16) & 0x1F;
    let displacement = i64::from(word as u16 as i16);
    let mnemonic = if opcode >= 0x20 {
        HIGH[(opcode - 0x20) as usize]
    } else {
        LOW[(opcode - 0x08) as usize]
    };
    // The assembler's padding instruction.
    if opcode == 0x0B && ra == ALPHA_ZERO {
        return ("unop".to_string(), String::new());
    }
    let register = if (0x20..=0x27).contains(&opcode) {
        format!("$f{ra}")
    } else {
        alpha_reg(ra).to_string()
    };
    // `lda` and `ldah` from the zero register load a constant.
    let base = match opcode {
        0x08 | 0x09 if rb == ALPHA_ZERO => String::new(),
        _ => format!("({})", alpha_reg(rb)),
    };
    (
        mnemonic.to_string(),
        format!("{register}, {}{base}", signed_hex(displacement)),
    )
}

fn alpha_branch(word: u32, address: u64) -> (String, String) {
    const NAMES: [&str; 16] = [
        "br", "fbeq", "fblt", "fble", "bsr", "fbne", "fbge", "fbgt", "blbc", "beq", "blt", "ble",
        "blbs", "bne", "bge", "bgt",
    ];
    let opcode = word >> 26;
    let ra = (word >> 21) & 0x1F;
    let displacement = sign_extend(u64::from(word & 0x001F_FFFF), 21);
    let target = address
        .wrapping_add(4)
        .wrapping_add((displacement * 4) as u64);
    let mnemonic = NAMES[(opcode - 0x30) as usize].to_string();
    let operands = match opcode {
        0x30 if ra == ALPHA_ZERO => format!("{target:#x}"),
        0x31..=0x33 | 0x35..=0x37 => format!("$f{ra}, {target:#x}"),
        _ => format!("{}, {target:#x}", alpha_reg(ra)),
    };
    (mnemonic, operands)
}

fn alpha_jump(word: u32) -> (String, String) {
    const NAMES: [&str; 4] = ["jmp", "jsr", "ret", "jcr"];
    let ra = (word >> 21) & 0x1F;
    let rb = (word >> 16) & 0x1F;
    let kind = (word >> 14) & 3;
    let hint = word & 0x3FFF;
    let mnemonic = NAMES[kind as usize].to_string();
    let operands = match (kind, ra, rb, hint) {
        // The ordinary subroutine return.
        (2, ALPHA_ZERO, 26, 1) => String::new(),
        (0, ALPHA_ZERO, _, 0) => format!("({})", alpha_reg(rb)),
        _ => format!("{}, ({})", alpha_reg(ra), alpha_reg(rb)),
    };
    (mnemonic, operands)
}

fn alpha_miscellaneous(word: u32) -> Option<(String, String)> {
    let ra = (word >> 21) & 0x1F;
    let rb = (word >> 16) & 0x1F;
    let function = word & 0xFFFF;
    // The memory hints take no `ra`.
    if matches!(function, 0x8000 | 0xA000 | 0xE800 | 0xF800) && ra != ALPHA_ZERO {
        return None;
    }
    let (name, operands) = match function {
        0x0000 => ("trapb", String::new()),
        0x0400 => ("excb", String::new()),
        0x4000 => ("mb", String::new()),
        0x4400 => ("wmb", String::new()),
        0x8000 => ("fetch", format!("0({})", alpha_reg(rb))),
        0xA000 => ("fetch_m", format!("0({})", alpha_reg(rb))),
        0xC000 if rb == ALPHA_ZERO => ("rpcc", alpha_reg(ra).to_string()),
        0xC000 => ("rpcc", format!("{}, {}", alpha_reg(ra), alpha_reg(rb))),
        0xE000 => ("rc", alpha_reg(ra).to_string()),
        0xE800 => ("ecb", format!("({})", alpha_reg(rb))),
        0xF000 => ("rs", alpha_reg(ra).to_string()),
        0xF800 => ("wh64", format!("({})", alpha_reg(rb))),
        _ => return None,
    };
    Some((name.to_string(), operands))
}

/// Integer operate instructions: the second operand is a register or an 8-bit
/// literal, the last one the destination.
fn alpha_operate(word: u32) -> Option<(String, String)> {
    let opcode = word >> 26;
    let ra = (word >> 21) & 0x1F;
    let rb = (word >> 16) & 0x1F;
    let rc = word & 0x1F;
    let function = (word >> 5) & 0x7F;
    let literal = (word & 0x1000 != 0).then_some((word >> 13) & 0xFF);
    let mnemonic = match (opcode, function) {
        (0x10, 0x00) => "addl",
        (0x10, 0x02) => "s4addl",
        (0x10, 0x09) => "subl",
        (0x10, 0x0B) => "s4subl",
        (0x10, 0x0F) => "cmpbge",
        (0x10, 0x12) => "s8addl",
        (0x10, 0x1B) => "s8subl",
        (0x10, 0x1D) => "cmpult",
        (0x10, 0x20) => "addq",
        (0x10, 0x22) => "s4addq",
        (0x10, 0x29) => "subq",
        (0x10, 0x2B) => "s4subq",
        (0x10, 0x2D) => "cmpeq",
        (0x10, 0x32) => "s8addq",
        (0x10, 0x3B) => "s8subq",
        (0x10, 0x3D) => "cmpule",
        (0x10, 0x40) => "addl/v",
        (0x10, 0x49) => "subl/v",
        (0x10, 0x4D) => "cmplt",
        (0x10, 0x60) => "addq/v",
        (0x10, 0x69) => "subq/v",
        (0x10, 0x6D) => "cmple",
        (0x11, 0x00) => "and",
        (0x11, 0x08) => "andnot",
        (0x11, 0x14) => "cmovlbs",
        (0x11, 0x16) => "cmovlbc",
        (0x11, 0x20) => "or",
        (0x11, 0x24) => "cmoveq",
        (0x11, 0x26) => "cmovne",
        (0x11, 0x28) => "ornot",
        (0x11, 0x40) => "xor",
        (0x11, 0x44) => "cmovlt",
        (0x11, 0x46) => "cmovge",
        (0x11, 0x48) => "eqv",
        (0x11, 0x61) => "amask",
        (0x11, 0x64) => "cmovle",
        (0x11, 0x66) => "cmovgt",
        (0x11, 0x6C) => "implver",
        (0x12, 0x02) => "mskbl",
        (0x12, 0x06) => "extbl",
        (0x12, 0x0B) => "insbl",
        (0x12, 0x12) => "mskwl",
        (0x12, 0x16) => "extwl",
        (0x12, 0x1B) => "inswl",
        (0x12, 0x22) => "mskll",
        (0x12, 0x26) => "extll",
        (0x12, 0x2B) => "insll",
        (0x12, 0x30) => "zap",
        (0x12, 0x31) => "zapnot",
        (0x12, 0x32) => "mskql",
        (0x12, 0x34) => "srl",
        (0x12, 0x36) => "extql",
        (0x12, 0x39) => "sll",
        (0x12, 0x3B) => "insql",
        (0x12, 0x3C) => "sra",
        (0x12, 0x52) => "mskwh",
        (0x12, 0x57) => "inswh",
        (0x12, 0x5A) => "extwh",
        (0x12, 0x62) => "msklh",
        (0x12, 0x67) => "inslh",
        (0x12, 0x6A) => "extlh",
        (0x12, 0x72) => "mskqh",
        (0x12, 0x77) => "insqh",
        (0x12, 0x7A) => "extqh",
        (0x13, 0x00) => "mull",
        (0x13, 0x20) => "mulq",
        (0x13, 0x30) => "umulh",
        (0x13, 0x40) => "mull/v",
        (0x13, 0x60) => "mulq/v",
        (0x1C, 0x00) => "sextb",
        (0x1C, 0x01) => "sextw",
        (0x1C, 0x30) => "ctpop",
        (0x1C, 0x31) => "perr",
        (0x1C, 0x32) => "ctlz",
        (0x1C, 0x33) => "cttz",
        (0x1C, 0x34) => "unpkbw",
        (0x1C, 0x35) => "unpkbl",
        (0x1C, 0x36) => "pkwb",
        (0x1C, 0x37) => "pklb",
        (0x1C, 0x38) => "minsb8",
        (0x1C, 0x39) => "minsw4",
        (0x1C, 0x3A) => "minub8",
        (0x1C, 0x3B) => "minuw4",
        (0x1C, 0x3C) => "maxub8",
        (0x1C, 0x3D) => "maxuw4",
        (0x1C, 0x3E) => "maxsb8",
        (0x1C, 0x3F) => "maxsw4",
        (0x1C, 0x70) => "ftoit",
        (0x1C, 0x78) => "ftois",
        _ => return None,
    };
    let source = match literal {
        Some(value) => signed_hex(i64::from(value)),
        None => alpha_reg(rb).to_string(),
    };
    let destination = alpha_reg(rc);
    // Moves from the floating point registers take one source.
    if opcode == 0x1C && function >= 0x70 {
        return (literal.is_none() && rb == ALPHA_ZERO)
            .then(|| (mnemonic.to_string(), format!("$f{ra}, {destination}")));
    }
    let unary = opcode == 0x1C && matches!(function, 0x00 | 0x01 | 0x30 | 0x32..=0x37);
    if (unary || (opcode, function) == (0x11, 0x61)) && ra != ALPHA_ZERO {
        return None;
    }
    // The count and pixel instructions of one operand or `perr` take no literal.
    if opcode == 0x1C && matches!(function, 0x00 | 0x01 | 0x30..=0x37) && literal.is_some() {
        return None;
    }
    if (opcode, function) == (0x11, 0x6C) {
        return (ra == ALPHA_ZERO && literal == Some(1))
            .then(|| (mnemonic.to_string(), destination.to_string()));
    }
    // The assembler's names for operations on the zero register.
    let alias = match (opcode, function) {
        (0x11, 0x20) if ra != ALPHA_ZERO && ra == rb && literal.is_none() => Some("mov"),
        _ if ra != ALPHA_ZERO => None,
        (0x11, 0x20) if literal.is_none() && rb == ALPHA_ZERO => {
            return Some(if rc == ALPHA_ZERO {
                ("nop".to_string(), String::new())
            } else {
                ("clr".to_string(), destination.to_string())
            });
        }
        (0x11, 0x20) => Some("mov"),
        (0x11, 0x28) => Some("not"),
        (0x11, 0x61) => Some("amask"),
        (0x10, 0x00) => Some("sextl"),
        (0x10, 0x09) => Some("negl"),
        (0x10, 0x29) => Some("negq"),
        (0x10, 0x49) => Some("negl/v"),
        (0x10, 0x69) => Some("negq/v"),
        _ if unary => Some(mnemonic),
        _ => None,
    };
    Some(match alias {
        Some(alias) => (alias.to_string(), format!("{source}, {destination}")),
        None => (
            mnemonic.to_string(),
            format!("{}, {source}, {destination}", alpha_reg(ra)),
        ),
    })
}

/// Which qualifiers a floating point operation accepts.
#[derive(Clone, Copy)]
enum AlphaQualifiers {
    /// IEEE arithmetic, square roots and conversions between formats.
    Ieee,
    IeeeCompare,
    IeeeFromQuad,
    /// VAX arithmetic, square roots and conversions: fewer rounding modes.
    Vax,
    VaxCompare,
    VaxFromQuad,
}

impl AlphaQualifiers {
    fn accepts(self, function: u32) -> bool {
        let rounding = function & 0x0C0;
        let trap = function & 0x700;
        // VAX rounds to nearest or chops.
        let vax_rounding = matches!(rounding, 0x000 | 0x080);
        match self {
            Self::Ieee => matches!(trap, 0 | 0x100 | 0x500 | 0x700),
            Self::IeeeCompare => rounding == 0x080 && matches!(trap, 0 | 0x500),
            Self::IeeeFromQuad => matches!(trap, 0 | 0x700),
            Self::Vax => vax_rounding && matches!(trap, 0 | 0x100 | 0x400 | 0x500),
            Self::VaxCompare => rounding == 0x080 && matches!(trap, 0 | 0x400),
            Self::VaxFromQuad => vax_rounding && trap == 0,
        }
    }
}

/// The rounding and trap qualifiers in the upper bits of an IEEE or VAX
/// function code.
fn alpha_qualifier(function: u32, overflow: &str) -> String {
    let trap = match function & 0x700 {
        0x100 => overflow.to_string(),
        0x500 => format!("s{overflow}"),
        0x700 => format!("s{overflow}i"),
        0x400 => "s".to_string(),
        _ => String::new(),
    };
    let rounding = match function & 0x0C0 {
        0x000 => "c",
        0x040 => "m",
        0x0C0 => "d",
        _ => "",
    };
    let qualifier = format!("{trap}{rounding}");
    if qualifier.is_empty() {
        qualifier
    } else {
        format!("/{qualifier}")
    }
}

fn alpha_float(word: u32) -> Option<(String, String)> {
    let opcode = word >> 26;
    let ra = (word >> 21) & 0x1F;
    let rb = (word >> 16) & 0x1F;
    let rc = word & 0x1F;
    let function = (word >> 5) & 0x7FF;
    let three = format!("$f{ra}, $f{rb}, $f{rc}");
    let two = format!("$f{rb}, $f{rc}");
    if opcode == 0x17 {
        let name = match function {
            0x010 => "cvtlq",
            0x020 => "cpys",
            0x021 => "cpysn",
            0x022 => "cpyse",
            0x024 => "mt_fpcr",
            0x025 => "mf_fpcr",
            0x02A => "fcmoveq",
            0x02B => "fcmovne",
            0x02C => "fcmovlt",
            0x02D => "fcmovge",
            0x02E => "fcmovle",
            0x02F => "fcmovgt",
            0x030 => "cvtql",
            0x130 => "cvtql/v",
            0x530 => "cvtql/sv",
            _ => return None,
        };
        match function {
            0x010 | 0x030 | 0x130 | 0x530 if ra != ALPHA_ZERO => return None,
            0x024 | 0x025 if ra != rb || ra != rc => return None,
            _ => {}
        }
        let pair = |name: &str| (name.to_string(), two.clone());
        return Some(match function {
            0x020 if ra == ALPHA_ZERO && rb == ALPHA_ZERO && rc == ALPHA_ZERO => {
                ("fnop".to_string(), String::new())
            }
            0x020 if ra == ALPHA_ZERO && rb == ALPHA_ZERO => {
                ("fclr".to_string(), format!("$f{rc}"))
            }
            0x020 if ra == rb => pair("fmov"),
            0x020 if ra == ALPHA_ZERO => pair("fabs"),
            0x021 if ra == rb => pair("fneg"),
            0x024 | 0x025 => (name.to_string(), format!("$f{ra}")),
            0x010 | 0x030 | 0x130 | 0x530 => pair(name),
            _ => (name.to_string(), three),
        });
    }
    if opcode == 0x14 && matches!(function, 0x004 | 0x014 | 0x024) {
        let name = match function {
            0x004 => "itofs",
            0x014 => "itoff",
            _ => "itoft",
        };
        return (rb == ALPHA_ZERO)
            .then(|| (name.to_string(), format!("{}, $f{rc}", alpha_reg(ra))));
    }
    // The low six bits name the operation, the rest qualify it.
    let (name, operands, overflow, qualifiers) = match (opcode, function & 0x03F) {
        (0x14, 0x0A) => ("sqrtf", two, "u", AlphaQualifiers::Vax),
        (0x14, 0x0B) => ("sqrts", two, "u", AlphaQualifiers::Ieee),
        (0x14, 0x2A) => ("sqrtg", two, "u", AlphaQualifiers::Vax),
        (0x14, 0x2B) => ("sqrtt", two, "u", AlphaQualifiers::Ieee),
        (0x15, 0x00) => ("addf", three, "u", AlphaQualifiers::Vax),
        (0x15, 0x01) => ("subf", three, "u", AlphaQualifiers::Vax),
        (0x15, 0x02) => ("mulf", three, "u", AlphaQualifiers::Vax),
        (0x15, 0x03) => ("divf", three, "u", AlphaQualifiers::Vax),
        (0x15, 0x1E) => ("cvtdg", two, "u", AlphaQualifiers::Vax),
        (0x15, 0x20) => ("addg", three, "u", AlphaQualifiers::Vax),
        (0x15, 0x21) => ("subg", three, "u", AlphaQualifiers::Vax),
        (0x15, 0x22) => ("mulg", three, "u", AlphaQualifiers::Vax),
        (0x15, 0x23) => ("divg", three, "u", AlphaQualifiers::Vax),
        (0x15, 0x25) => ("cmpgeq", three, "u", AlphaQualifiers::VaxCompare),
        (0x15, 0x26) => ("cmpglt", three, "u", AlphaQualifiers::VaxCompare),
        (0x15, 0x27) => ("cmpgle", three, "u", AlphaQualifiers::VaxCompare),
        (0x15, 0x2C) => ("cvtgf", two, "u", AlphaQualifiers::Vax),
        (0x15, 0x2D) => ("cvtgd", two, "u", AlphaQualifiers::Vax),
        (0x15, 0x2F) => ("cvtgq", two, "v", AlphaQualifiers::Vax),
        (0x15, 0x3C) => ("cvtqf", two, "u", AlphaQualifiers::VaxFromQuad),
        (0x15, 0x3E) => ("cvtqg", two, "u", AlphaQualifiers::VaxFromQuad),
        (0x16, 0x00) => ("adds", three, "u", AlphaQualifiers::Ieee),
        (0x16, 0x01) => ("subs", three, "u", AlphaQualifiers::Ieee),
        (0x16, 0x02) => ("muls", three, "u", AlphaQualifiers::Ieee),
        (0x16, 0x03) => ("divs", three, "u", AlphaQualifiers::Ieee),
        (0x16, 0x20) => ("addt", three, "u", AlphaQualifiers::Ieee),
        (0x16, 0x21) => ("subt", three, "u", AlphaQualifiers::Ieee),
        (0x16, 0x22) => ("mult", three, "u", AlphaQualifiers::Ieee),
        (0x16, 0x23) => ("divt", three, "u", AlphaQualifiers::Ieee),
        (0x16, 0x24) => ("cmptun", three, "u", AlphaQualifiers::IeeeCompare),
        (0x16, 0x25) => ("cmpteq", three, "u", AlphaQualifiers::IeeeCompare),
        (0x16, 0x26) => ("cmptlt", three, "u", AlphaQualifiers::IeeeCompare),
        (0x16, 0x27) => ("cmptle", three, "u", AlphaQualifiers::IeeeCompare),
        (0x16, 0x2C) if function == 0x2AC && ra == ALPHA_ZERO => {
            return Some(("cvtst".to_string(), two));
        }
        (0x16, 0x2C) if function == 0x6AC && ra == ALPHA_ZERO => {
            return Some(("cvtst/s".to_string(), two));
        }
        (0x16, 0x2C) => ("cvtts", two, "u", AlphaQualifiers::Ieee),
        (0x16, 0x2F) => ("cvttq", two, "v", AlphaQualifiers::Ieee),
        (0x16, 0x3C) => ("cvtqs", two, "u", AlphaQualifiers::IeeeFromQuad),
        (0x16, 0x3E) => ("cvtqt", two, "u", AlphaQualifiers::IeeeFromQuad),
        _ => return None,
    };
    // The square roots, conversions and VAX forms take one operand in `ra`'s
    // place only as the zero register.
    let one_operand = name.starts_with("sqrt") || name.starts_with("cvt");
    if !qualifiers.accepts(function) || (one_operand && ra != ALPHA_ZERO) {
        return None;
    }
    let qualifier = alpha_qualifier(function, overflow);
    // Subtracting from zero negates.
    if let Some(format) = name.strip_prefix("sub")
        && ra == ALPHA_ZERO
        && matches!(qualifier.as_str(), "" | "/s" | "/su")
    {
        return Some((format!("neg{format}{qualifier}"), format!("$f{rb}, $f{rc}")));
    }
    Some((format!("{name}{qualifier}"), operands))
}

// ---------------------------------------------------------------------------
// LoongArch
// ---------------------------------------------------------------------------

fn loong_reg(index: u32) -> &'static str {
    const NAMES: [&str; 32] = [
        "$zero", "$ra", "$tp", "$sp", "$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7",
        "$t0", "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7", "$t8", "$r21", "$fp", "$s0", "$s1",
        "$s2", "$s3", "$s4", "$s5", "$s6", "$s7", "$s8",
    ];
    NAMES[index as usize & 0x1F]
}

fn loong_freg(index: u32) -> String {
    format!("$f{}", index & 0x1F)
}

fn loong_fcc(index: u32) -> String {
    format!("$fcc{}", index & 0x7)
}

/// LoongArch decoder for one register width.
///
/// Both widths share the 32-bit instruction encoding; `.d` forms are
/// decoded as written and are the 64-bit subset of the ISA. Scalar
/// floating-point instructions are decoded; vector (LSX/LASX), atomic
/// and gt load/store instructions are not and yield `None`.
#[derive(Clone, Copy, Debug)]
pub struct LoongArchDecoder {
    bits: u8,
}

impl LoongArchDecoder {
    pub const fn new(bits: u8) -> Self {
        Self { bits }
    }

    pub const fn bits(self) -> u8 {
        self.bits
    }
}

static LOONGARCH64_DECODER: LoongArchDecoder = LoongArchDecoder::new(64);
static LOONGARCH32_DECODER: LoongArchDecoder = LoongArchDecoder::new(32);

impl Decoder for LoongArchDecoder {
    fn arch(&self) -> Arch {
        if self.bits == 64 {
            Arch::LoongArch64
        } else {
            Arch::LoongArch32
        }
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        let Some(word) = read_u32_le(bytes, 0) else {
            return Ok(None);
        };
        Ok(decode_loongarch(word, address)
            .map(|(mnemonic, operands)| Instruction::new(address, &bytes[..4], mnemonic, operands)))
    }
}

fn decode_loongarch(word: u32, address: u64) -> Option<(String, String)> {
    let rd = word & 0x1F;
    let rj = (word >> 5) & 0x1F;
    let rk = (word >> 10) & 0x1F;
    if word == 0x0340_0000 {
        return Some(("nop".to_string(), String::new()));
    }
    let imm12 = u64::from((word >> 10) & 0xFFF);
    let simm12 = sign_extend(imm12, 12);
    let simm20 = sign_extend(u64::from((word >> 5) & 0xF_FFFF), 20);
    let off16 = sign_extend(u64::from((word >> 10) & 0xFFFF), 16) << 2;
    let target16 = || format!("0x{:x}", address.wrapping_add(off16 as u64));
    let reg3 = |mnemonic: &str| {
        Some((
            mnemonic.to_string(),
            format!("{}, {}, {}", loong_reg(rd), loong_reg(rj), loong_reg(rk)),
        ))
    };

    // 20-bit immediate group, opcode in bits 31..25.
    let upper20 = match word >> 25 {
        0b0001010 => Some("lu12i.w"),
        0b0001011 => Some("lu32i.d"),
        0b0001100 => Some("pcaddi"),
        0b0001101 => Some("pcalau12i"),
        0b0001110 => Some("pcaddu12i"),
        0b0001111 => Some("pcaddu18i"),
        _ => None,
    };
    if let Some(mnemonic) = upper20 {
        return Some((
            mnemonic.to_string(),
            format!("{}, {}", loong_reg(rd), signed_hex(simm20)),
        ));
    }

    match word >> 26 {
        0b000100 => {
            let imm = sign_extend(u64::from((word >> 10) & 0xFFFF), 16);
            return Some((
                "addu16i.d".to_string(),
                format!("{}, {}, {}", loong_reg(rd), loong_reg(rj), signed_hex(imm)),
            ));
        }
        0b000001 => {
            // CSR instructions, cache operations and privileged miscellany.
            if word == 0x0648_3800 {
                return Some(("ertn".to_string(), String::new()));
            }
            if word == 0x0648_2000
                || word == 0x0648_2400
                || word == 0x0648_2800
                || word == 0x0648_2C00
                || word == 0x0648_3000
                || word == 0x0648_3400
            {
                let mnemonic = match word {
                    0x0648_2000 => "tlbclr",
                    0x0648_2400 => "tlbflush",
                    0x0648_2800 => "tlbsrch",
                    0x0648_2C00 => "tlbrd",
                    0x0648_3000 => "tlbwr",
                    _ => "tlbfill",
                };
                return Some((mnemonic.to_string(), String::new()));
            }
            if (word & 0xFFFF_8000) == 0x0648_8000 {
                return Some(("idle".to_string(), format!("0x{:x}", word & 0x7FFF)));
            }
            if (word & 0xFFFF_8000) == 0x0649_8000 {
                return Some((
                    "invtlb".to_string(),
                    format!("0x{:x}, {}, {}", rd, loong_reg(rj), loong_reg(rk)),
                ));
            }
            if (word & 0xFFFC_0000) == 0x0640_0000 {
                return Some((
                    "lddir".to_string(),
                    format!(
                        "{}, {}, 0x{:x}",
                        loong_reg(rd),
                        loong_reg(rj),
                        (word >> 10) & 0xFF
                    ),
                ));
            }
            return match (word >> 22) & 0xF {
                0 => {
                    let csr = (word >> 10) & 0x3FFF;
                    Some(match rj {
                        0 => ("csrrd".to_string(), format!("{}, 0x{csr:x}", loong_reg(rd))),
                        1 => ("csrwr".to_string(), format!("{}, 0x{csr:x}", loong_reg(rd))),
                        _ => (
                            "csrxchg".to_string(),
                            format!("{}, {}, 0x{csr:x}", loong_reg(rd), loong_reg(rj)),
                        ),
                    })
                }
                8 => Some((
                    "cacop".to_string(),
                    format!("0x{rd:x}, {}, {}", loong_reg(rj), signed_hex(simm12)),
                )),
                _ => None,
            };
        }
        0b000010 => {
            // Scalar fused multiply-add; the vector forms share this major
            // opcode with a different top byte and stay unsupported.
            if word >> 24 == 0x08 {
                let fa = (word >> 15) & 0x1F;
                let mnemonic = match (word >> 20) & 0xF {
                    0x1 => "fmadd.s",
                    0x2 => "fmadd.d",
                    0x5 => "fmsub.s",
                    0x6 => "fmsub.d",
                    0x9 => "fnmadd.s",
                    0xA => "fnmadd.d",
                    0xD => "fnmsub.s",
                    0xE => "fnmsub.d",
                    _ => return None,
                };
                return Some((
                    mnemonic.to_string(),
                    format!(
                        "{}, {}, {}, {}",
                        loong_freg(rd),
                        loong_freg(rj),
                        loong_freg(rk),
                        loong_freg(fa)
                    ),
                ));
            }
        }
        0b000011 => {
            if word >> 24 == 0x0C {
                let suffix = match (word >> 20) & 0xF {
                    0x1 => "s",
                    0x2 => "d",
                    _ => "",
                };
                if !suffix.is_empty() && rd < 8 {
                    let cond = (word >> 15) & 0x1F;
                    const NAMES: [&str; 13] = [
                        "af", "lt", "eq", "le", "un", "ult", "ueq", "ule", "ne", "", "or", "",
                        "une",
                    ];
                    if let Some(name) = NAMES
                        .get((cond >> 1) as usize)
                        .filter(|name| !name.is_empty())
                    {
                        let kind = if cond & 1 == 0 { "c" } else { "s" };
                        return Some((
                            format!("fcmp.{kind}{name}.{suffix}"),
                            format!("{}, {}, {}", loong_fcc(rd), loong_freg(rj), loong_freg(rk)),
                        ));
                    }
                }
            } else if word >> 24 == 0x0D && (word >> 18) & 0x3F == 0 {
                return Some((
                    "fsel".to_string(),
                    format!(
                        "{}, {}, {}, {}",
                        loong_freg(rd),
                        loong_freg(rj),
                        loong_freg(rk),
                        loong_fcc((word >> 15) & 0x7)
                    ),
                ));
            }
        }
        0b001010 => {
            // Loads and stores with a 12-bit immediate.
            let sub = (word >> 22) & 0xF;
            let names = [
                "ld.b", "ld.h", "ld.w", "ld.d", "st.b", "st.h", "st.w", "st.d", "ld.bu", "ld.hu",
                "ld.wu", "preld", "fld.s", "fst.s", "fld.d", "fst.d",
            ];
            let mnemonic = names[sub as usize];
            if sub == 11 {
                return Some((
                    mnemonic.to_string(),
                    format!("0x{rd:x}, {}, {}", loong_reg(rj), signed_hex(simm12)),
                ));
            }
            let dest = if sub >= 12 {
                format!("$f{rd}")
            } else {
                loong_reg(rd).to_string()
            };
            return Some((
                mnemonic.to_string(),
                format!("{dest}, {}, {}", loong_reg(rj), signed_hex(simm12)),
            ));
        }
        0b010000 => {
            return Some((
                "beqz".to_string(),
                format!("{}, {}", loong_reg(rj), target16()),
            ));
        }
        0b010001 => {
            return Some((
                "bnez".to_string(),
                format!("{}, {}", loong_reg(rj), target16()),
            ));
        }
        0b010010 => {
            // BCEQZ/BCNEZ carry a 21-bit offset split around the FCC field;
            // bit 9 set is the privileged jiscr0/jiscr1 space.
            if (word >> 9) & 1 == 0 {
                let raw = (u64::from(rd) << 16) | u64::from((word >> 10) & 0xFFFF);
                let off = sign_extend(raw, 21) << 2;
                let target = format!("0x{:x}", address.wrapping_add(off as u64));
                let mnemonic = if (word >> 8) & 1 != 0 {
                    "bcnez"
                } else {
                    "bceqz"
                };
                return Some((
                    mnemonic.to_string(),
                    format!("{}, {target}", loong_fcc((word >> 5) & 0x7)),
                ));
            }
        }
        0b010011 => {
            if rd == 0 && off16 == 0 {
                if rj == 1 {
                    return Some(("ret".to_string(), String::new()));
                }
                return Some(("jr".to_string(), loong_reg(rj).to_string()));
            }
            return Some((
                "jirl".to_string(),
                format!(
                    "{}, {}, {}",
                    loong_reg(rd),
                    loong_reg(rj),
                    signed_hex(off16)
                ),
            ));
        }
        0b010100 | 0b010101 => {
            let off = sign_extend(u64::from(word & 0x3FF_FFFF), 26) << 2;
            let target = format!("0x{:x}", address.wrapping_add(off as u64));
            let mnemonic = if word >> 26 == 0b010100 { "b" } else { "bl" };
            return Some((mnemonic.to_string(), target));
        }
        0b010110..=0b011011 => {
            let names = ["beq", "bne", "blt", "bge", "bltu", "bgeu"];
            let mnemonic = names[(word >> 26) as usize - 0b010110];
            return Some((
                mnemonic.to_string(),
                format!("{}, {}, {}", loong_reg(rj), loong_reg(rd), target16()),
            ));
        }
        _ => {}
    }

    if (0x20..=0x27).contains(&(word >> 24)) {
        // ll/sc and ldptr/stptr, 14-bit scaled immediate.
        let names = [
            "ll.w", "sc.w", "ll.d", "sc.d", "ldptr.w", "stptr.w", "ldptr.d", "stptr.d",
        ];
        let off = sign_extend(u64::from((word >> 10) & 0x3FFF), 14) << 2;
        return Some((
            names[(word >> 24) as usize - 0x20].to_string(),
            format!("{}, {}, {}", loong_reg(rd), loong_reg(rj), signed_hex(off)),
        ));
    }

    if word >> 26 == 0b001110 {
        // Indexed loads and stores, plus the dbar/ibar barriers.
        let idx = (word >> 18) & 0xFF;
        if idx == 0x1C && ((word >> 15) & 0x7) == 4 {
            return Some(("dbar".to_string(), format!("0x{:x}", word & 0x7FFF)));
        }
        if idx == 0x1C && ((word >> 15) & 0x7) == 5 {
            return Some(("ibar".to_string(), format!("0x{:x}", word & 0x7FFF)));
        }
        let names = [
            "ldx.b", "ldx.h", "ldx.w", "ldx.d", "stx.b", "stx.h", "stx.w", "stx.d", "ldx.bu",
            "ldx.hu", "ldx.wu", "preldx", "fldx.s", "fldx.d", "fstx.s", "fstx.d",
        ];
        if idx as usize >= names.len() {
            return None;
        }
        if idx == 11 {
            return Some((
                "preldx".to_string(),
                format!("0x{rd:x}, {}, {}", loong_reg(rj), loong_reg(rk)),
            ));
        }
        if idx >= 12 {
            return Some((
                names[idx as usize].to_string(),
                format!("{}, {}, {}", loong_freg(rd), loong_reg(rj), loong_reg(rk)),
            ));
        }
        return reg3(names[idx as usize]);
    }

    if word >> 24 == 0x01 {
        return decode_loongarch_fp(word, rd, rj, rk);
    }

    // 12-bit immediate ALU group, opcode in bits 31..22.
    let major10 = (word >> 22) & 0x3FF;
    if (0x08..=0x0F).contains(&major10) {
        let names = [
            "slti", "sltui", "addi.w", "addi.d", "lu52i.d", "andi", "ori", "xori",
        ];
        let idx = (major10 - 0x08) as usize;
        let imm = if idx <= 4 {
            signed_hex(simm12)
        } else {
            format!("0x{imm12:x}")
        };
        return Some((
            names[idx].to_string(),
            format!("{}, {}, {}", loong_reg(rd), loong_reg(rj), imm),
        ));
    }

    if word >> 26 != 0 {
        return None;
    }

    // Shift-by-immediate, 64-bit form first (it overlaps the .w mask space
    // in the ui5 field).
    let shift_d = match word & 0xFFFF_0000 {
        0x0041_0000 => Some("slli.d"),
        0x0045_0000 => Some("srli.d"),
        0x0049_0000 => Some("srai.d"),
        0x004D_0000 => Some("rotri.d"),
        _ => None,
    };
    if let Some(mnemonic) = shift_d {
        let amount = (word >> 10) & 0x3F;
        return Some((
            mnemonic.to_string(),
            format!("{}, {}, {}", loong_reg(rd), loong_reg(rj), amount),
        ));
    }
    let shift_w = match word & 0xFFFF_8000 {
        0x0040_8000 => Some("slli.w"),
        0x0044_8000 => Some("srli.w"),
        0x0048_8000 => Some("srai.w"),
        0x004C_8000 => Some("rotri.w"),
        _ => None,
    };
    if let Some(mnemonic) = shift_w {
        let amount = (word >> 10) & 0x1F;
        return Some((
            mnemonic.to_string(),
            format!("{}, {}, {}", loong_reg(rd), loong_reg(rj), amount),
        ));
    }

    // Bit-string operations.
    if (word & 0xFFE0_8000) == 0x0060_0000 || (word & 0xFFE0_8000) == 0x0060_8000 {
        let mnemonic = if (word & 0xFFE0_8000) == 0x0060_0000 {
            "bstrins.w"
        } else {
            "bstrpick.w"
        };
        return Some((
            mnemonic.to_string(),
            format!(
                "{}, {}, 0x{:x}, 0x{:x}",
                loong_reg(rd),
                loong_reg(rj),
                (word >> 16) & 0x1F,
                (word >> 10) & 0x1F
            ),
        ));
    }
    if (word & 0xFFC0_0000) == 0x0080_0000 || (word & 0xFFC0_0000) == 0x00C0_0000 {
        let mnemonic = if (word & 0xFFC0_0000) == 0x0080_0000 {
            "bstrins.d"
        } else {
            "bstrpick.d"
        };
        return Some((
            mnemonic.to_string(),
            format!(
                "{}, {}, 0x{:x}, 0x{:x}",
                loong_reg(rd),
                loong_reg(rj),
                (word >> 16) & 0x3F,
                (word >> 10) & 0x3F
            ),
        ));
    }

    // Alsl and bytepick carry a small shift in bits 16..15 (17..15 for .d).
    let alsl = match word & 0xFFFE_0000 {
        0x0004_0000 => Some(("alsl.w", ((word >> 15) & 0x3) + 1)),
        0x0006_0000 => Some(("alsl.wu", ((word >> 15) & 0x3) + 1)),
        0x0008_0000 => Some(("bytepick.w", (word >> 15) & 0x3)),
        0x002C_0000 => Some(("alsl.d", ((word >> 15) & 0x3) + 1)),
        _ => None,
    };
    if let Some((mnemonic, amount)) = alsl {
        return Some((
            mnemonic.to_string(),
            format!(
                "{}, {}, {}, 0x{amount:x}",
                loong_reg(rd),
                loong_reg(rj),
                loong_reg(rk)
            ),
        ));
    }
    if word & 0xFFFC_0000 == 0x000C_0000 {
        return Some((
            "bytepick.d".to_string(),
            format!(
                "{}, {}, {}, 0x{:x}",
                loong_reg(rd),
                loong_reg(rj),
                loong_reg(rk),
                (word >> 15) & 0x7
            ),
        ));
    }

    // One-source register operations, bits 15..10.
    let unary = match word & 0xFFFF_FC00 {
        0x0000_1000 => Some("clo.w"),
        0x0000_1400 => Some("clz.w"),
        0x0000_1800 => Some("cto.w"),
        0x0000_1C00 => Some("ctz.w"),
        0x0000_2000 => Some("clo.d"),
        0x0000_2400 => Some("clz.d"),
        0x0000_2800 => Some("cto.d"),
        0x0000_2C00 => Some("ctz.d"),
        0x0000_3000 => Some("revb.2h"),
        0x0000_3400 => Some("revb.4h"),
        0x0000_3800 => Some("revb.2w"),
        0x0000_3C00 => Some("revb.d"),
        0x0000_4000 => Some("revh.2w"),
        0x0000_4400 => Some("revh.d"),
        0x0000_4800 => Some("bitrev.4b"),
        0x0000_4C00 => Some("bitrev.8b"),
        0x0000_5000 => Some("bitrev.w"),
        0x0000_5400 => Some("bitrev.d"),
        0x0000_5800 => Some("ext.w.h"),
        0x0000_5C00 => Some("ext.w.b"),
        0x0000_6000 => Some("rdtimel.w"),
        0x0000_6400 => Some("rdtimeh.w"),
        0x0000_6800 => Some("rdtime.d"),
        0x0000_6C00 => Some("cpucfg"),
        _ => None,
    };
    if let Some(mnemonic) = unary {
        return Some((
            mnemonic.to_string(),
            format!("{}, {}", loong_reg(rd), loong_reg(rj)),
        ));
    }

    // Register-register ALU, opcode in bits 25..15.
    match (word >> 15) & 0x7FF {
        0x20 => reg3("add.w"),
        0x21 => reg3("add.d"),
        0x22 => reg3("sub.w"),
        0x23 => reg3("sub.d"),
        0x24 => reg3("slt"),
        0x25 => reg3("sltu"),
        0x26 => reg3("maskeqz"),
        0x27 => reg3("masknez"),
        0x28 => reg3("nor"),
        0x29 => reg3("and"),
        0x2A => {
            if rk == 0 {
                Some((
                    "move".to_string(),
                    format!("{}, {}", loong_reg(rd), loong_reg(rj)),
                ))
            } else {
                reg3("or")
            }
        }
        0x2B => reg3("xor"),
        0x2C => reg3("orn"),
        0x2D => reg3("andn"),
        0x2E => reg3("sll.w"),
        0x2F => reg3("srl.w"),
        0x30 => reg3("sra.w"),
        0x31 => reg3("sll.d"),
        0x32 => reg3("srl.d"),
        0x33 => reg3("sra.d"),
        0x36 => reg3("rotr.w"),
        0x37 => reg3("rotr.d"),
        0x38 => reg3("mul.w"),
        0x39 => reg3("mulh.w"),
        0x3A => reg3("mulh.wu"),
        0x3B => reg3("mul.d"),
        0x3C => reg3("mulh.d"),
        0x3D => reg3("mulh.du"),
        0x3E => reg3("mulw.d.w"),
        0x3F => reg3("mulw.d.wu"),
        0x40 => reg3("div.w"),
        0x41 => reg3("mod.w"),
        0x42 => reg3("div.wu"),
        0x43 => reg3("mod.wu"),
        0x44 => reg3("div.d"),
        0x45 => reg3("mod.d"),
        0x46 => reg3("div.du"),
        0x47 => reg3("mod.du"),
        0x48..=0x4F => {
            const CRC: [&str; 8] = [
                "crc.w.b.w",
                "crc.w.h.w",
                "crc.w.w.w",
                "crc.w.d.w",
                "crcc.w.b.w",
                "crcc.w.h.w",
                "crcc.w.w.w",
                "crcc.w.d.w",
            ];
            reg3(CRC[((word >> 15) & 0x7FF) as usize - 0x48])
        }
        0x54 => Some(("break".to_string(), format!("0x{:x}", word & 0x7FFF))),
        0x55 => Some(("dbcl".to_string(), format!("0x{:x}", word & 0x7FFF))),
        0x56 => Some(("syscall".to_string(), format!("0x{:x}", word & 0x7FFF))),
        _ => None,
    }
}

/// Scalar floating-point arithmetic, conversions and moves: top byte
/// `00000001`, opcode in bits 23..15, sub-opcode in bits 14..10 for the
/// two-register forms. FFINT/FTINT operands are floating-point registers
/// holding integers, as objdump prints them.
fn decode_loongarch_fp(word: u32, rd: u32, rj: u32, rk: u32) -> Option<(String, String)> {
    let sub = (word >> 15) & 0x1FF;
    let binary = match sub {
        0x01 => "fadd.s",
        0x02 => "fadd.d",
        0x05 => "fsub.s",
        0x06 => "fsub.d",
        0x09 => "fmul.s",
        0x0A => "fmul.d",
        0x0D => "fdiv.s",
        0x0E => "fdiv.d",
        0x11 => "fmax.s",
        0x12 => "fmax.d",
        0x15 => "fmin.s",
        0x16 => "fmin.d",
        0x19 => "fmaxa.s",
        0x1A => "fmaxa.d",
        0x1D => "fmina.s",
        0x1E => "fmina.d",
        0x21 => "fscaleb.s",
        0x22 => "fscaleb.d",
        0x25 => "fcopysign.s",
        0x26 => "fcopysign.d",
        0x2A => "fcvt.d.ld",
        _ => "",
    };
    if !binary.is_empty() {
        return Some((
            binary.to_string(),
            format!("{}, {}, {}", loong_freg(rd), loong_freg(rj), loong_freg(rk)),
        ));
    }
    // Operand kinds for the two-register forms:
    // 0: $fd, $fj   1: $fd, gr   2: gr, $fj   3: $fcc, $fj
    // 4: $fd, $fcc  5: $fcc, gr  6: gr, $fcc
    let (mnemonic, kind) = match (sub, rk) {
        (0x28, 0x01) => ("fabs.s", 0),
        (0x28, 0x02) => ("fabs.d", 0),
        (0x28, 0x05) => ("fneg.s", 0),
        (0x28, 0x06) => ("fneg.d", 0),
        (0x28, 0x09) => ("flogb.s", 0),
        (0x28, 0x0A) => ("flogb.d", 0),
        (0x28, 0x0D) => ("fclass.s", 0),
        (0x28, 0x0E) => ("fclass.d", 0),
        (0x28, 0x11) => ("fsqrt.s", 0),
        (0x28, 0x12) => ("fsqrt.d", 0),
        (0x28, 0x15) => ("frecip.s", 0),
        (0x28, 0x16) => ("frecip.d", 0),
        (0x28, 0x19) => ("frsqrt.s", 0),
        (0x28, 0x1A) => ("frsqrt.d", 0),
        (0x28, 0x1D) => ("frecipe.s", 0),
        (0x28, 0x1E) => ("frecipe.d", 0),
        (0x29, 0x01) => ("frsqrte.s", 0),
        (0x29, 0x02) => ("frsqrte.d", 0),
        (0x29, 0x05) => ("fmov.s", 0),
        (0x29, 0x06) => ("fmov.d", 0),
        (0x29, 0x09) => ("movgr2fr.w", 1),
        (0x29, 0x0A) => ("movgr2fr.d", 1),
        (0x29, 0x0B) => ("movgr2frh.w", 1),
        (0x29, 0x0D) => ("movfr2gr.s", 2),
        (0x29, 0x0E) => ("movfr2gr.d", 2),
        (0x29, 0x0F) => ("movfrh2gr.s", 2),
        (0x29, 0x14) => ("movfr2cf", 3),
        (0x29, 0x15) => ("movcf2fr", 4),
        (0x29, 0x16) => ("movgr2cf", 5),
        (0x29, 0x17) => ("movcf2gr", 6),
        (0x29, 0x18) => ("fcvt.ld.d", 0),
        (0x29, 0x19) => ("fcvt.ud.d", 0),
        (0x32, 0x06) => ("fcvt.s.d", 0),
        (0x32, 0x09) => ("fcvt.d.s", 0),
        (0x34, 0x01) => ("ftintrm.w.s", 0),
        (0x34, 0x02) => ("ftintrm.w.d", 0),
        (0x34, 0x09) => ("ftintrm.l.s", 0),
        (0x34, 0x0A) => ("ftintrm.l.d", 0),
        (0x34, 0x11) => ("ftintrp.w.s", 0),
        (0x34, 0x12) => ("ftintrp.w.d", 0),
        (0x34, 0x19) => ("ftintrp.l.s", 0),
        (0x34, 0x1A) => ("ftintrp.l.d", 0),
        (0x35, 0x01) => ("ftintrz.w.s", 0),
        (0x35, 0x02) => ("ftintrz.w.d", 0),
        (0x35, 0x09) => ("ftintrz.l.s", 0),
        (0x35, 0x0A) => ("ftintrz.l.d", 0),
        (0x35, 0x11) => ("ftintrne.w.s", 0),
        (0x35, 0x12) => ("ftintrne.w.d", 0),
        (0x35, 0x19) => ("ftintrne.l.s", 0),
        (0x35, 0x1A) => ("ftintrne.l.d", 0),
        (0x36, 0x01) => ("ftint.w.s", 0),
        (0x36, 0x02) => ("ftint.w.d", 0),
        (0x36, 0x09) => ("ftint.l.s", 0),
        (0x36, 0x0A) => ("ftint.l.d", 0),
        (0x3A, 0x04) => ("ffint.s.w", 0),
        (0x3A, 0x06) => ("ffint.s.l", 0),
        (0x3A, 0x08) => ("ffint.d.w", 0),
        (0x3A, 0x0A) => ("ffint.d.l", 0),
        (0x3C, 0x11) => ("frint.s", 0),
        (0x3C, 0x12) => ("frint.d", 0),
        _ => return None,
    };
    let operands = match kind {
        1 => format!("{}, {}", loong_freg(rd), loong_reg(rj)),
        2 => format!("{}, {}", loong_reg(rd), loong_freg(rj)),
        3 if rd < 8 => format!("{}, {}", loong_fcc(rd), loong_freg(rj)),
        4 if rj < 8 => format!("{}, {}", loong_freg(rd), loong_fcc(rj)),
        5 if rd < 8 => format!("{}, {}", loong_fcc(rd), loong_reg(rj)),
        6 if rj < 8 => format!("{}, {}", loong_reg(rd), loong_fcc(rj)),
        0 => format!("{}, {}", loong_freg(rd), loong_freg(rj)),
        _ => return None,
    };
    Some((mnemonic.to_string(), operands))
}

// ---------------------------------------------------------------------------
// Andes NDS32
// ---------------------------------------------------------------------------
//
// NDS32 instruction storage follows the file's byte order: bit 31 of a
// 32-bit word (bit 15 of a 16-bit halfword) selects the length.

fn nds32_reg(index: u32) -> String {
    match index & 0x1F {
        28 => "$fp".to_string(),
        29 => "$gp".to_string(),
        30 => "$lp".to_string(),
        31 => "$sp".to_string(),
        other => format!("$r{other}"),
    }
}

fn nds32_mem(base: u32, offset: i64) -> String {
    if offset == 0 {
        format!("[{}]", nds32_reg(base))
    } else if offset > 0 {
        format!("[{}+0x{:x}]", nds32_reg(base), offset)
    } else {
        format!("[{}-0x{:x}]", nds32_reg(base), offset.unsigned_abs())
    }
}

/// Andes NDS32 decoder (16-bit compressed and 32-bit baseline core) for
/// one instruction storage byte order.
#[derive(Clone, Copy, Debug)]
pub struct Nds32Decoder {
    endian: Endian,
}

impl Nds32Decoder {
    pub const fn new(endian: Endian) -> Self {
        Self { endian }
    }

    pub const fn endian(self) -> Endian {
        self.endian
    }
}

static NDS32_DECODER: Nds32Decoder = Nds32Decoder::new(Endian::Big);
static NDS32_LITTLE_ENDIAN_DECODER: Nds32Decoder = Nds32Decoder::new(Endian::Little);

impl Decoder for Nds32Decoder {
    fn arch(&self) -> Arch {
        match self.endian {
            Endian::Big => Arch::Nds32,
            Endian::Little => Arch::Nds32LittleEndian,
        }
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        let Some(half) = read_u16_endian(bytes, 0, self.endian).map(u32::from) else {
            return Ok(None);
        };
        if half & 0x8000 != 0 {
            return Ok(decode_nds32_16(half, address).map(|(mnemonic, operands)| {
                Instruction::new(address, &bytes[..2], mnemonic, operands)
            }));
        }
        let Some(word) = read_u32_endian(bytes, 0, self.endian) else {
            return Ok(None);
        };
        Ok(decode_nds32_32(word, address)
            .map(|(mnemonic, operands)| Instruction::new(address, &bytes[..4], mnemonic, operands)))
    }
}

fn nds32_reg3(index: u32) -> String {
    nds32_reg(index & 0x7)
}

fn nds32_reg4(index: u32) -> String {
    const MAP: [u32; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 17, 18, 19];
    nds32_reg(MAP[index as usize & 0xF])
}

fn decode_nds32_32(word: u32, address: u64) -> Option<(String, String)> {
    let op6 = (word >> 25) & 0x3F;
    let rt = (word >> 20) & 0x1F;
    let ra = (word >> 15) & 0x1F;
    let rb = (word >> 10) & 0x1F;
    let rd = (word >> 5) & 0x1F;
    let sub5 = word & 0x1F;
    let imm15 = u64::from(word & 0x7FFF);
    let simm15 = sign_extend(imm15, 15);
    let branch = |raw: u64, bits: u32, shift: u32| -> String {
        let offset = sign_extend(raw, bits) << shift;
        format!("0x{:x}", address.wrapping_add(offset as u64))
    };
    let three = |mnemonic: &str| {
        Some((
            mnemonic.to_string(),
            format!("{}, {}, {}", nds32_reg(rt), nds32_reg(ra), nds32_reg(rb)),
        ))
    };

    // Immediate loads and stores, scaled by access size.
    if op6 <= 0x0F {
        let names = [
            "lbi", "lhi", "lwi", "ldi", "lbi.bi", "lhi.bi", "lwi.bi", "ldi.bi", "sbi", "shi",
            "swi", "sdi", "sbi.bi", "shi.bi", "swi.bi", "sdi.bi",
        ];
        let scale = [0u32, 1, 2, 3][(op6 & 0x3) as usize];
        let offset = simm15 << scale;
        let mnemonic = names[op6 as usize];
        let operands = if op6 & 0x4 != 0 {
            if offset == 0 {
                format!("{}, [{}]", nds32_reg(rt), nds32_reg(ra))
            } else {
                format!(
                    "{}, [{}], {}",
                    nds32_reg(rt),
                    nds32_reg(ra),
                    signed_hex(offset)
                )
            }
        } else {
            format!("{}, {}", nds32_reg(rt), nds32_mem(ra, offset))
        };
        return Some((mnemonic.to_string(), operands));
    }
    if (0x10..=0x16).contains(&op6) && op6 != 0x13 {
        // Signed-byte/halfword immediate forms (op6 0x13 is dprefi).
        let names = ["lbsi", "lhsi", "lwsi", "", "lbsi.bi", "lhsi.bi", "lwsi.bi"];
        let idx = (op6 - 0x10) as usize;
        let scale = [0u32, 1, 2, 0, 0, 1, 2][idx];
        let offset = simm15 << scale;
        let operands = if op6 >= 0x14 {
            if offset == 0 {
                format!("{}, [{}]", nds32_reg(rt), nds32_reg(ra))
            } else {
                format!(
                    "{}, [{}], {}",
                    nds32_reg(rt),
                    nds32_reg(ra),
                    signed_hex(offset)
                )
            }
        } else {
            format!("{}, {}", nds32_reg(rt), nds32_mem(ra, offset))
        };
        return Some((names[idx].to_string(), operands));
    }

    match op6 {
        0x1C => {
            // Register-indirect load/store (MEM segment).
            let sv = (word >> 8) & 0x3;
            let index = if sv == 0 {
                nds32_reg(rb)
            } else {
                format!("({}<<{})", nds32_reg(rb), sv)
            };
            let names: [(u32, &str, bool); 28] = [
                (0x00, "lb", false),
                (0x01, "lh", false),
                (0x02, "lw", false),
                (0x03, "ld", false),
                (0x04, "lb.bi", true),
                (0x05, "lh.bi", true),
                (0x06, "lw.bi", true),
                (0x07, "ld.bi", true),
                (0x08, "sb", false),
                (0x09, "sh", false),
                (0x0A, "sw", false),
                (0x0B, "sd", false),
                (0x0C, "sb.bi", true),
                (0x0D, "sh.bi", true),
                (0x0E, "sw.bi", true),
                (0x0F, "sd.bi", true),
                (0x10, "lbs", false),
                (0x11, "lhs", false),
                (0x13, "dpref", false),
                (0x14, "lbs.bi", true),
                (0x15, "lhs.bi", true),
                (0x18, "llw", false),
                (0x19, "scw", false),
                (0x20, "lbup", false),
                (0x22, "lwup", false),
                (0x28, "sbup", false),
                (0x2A, "swup", false),
                (0xFF, "", false),
            ];
            let sub = word & 0x3F;
            let (_, mnemonic, post) = names.iter().find(|&&(code, _, _)| code == sub)?;
            if *post {
                Some((
                    mnemonic.to_string(),
                    format!("{}, [{}], {}", nds32_reg(rt), nds32_reg(ra), index),
                ))
            } else {
                Some((
                    mnemonic.to_string(),
                    format!("{}, [{}+{}]", nds32_reg(rt), nds32_reg(ra), index),
                ))
            }
        }
        0x1D => {
            // Load/store multiple word.
            let modes = ["bi", "bim", "bd", "bdm", "ai", "aim", "ad", "adm"];
            let store = word & (1 << 5) != 0;
            let kind = word & 0x3;
            if kind == 3 {
                return None;
            }
            let base = if store { "smw" } else { "lmw" };
            let mnemonic = format!("{}.{}", base, modes[((word >> 2) & 0x7) as usize]);
            let enb = (word >> 6) & 0xF;
            let mut operands = format!("{}, [{}], {}", nds32_reg(rt), nds32_reg(ra), nds32_reg(rb));
            if enb != 0 {
                operands.push_str(&format!(", 0x{enb:x}"));
            }
            Some((mnemonic, operands))
        }
        0x22 => Some((
            "movi".to_string(),
            format!(
                "{}, {}",
                nds32_reg(rt),
                signed_hex(sign_extend(u64::from(word & 0xF_FFFF), 20))
            ),
        )),
        0x23 => Some((
            "sethi".to_string(),
            format!("{}, 0x{:x}", nds32_reg(rt), word & 0xF_FFFF),
        )),
        0x24 => {
            let target = branch(u64::from(word & 0xFF_FFFF), 24, 1);
            if word & (1 << 24) != 0 {
                Some(("jal".to_string(), target))
            } else {
                Some(("j".to_string(), target))
            }
        }
        0x25 => {
            // Jump register segment.
            if ra != 0 || ((word >> 8) & 0x3) != 0 {
                return None;
            }
            let hint = rd & 0x7;
            match sub5 {
                0 if hint == 0 => {
                    if rt != 0 {
                        return None;
                    }
                    Some(("jr".to_string(), nds32_reg(rb)))
                }
                0 if hint == 1 => {
                    if rt != 0 {
                        return None;
                    }
                    if rb == 30 {
                        Some(("ret".to_string(), String::new()))
                    } else {
                        Some(("ret".to_string(), nds32_reg(rb)))
                    }
                }
                1 if hint == 0 => {
                    if rt == 30 {
                        Some(("jral".to_string(), nds32_reg(rb)))
                    } else if rt == 0 {
                        None
                    } else {
                        Some((
                            "jral".to_string(),
                            format!("{}, {}", nds32_reg(rt), nds32_reg(rb)),
                        ))
                    }
                }
                2 if hint == 0 && rt == 0 => Some(("jrnez".to_string(), nds32_reg(rb))),
                3 if hint == 0 => {
                    if rt == 30 {
                        Some(("jralnez".to_string(), nds32_reg(rb)))
                    } else if rt == 0 {
                        None
                    } else {
                        Some((
                            "jralnez".to_string(),
                            format!("{}, {}", nds32_reg(rt), nds32_reg(rb)),
                        ))
                    }
                }
                _ => None,
            }
        }
        0x26 => {
            let target = branch(u64::from(word & 0x3FFF), 14, 1);
            let mnemonic = if word & (1 << 14) != 0 { "bne" } else { "beq" };
            Some((
                mnemonic.to_string(),
                format!("{}, {}, {}", nds32_reg(rt), nds32_reg(ra), target),
            ))
        }
        0x27 => {
            let sub = (word >> 16) & 0xF;
            let mnemonic = match sub {
                2 => "beqz",
                3 => "bnez",
                4 => "bgez",
                5 => "bltz",
                6 => "bgtz",
                7 => "blez",
                0xC => "bgezal",
                0xD => "bltzal",
                _ => return None,
            };
            Some((
                mnemonic.to_string(),
                format!(
                    "{}, {}",
                    nds32_reg(rt),
                    branch(u64::from(word & 0xFFFF), 16, 1)
                ),
            ))
        }
        0x28 => Some((
            "addi".to_string(),
            format!(
                "{}, {}, {}",
                nds32_reg(rt),
                nds32_reg(ra),
                signed_hex(simm15)
            ),
        )),
        0x29 => {
            if simm15 == 0 {
                Some((
                    "neg".to_string(),
                    format!("{}, {}", nds32_reg(rt), nds32_reg(ra)),
                ))
            } else {
                Some((
                    "subri".to_string(),
                    format!(
                        "{}, {}, {}",
                        nds32_reg(rt),
                        nds32_reg(ra),
                        signed_hex(simm15)
                    ),
                ))
            }
        }
        0x2A => {
            if imm15 == 0xFF {
                Some((
                    "zeb".to_string(),
                    format!("{}, {}", nds32_reg(rt), nds32_reg(ra)),
                ))
            } else {
                Some((
                    "andi".to_string(),
                    format!("{}, {}, 0x{:x}", nds32_reg(rt), nds32_reg(ra), imm15),
                ))
            }
        }
        0x2B => Some((
            "xori".to_string(),
            format!("{}, {}, 0x{:x}", nds32_reg(rt), nds32_reg(ra), imm15),
        )),
        0x2C => Some((
            "ori".to_string(),
            format!("{}, {}, 0x{:x}", nds32_reg(rt), nds32_reg(ra), imm15),
        )),
        0x2D => {
            let mnemonic = if word & (1 << 19) != 0 {
                "bnec"
            } else {
                "beqc"
            };
            Some((
                mnemonic.to_string(),
                format!(
                    "{}, 0x{:x}, {}",
                    nds32_reg(rt),
                    (word >> 8) & 0x7FF,
                    branch(u64::from(word & 0xFF), 8, 1)
                ),
            ))
        }
        0x2E => Some((
            "slti".to_string(),
            format!(
                "{}, {}, {}",
                nds32_reg(rt),
                nds32_reg(ra),
                signed_hex(simm15)
            ),
        )),
        0x2F => Some((
            "sltsi".to_string(),
            format!(
                "{}, {}, {}",
                nds32_reg(rt),
                nds32_reg(ra),
                signed_hex(simm15)
            ),
        )),
        0x33 => Some((
            "bitci".to_string(),
            format!("{}, {}, 0x{:x}", nds32_reg(rt), nds32_reg(ra), imm15),
        )),
        0x38 => {
            if rd != 0 {
                return None;
            }
            match sub5 {
                0 => three("pbsad"),
                1 => three("pbsada"),
                _ => None,
            }
        }
        0x20 => decode_nds32_alu1(word, rt, ra, rb, rd, sub5),
        0x21 => decode_nds32_alu2(word, rt, ra, rb),
        0x32 => decode_nds32_misc(word, rt, ra, sub5),
        _ => None,
    }
}

fn decode_nds32_alu1(
    word: u32,
    rt: u32,
    ra: u32,
    rb: u32,
    rd: u32,
    sub: u32,
) -> Option<(String, String)> {
    let operands2 = || format!("{}, {}", nds32_reg(rt), nds32_reg(ra));
    let operands3 = || format!("{}, {}, {}", nds32_reg(rt), nds32_reg(ra), nds32_reg(rb));
    if word == 0x4000_0009 {
        return Some(("nop".to_string(), String::new()));
    }
    match sub {
        0x00..=0x07 => {
            let names = ["add", "sub", "and", "xor", "or", "nor", "slt", "slts"];
            if rd != 0 {
                // Shifted-register fused forms (add_slli and friends).
                if sub == 5 || sub >= 6 {
                    return None;
                }
                return Some((
                    format!("{}_slli", names[sub as usize]),
                    format!("{}, {}", operands3(), rd),
                ));
            }
            Some((names[sub as usize].to_string(), operands3()))
        }
        0x08..=0x0B => {
            let names = ["slli", "srli", "srai", "rotri"];
            if rb != 0 {
                return None;
            }
            Some((
                names[(sub - 0x08) as usize].to_string(),
                format!("{}, {}, {}", nds32_reg(rt), nds32_reg(ra), rd),
            ))
        }
        0x0C..=0x0F => {
            let names = ["sll", "srl", "sra", "rotr"];
            if rd != 0 {
                return None;
            }
            Some((names[(sub - 0x0C) as usize].to_string(), operands3()))
        }
        0x10 => (rb == 0 && rd == 0).then(|| ("seb".to_string(), operands2())),
        0x11 => (rb == 0 && rd == 0).then(|| ("seh".to_string(), operands2())),
        0x12 => (rd == 0).then(|| ("bitc".to_string(), operands3())),
        0x13 => (rb == 0 && rd == 0).then(|| ("zeh".to_string(), operands2())),
        0x14 => (rb == 0 && rd == 0).then(|| ("wsbh".to_string(), operands2())),
        0x16 | 0x17 => Some((
            if sub == 0x16 { "divsr" } else { "divr" }.to_string(),
            format!(
                "{}, {}, {}, {}",
                nds32_reg(rt),
                nds32_reg(rd),
                nds32_reg(ra),
                nds32_reg(rb)
            ),
        )),
        0x18 => Some(("sva".to_string(), operands3())),
        0x19 => Some(("svs".to_string(), operands3())),
        0x1A => Some(("cmovz".to_string(), operands3())),
        0x1B => Some(("cmovn".to_string(), operands3())),
        0x1C..=0x1F => {
            let names = ["add_srli", "sub_srli", "and_srli", "xor_srli"];
            Some((
                names[(sub - 0x1C) as usize].to_string(),
                format!("{}, {}", operands3(), rd),
            ))
        }
        _ => None,
    }
}

fn decode_nds32_alu2(word: u32, rt: u32, ra: u32, rb: u32) -> Option<(String, String)> {
    let sub10 = word & 0x3FF;
    let group = (sub10 >> 6) & 0xF;
    let sub = sub10 & 0x3F;
    let three = |mnemonic: &str| {
        Some((
            mnemonic.to_string(),
            format!("{}, {}, {}", nds32_reg(rt), nds32_reg(ra), nds32_reg(rb)),
        ))
    };
    let two = |mnemonic: &str| {
        Some((
            mnemonic.to_string(),
            format!("{}, {}", nds32_reg(rt), nds32_reg(ra)),
        ))
    };
    let imm5 = |mnemonic: &str| {
        Some((
            mnemonic.to_string(),
            format!("{}, {}, {}", nds32_reg(rt), nds32_reg(ra), rb),
        ))
    };
    if group == 0 {
        return match sub {
            0x00 => three("max"),
            0x01 => three("min"),
            0x02 => three("ave"),
            0x03 => two("abs"),
            0x06 => two("clo"),
            0x07 => two("clz"),
            0x08 => imm5("bset"),
            0x09 => imm5("bclr"),
            0x0A => imm5("btgl"),
            0x0B => imm5("btst"),
            0x24 => three("mul"),
            0x28 => three("mults64"),
            0x29 => three("mult64"),
            0x2A => three("madds64"),
            0x2B => three("madd64"),
            0x2C => three("msubs64"),
            0x2D => three("msub64"),
            0x2E => three("divs"),
            0x2F => three("div"),
            0x31 => three("mult32"),
            0x32 => three("madd32"),
            0x34 => three("msub32"),
            _ => None,
        };
    }
    if group == 1 {
        return match sub {
            0x28 => three("mulsr64"),
            0x29 => three("mulr64"),
            0x33 => three("maddr32"),
            0x36 => three("msubr32"),
            _ => None,
        };
    }
    None
}

fn decode_nds32_misc(word: u32, rt: u32, _ra: u32, sub: u32) -> Option<(String, String)> {
    let field = (word >> 5) & 0xF_FFFF;
    let with_field = |mnemonic: &str| {
        if field == 0 {
            (mnemonic.to_string(), String::new())
        } else {
            (mnemonic.to_string(), format!("0x{field:x}"))
        }
    };
    Some(match sub {
        0x02 => (
            "mfsr".to_string(),
            format!("{}, {}", nds32_reg(rt), (word >> 10) & 0x3FF),
        ),
        0x03 => (
            "mtsr".to_string(),
            format!("{}, {}", nds32_reg(rt), (word >> 10) & 0x3FF),
        ),
        0x04 if (word >> 5) & 0xF_FFFF == 0 => ("iret".to_string(), String::new()),
        0x05 => with_field("trap"),
        0x06 => {
            if field == 0 {
                ("teqz".to_string(), nds32_reg(rt))
            } else {
                (
                    "teqz".to_string(),
                    format!("{}, 0x{field:x}", nds32_reg(rt)),
                )
            }
        }
        0x07 => {
            if field == 0 {
                ("tnez".to_string(), nds32_reg(rt))
            } else {
                (
                    "tnez".to_string(),
                    format!("{}, 0x{field:x}", nds32_reg(rt)),
                )
            }
        }
        0x08 if field == 0 => ("dsb".to_string(), String::new()),
        0x09 if field == 0 => ("isb".to_string(), String::new()),
        0x0A => with_field("break"),
        0x0B => with_field("syscall"),
        0x0D => ("isync".to_string(), nds32_reg(rt)),
        _ => return None,
    })
}

fn decode_nds32_16(half: u32, address: u64) -> Option<(String, String)> {
    if half == 0x9200 {
        return Some(("nop".to_string(), String::new()));
    }
    let rt3 = (half >> 6) & 0x7;
    let ra3 = (half >> 3) & 0x7;
    let rb3 = half & 0x7;
    let imm3 = half & 0x7;
    let mem3 = |scale: u32| {
        let offset = u64::from(imm3) << scale;
        if offset == 0 {
            format!("[{}]", nds32_reg3(ra3))
        } else {
            format!("[{}+0x{:x}]", nds32_reg3(ra3), offset)
        }
    };
    let branch8 = |raw: u64| -> String {
        let offset = sign_extend(raw, 8) << 1;
        format!("0x{:x}", address.wrapping_add(offset as u64))
    };

    // Push/pop multiple (V3): register list is $r6..$rX plus fp/gp/lp.
    if (half >> 7) & 0xFF == 0xF8 || (half >> 7) & 0xFF == 0xF9 {
        let end_raw = (half >> 5) & 0x3;
        let end = if end_raw == 0 {
            6
        } else {
            6 + (1u32 << end_raw)
        };
        let list = if end == 6 {
            "$r6, $fp, $gp, $lp".to_string()
        } else {
            format!("$r6~$r{end}, $fp, $gp, $lp")
        };
        let mnemonic = if (half >> 7) & 0xFF == 0xF8 {
            "push25"
        } else {
            "pop25"
        };
        return Some((
            mnemonic.to_string(),
            format!("0x{:x}, {{{}}}", (half & 0x1F) << 3, list),
        ));
    }
    // Load/store with implied SP (V2) and FP.
    if (half >> 11) & 0xF == 0xE || (half >> 11) & 0xF == 0x7 {
        let base = if (half >> 11) & 0xF == 0xE { 31 } else { 28 };
        let offset = u64::from(half & 0x7F) << 2;
        let mem = if offset == 0 {
            format!("[{}]", nds32_reg(base))
        } else {
            format!("[{}+0x{:x}]", nds32_reg(base), offset)
        };
        let rt = nds32_reg3((half >> 8) & 0x7);
        let mnemonic = match ((half >> 11) & 0xF == 0xE, half & (1 << 7) != 0) {
            (true, false) => "lwi37.sp",
            (true, true) => "swi37.sp",
            (false, false) => "lwi37",
            (false, true) => "swi37",
        };
        return Some((mnemonic.to_string(), format!("{rt}, {mem}")));
    }
    if (half & 0xFC00) == 0xEC00 {
        let imm = sign_extend(u64::from(half & 0x3FF), 10);
        return Some(("addi10.sp".to_string(), signed_hex(imm)));
    }
    if (half & 0xFF00) == 0xE800 || (half & 0xFF00) == 0xE900 {
        let mnemonic = if (half & 0xFF00) == 0xE800 {
            "beqzs8"
        } else {
            "bnezs8"
        };
        return Some((mnemonic.to_string(), branch8(u64::from(half & 0xFF))));
    }
    if (half >> 5) & 0x3FF == 0x350 {
        let imm = half & 0x1F;
        if imm == 0 {
            return Some(("break16".to_string(), String::new()));
        }
        return Some(("break16".to_string(), format!("0x{imm:x}")));
    }
    // Type-5 jumps: opcode in bits 14..5.
    match (half >> 5) & 0x3FF {
        0x2E8 => return Some(("jr5".to_string(), nds32_reg(half & 0x1F))),
        0x2E9 => return Some(("jral5".to_string(), nds32_reg(half & 0x1F))),
        0x2EC => {
            if half & 0x1F == 30 {
                return Some(("ret5".to_string(), String::new()));
            }
            return Some(("ret5".to_string(), nds32_reg(half & 0x1F)));
        }
        _ => {}
    }
    // J8 has rt38 == 5 in the beqs38 space.
    if (half & 0xFF00) == 0xD500 {
        return Some(("j8".to_string(), branch8(u64::from(half & 0xFF))));
    }
    if (8..=11).contains(&((half >> 11) & 0xF)) {
        let names = ["beqz38", "bnez38", "beqs38", "bnes38"];
        let idx = ((half >> 11) & 0xF) as usize - 8;
        return Some((
            names[idx].to_string(),
            format!(
                "{}, {}",
                nds32_reg3((half >> 8) & 0x7),
                branch8(u64::from(half & 0xFF))
            ),
        ));
    }

    // mov55/movi55 carry a five-bit opcode; bit 9 belongs to rt.
    match (half >> 10) & 0x1F {
        0x00 => {
            return Some((
                "mov55".to_string(),
                format!(
                    "{}, {}",
                    nds32_reg((half >> 5) & 0x1F),
                    nds32_reg(half & 0x1F)
                ),
            ));
        }
        0x01 => {
            return Some((
                "movi55".to_string(),
                format!(
                    "{}, {}",
                    nds32_reg((half >> 5) & 0x1F),
                    signed_hex(sign_extend(u64::from(half & 0x1F), 5))
                ),
            ));
        }
        _ => {}
    }

    let op6 = (half >> 9) & 0x3F;
    let rt4 = (half >> 5) & 0xF;
    let ra5 = half & 0x1F;
    match op6 {
        0x04 => Some((
            "add45".to_string(),
            format!("{}, {}", nds32_reg4(rt4), nds32_reg(ra5)),
        )),
        0x05 => Some((
            "sub45".to_string(),
            format!("{}, {}", nds32_reg4(rt4), nds32_reg(ra5)),
        )),
        0x06 => Some((
            "addi45".to_string(),
            format!("{}, 0x{:x}", nds32_reg4(rt4), ra5),
        )),
        0x07 => Some((
            "subi45".to_string(),
            format!("{}, 0x{:x}", nds32_reg4(rt4), ra5),
        )),
        0x08 => Some((
            "srai45".to_string(),
            format!("{}, {}", nds32_reg4(rt4), ra5),
        )),
        0x09 => Some((
            "srli45".to_string(),
            format!("{}, {}", nds32_reg4(rt4), ra5),
        )),
        0x0A => Some((
            "slli333".to_string(),
            format!("{}, {}, {}", nds32_reg3(rt3), nds32_reg3(ra3), imm3),
        )),
        0x0B => {
            let names = [
                "zeb33", "zeh33", "seb33", "seh33", "xlsb33", "x11b33", "bmski33", "fexti33",
            ];
            let mnemonic = names[rb3 as usize];
            if rb3 >= 6 {
                Some((
                    mnemonic.to_string(),
                    format!("{}, {}", nds32_reg3(rt3), ra3),
                ))
            } else {
                Some((
                    mnemonic.to_string(),
                    format!("{}, {}", nds32_reg3(rt3), nds32_reg3(ra3)),
                ))
            }
        }
        0x0C => Some((
            "add333".to_string(),
            format!(
                "{}, {}, {}",
                nds32_reg3(rt3),
                nds32_reg3(ra3),
                nds32_reg3(rb3)
            ),
        )),
        0x0D => Some((
            "sub333".to_string(),
            format!(
                "{}, {}, {}",
                nds32_reg3(rt3),
                nds32_reg3(ra3),
                nds32_reg3(rb3)
            ),
        )),
        0x0E => Some((
            "addi333".to_string(),
            format!("{}, {}, 0x{:x}", nds32_reg3(rt3), nds32_reg3(ra3), imm3),
        )),
        0x0F => Some((
            "subi333".to_string(),
            format!("{}, {}, 0x{:x}", nds32_reg3(rt3), nds32_reg3(ra3), imm3),
        )),
        0x10 => Some((
            "lwi333".to_string(),
            format!("{}, {}", nds32_reg3(rt3), mem3(2)),
        )),
        0x11 => Some((
            "lwi333.bi".to_string(),
            format!(
                "{}, [{}], 0x{:x}",
                nds32_reg3(rt3),
                nds32_reg3(ra3),
                imm3 << 2
            ),
        )),
        0x12 => Some((
            "lhi333".to_string(),
            format!("{}, {}", nds32_reg3(rt3), mem3(1)),
        )),
        0x13 => Some((
            "lbi333".to_string(),
            format!("{}, {}", nds32_reg3(rt3), mem3(0)),
        )),
        0x14 => Some((
            "swi333".to_string(),
            format!("{}, {}", nds32_reg3(rt3), mem3(2)),
        )),
        0x15 => Some((
            "swi333.bi".to_string(),
            format!(
                "{}, [{}], 0x{:x}",
                nds32_reg3(rt3),
                nds32_reg3(ra3),
                imm3 << 2
            ),
        )),
        0x16 => Some((
            "shi333".to_string(),
            format!("{}, {}", nds32_reg3(rt3), mem3(1)),
        )),
        0x17 => Some((
            "sbi333".to_string(),
            format!("{}, {}", nds32_reg3(rt3), mem3(0)),
        )),
        0x18 => {
            let offset = u64::from(half & 0x3F) << 2;
            Some((
                "addri36.sp".to_string(),
                format!(
                    "{}, {}",
                    nds32_reg3((half >> 6) & 0x7),
                    if offset == 0 {
                        "[$sp]".to_string()
                    } else {
                        format!("[$sp+0x{:x}]", offset)
                    }
                ),
            ))
        }
        0x1A => Some((
            "lwi450".to_string(),
            format!("{}, [{}]", nds32_reg4(rt4), nds32_reg(ra5)),
        )),
        0x1B => Some((
            "swi450".to_string(),
            format!("{}, [{}]", nds32_reg4(rt4), nds32_reg(ra5)),
        )),
        0x30 => Some((
            "slts45".to_string(),
            format!("{}, {}", nds32_reg4(rt4), nds32_reg(ra5)),
        )),
        0x31 => Some((
            "slt45".to_string(),
            format!("{}, {}", nds32_reg4(rt4), nds32_reg(ra5)),
        )),
        0x32 => Some((
            "sltsi45".to_string(),
            format!("{}, 0x{:x}", nds32_reg4(rt4), ra5),
        )),
        0x33 => Some((
            "slti45".to_string(),
            format!("{}, 0x{:x}", nds32_reg4(rt4), ra5),
        )),
        0x3F => {
            let names = [
                None,
                None,
                Some("neg33"),
                Some("not33"),
                Some("mul33"),
                Some("xor33"),
                Some("and33"),
                Some("or33"),
            ];
            let mnemonic = names[rb3 as usize]?;
            Some((
                mnemonic.to_string(),
                format!("{}, {}", nds32_reg3(rt3), nds32_reg3(ra3)),
            ))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// nanoMIPS
// ---------------------------------------------------------------------------
//
// Instructions are sequences of 16-bit halfwords, most significant halfword
// first; each halfword is little-endian here (the mipsel form). Bit 12 of
// the first halfword selects a 16-bit instruction. The 48-bit pool
// (opcode 011000) is not decoded.

fn nanomips_reg(index: u32) -> &'static str {
    const NAMES: [&str; 32] = [
        "$zero", "$at", "$t4", "$t5", "$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7",
        "$t0", "$t1", "$t2", "$t3", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7", "$t8",
        "$t9", "$k0", "$k1", "$gp", "$sp", "$fp", "$ra",
    ];
    NAMES[index as usize & 0x1F]
}

fn nanomips_reg3(index: u32) -> &'static str {
    const MAP: [u32; 8] = [16, 17, 18, 19, 4, 5, 6, 7];
    nanomips_reg(MAP[index as usize & 0x7])
}

fn nanomips_reg3_store(index: u32) -> &'static str {
    const MAP: [u32; 8] = [0, 17, 18, 19, 4, 5, 6, 7];
    nanomips_reg(MAP[index as usize & 0x7])
}

/// nanoMIPS decoder (16-bit compressed and common 32-bit forms).
#[derive(Clone, Copy, Debug, Default)]
pub struct NanoMipsDecoder;

impl NanoMipsDecoder {
    pub const fn new() -> Self {
        Self
    }
}

static NANOMIPS_DECODER: NanoMipsDecoder = NanoMipsDecoder::new();

impl Decoder for NanoMipsDecoder {
    fn arch(&self) -> Arch {
        Arch::NanoMips
    }

    fn decode(&self, bytes: &[u8], address: u64) -> Result<Option<Instruction>, DisasmError> {
        let Some(hi) = read_u16_le(bytes, 0).map(u32::from) else {
            return Ok(None);
        };
        if hi & 0x1000 != 0 {
            return Ok(decode_nanomips_16(hi, address).map(|(mnemonic, operands)| {
                Instruction::new(address, &bytes[..2], mnemonic, operands)
            }));
        }
        let Some(lo) = read_u16_le(bytes, 2).map(u32::from) else {
            return Ok(None);
        };
        let word = (hi << 16) | lo;
        Ok(decode_nanomips_32(word, address)
            .map(|(mnemonic, operands)| Instruction::new(address, &bytes[..4], mnemonic, operands)))
    }
}

fn nanomips_mem_u(rs: u32, offset: u64) -> String {
    format!("0x{offset:x}({})", nanomips_reg(rs))
}

fn nanomips_mem_s(rs: u32, offset: i64) -> String {
    format!("{}({})", signed_hex(offset), nanomips_reg(rs))
}

fn decode_nanomips_32(word: u32, address: u64) -> Option<(String, String)> {
    if word >> 26 == 0b011000 {
        return None;
    }
    let rt = (word >> 21) & 0x1F;
    let rs = (word >> 16) & 0x1F;
    let rd = (word >> 11) & 0x1F;
    let imm16u = u64::from(word & 0xFFFF);
    let imm16 = sign_extend(imm16u, 16);
    let imm12 = u64::from(word & 0xFFF);
    let target15 = |raw: u64| -> String {
        let offset = sign_extend(raw, 15);
        format!(
            "0x{:x}",
            address.wrapping_add(4).wrapping_add(offset as u64)
        )
    };
    let target12 = |raw: u64| -> String {
        let offset = sign_extend(raw, 12);
        format!(
            "0x{:x}",
            address.wrapping_add(4).wrapping_add(offset as u64)
        )
    };
    let branch15_raw = (u64::from(word & 1) << 14) | (u64::from((word >> 1) & 0x1FFF) << 1);
    let branch12_raw = (u64::from(word & 1) << 11) | (u64::from((word >> 1) & 0x3FF) << 1);
    let reg3 = |mnemonic: &str| {
        Some((
            mnemonic.to_string(),
            format!(
                "{}, {}, {}",
                nanomips_reg(rd),
                nanomips_reg(rs),
                nanomips_reg(rt)
            ),
        ))
    };

    match word >> 26 {
        0x00 => {
            if rt == 0 {
                let sub = (word >> 18) & 0x3;
                return Some(match sub {
                    1 if (word >> 17) & 1 == 0 => {
                        let code = (u64::from((word >> 16) & 0x3) << 16) | imm16u;
                        if code == 0 {
                            ("syscall".to_string(), String::new())
                        } else {
                            ("syscall".to_string(), format!("0x{code:x}"))
                        }
                    }
                    2 => {
                        let code = (u64::from((word >> 16) & 0x7) << 16) | imm16u;
                        ("break".to_string(), format!("0x{code:x}"))
                    }
                    3 => {
                        let code = (u64::from((word >> 16) & 0x7) << 16) | imm16u;
                        ("sdbbp".to_string(), format!("0x{code:x}"))
                    }
                    _ => return None,
                });
            }
            Some((
                "addiu".to_string(),
                format!(
                    "{}, {}, {}",
                    nanomips_reg(rt),
                    nanomips_reg(rs),
                    signed_hex(imm16)
                ),
            ))
        }
        0x01 => {
            let raw = (u64::from(word & 1) << 21)
                | (u64::from((word >> 16) & 0x1F) << 16)
                | (u64::from((word >> 1) & 0x7FFF) << 1);
            let offset = sign_extend(raw, 22);
            let target = address.wrapping_add(4).wrapping_add(offset as u64);
            Some((
                "addiupc".to_string(),
                format!("{}, 0x{target:x}", nanomips_reg(rt)),
            ))
        }
        0x0A => {
            let raw = (u64::from(word & 1) << 25)
                | (u64::from((word >> 16) & 0x1FF) << 16)
                | (u64::from((word >> 1) & 0x7FFF) << 1);
            let offset = sign_extend(raw, 26);
            let target = format!(
                "0x{:x}",
                address.wrapping_add(4).wrapping_add(offset as u64)
            );
            if (word >> 25) & 1 != 0 {
                Some(("balc".to_string(), target))
            } else {
                Some(("bc".to_string(), target))
            }
        }
        0x08 if word & 0x7 == 7 => {
            if word & 0x7 != 7 {
                return None;
            }
            match (word >> 3) & 0x7 {
                1 => {
                    let sa = (word >> 9) & 0x3;
                    Some((
                        "lsa".to_string(),
                        format!(
                            "{}, {}, {}, {}",
                            nanomips_reg(rd),
                            nanomips_reg(rs),
                            nanomips_reg(rt),
                            sa
                        ),
                    ))
                }
                3 => {
                    let shift = (word >> 6) & 0x1F;
                    Some((
                        "extw".to_string(),
                        format!(
                            "{}, {}, {}, {}",
                            nanomips_reg(rd),
                            nanomips_reg(rs),
                            nanomips_reg(rt),
                            shift
                        ),
                    ))
                }
                0 => {
                    let scaled = (word >> 6) & 1 != 0;
                    let idx = (word >> 7) & 0xF;
                    let base = match idx {
                        0 => "lbx",
                        1 => "sbx",
                        2 => "lbux",
                        4 => "lhx",
                        5 => "shx",
                        6 => "lhux",
                        8 => "lwx",
                        9 => "swx",
                        _ => return None,
                    };
                    let mnemonic = if scaled {
                        if matches!(idx, 4 | 5 | 6 | 8 | 9) {
                            format!("{base}s")
                        } else {
                            return None;
                        }
                    } else {
                        base.to_string()
                    };
                    Some((
                        mnemonic,
                        format!(
                            "{}, {}({})",
                            nanomips_reg(rt),
                            nanomips_reg(rd),
                            nanomips_reg(rs)
                        ),
                    ))
                }
                7 => {
                    if (word >> 6) & 0x7 == 4 && ((word >> 9) & 0x7F) == 0b0101101 {
                        return Some((
                            "clz".to_string(),
                            format!("{}, {}", nanomips_reg(rt), nanomips_reg(rs)),
                        ));
                    }
                    if (word >> 6) & 0x7 == 4 && ((word >> 9) & 0x7F) == 0b0100101 {
                        return Some((
                            "clo".to_string(),
                            format!("{}, {}", nanomips_reg(rt), nanomips_reg(rs)),
                        ));
                    }
                    None
                }
                _ => None,
            }
        }
        0x08 => {
            if word & 0x7 != 0 {
                return None;
            }
            if (word >> 5) & 1 == 0 {
                return match (word >> 3) & 0x7F {
                    0x00 => {
                        let code = (word >> 11) & 0x1F;
                        let mnemonic = if (word >> 10) & 1 != 0 { "tne" } else { "teq" };
                        Some((
                            mnemonic.to_string(),
                            format!("{}, {}, 0x{:x}", nanomips_reg(rs), nanomips_reg(rt), code),
                        ))
                    }
                    0x01 => Some((
                        "seb".to_string(),
                        format!("{}, {}", nanomips_reg(rt), nanomips_reg(rs)),
                    )),
                    0x02 => reg3("sllv"),
                    0x03 => reg3("mul"),
                    0x09 => Some((
                        "seh".to_string(),
                        format!("{}, {}", nanomips_reg(rt), nanomips_reg(rs)),
                    )),
                    0x0A => reg3("srlv"),
                    0x0B => reg3("muh"),
                    0x12 => reg3("srav"),
                    0x13 => reg3("mulu"),
                    0x1A => reg3("rotrv"),
                    0x1B => reg3("muhu"),
                    0x22 => reg3("add"),
                    0x23 => reg3("div"),
                    0x2A => reg3("addu"),
                    0x2B => reg3("mod"),
                    0x32 => reg3("sub"),
                    0x33 => reg3("divu"),
                    0x38 => Some((
                        "rdhwr".to_string(),
                        format!("{}, {}, {}", nanomips_reg(rt), rs, rd),
                    )),
                    0x3A => reg3("subu"),
                    0x3B => reg3("modu"),
                    0x42 => {
                        let mnemonic = if (word >> 10) & 1 != 0 {
                            "movn"
                        } else {
                            "movz"
                        };
                        reg3(mnemonic)
                    }
                    0x4A => reg3("and"),
                    0x52 => reg3("or"),
                    0x5A => reg3("nor"),
                    0x62 => reg3("xor"),
                    0x6A => reg3("slt"),
                    0x72 => {
                        if rd == 0 {
                            None
                        } else {
                            reg3("sltu")
                        }
                    }
                    0x7A => reg3("sov"),
                    _ => None,
                };
            }
            match (word >> 3) & 0x7F {
                0x06 => Some((
                    "mfc0".to_string(),
                    format!("{}, ${}, {}", nanomips_reg(rt), rs, rd),
                )),
                0x07 => Some((
                    "mfhc0".to_string(),
                    format!("{}, ${}, {}", nanomips_reg(rt), rs, rd),
                )),
                0x0E => Some((
                    "mtc0".to_string(),
                    format!("{}, ${}, {}", nanomips_reg(rt), rs, rd),
                )),
                0x0F => Some((
                    "mthc0".to_string(),
                    format!("{}, ${}, {}", nanomips_reg(rt), rs, rd),
                )),
                _ => None,
            }
        }
        0x10 => {
            let offset = (u64::from(word >> 2) & 0x7_FFFF) << 2;
            match word & 0x3 {
                0 => Some((
                    "addiu".to_string(),
                    format!("{}, $gp, 0x{offset:x}", nanomips_reg(rt)),
                )),
                2 => Some((
                    "lw".to_string(),
                    format!("{}, {}", nanomips_reg(rt), nanomips_mem_u(28, offset)),
                )),
                3 => Some((
                    "sw".to_string(),
                    format!("{}, {}", nanomips_reg(rt), nanomips_mem_u(28, offset)),
                )),
                _ => None,
            }
        }
        0x11 => {
            let sub = (word >> 18) & 0x7;
            let u18 = u64::from(word & 0x3_FFFF);
            let u17 = (u64::from(word >> 1) & 0x1_FFFF) << 1;
            match sub {
                0 => Some((
                    "lb".to_string(),
                    format!("{}, {}", nanomips_reg(rt), nanomips_mem_u(28, u18)),
                )),
                1 => Some((
                    "sb".to_string(),
                    format!("{}, {}", nanomips_reg(rt), nanomips_mem_u(28, u18)),
                )),
                2 => Some((
                    "lbu".to_string(),
                    format!("{}, {}", nanomips_reg(rt), nanomips_mem_u(28, u18)),
                )),
                3 => Some((
                    "addiu".to_string(),
                    format!("{}, $gp, 0x{u18:x}", nanomips_reg(rt)),
                )),
                4 if word & 1 == 0 => Some((
                    "lh".to_string(),
                    format!("{}, {}", nanomips_reg(rt), nanomips_mem_u(28, u17)),
                )),
                4 => Some((
                    "lhu".to_string(),
                    format!("{}, {}", nanomips_reg(rt), nanomips_mem_u(28, u17)),
                )),
                5 if word & 1 == 0 => Some((
                    "sh".to_string(),
                    format!("{}, {}", nanomips_reg(rt), nanomips_mem_u(28, u17)),
                )),
                _ => None,
            }
        }
        0x12 => match (word >> 12) & 0xF {
            0x0 => Some((
                "jalrc".to_string(),
                format!("{}, {}", nanomips_reg(rt), nanomips_reg(rs)),
            )),
            0x1 => Some((
                "jalrc.hb".to_string(),
                format!("{}, {}", nanomips_reg(rt), nanomips_reg(rs)),
            )),
            0x8 => {
                if rt == 0 {
                    Some(("brsc".to_string(), nanomips_reg(rs).to_string()))
                } else {
                    Some((
                        "balrsc".to_string(),
                        format!("{}, {}", nanomips_reg(rt), nanomips_reg(rs)),
                    ))
                }
            }
            _ => None,
        },
        0x20 => {
            let sub = (word >> 12) & 0xF;
            let alu_imm = |mnemonic: &str| {
                Some((
                    mnemonic.to_string(),
                    format!("{}, {}, 0x{imm12:x}", nanomips_reg(rt), nanomips_reg(rs)),
                ))
            };
            match sub {
                0x0 => alu_imm("ori"),
                0x1 => alu_imm("xori"),
                0x2 => alu_imm("andi"),
                0x4 => alu_imm("slti"),
                0x5 => alu_imm("sltiu"),
                0x6 => alu_imm("seqi"),
                0x8 => Some((
                    "addiu".to_string(),
                    format!(
                        "{}, {}, {}",
                        nanomips_reg(rt),
                        nanomips_reg(rs),
                        signed_hex(-(imm12 as i64))
                    ),
                )),
                0xC => {
                    let shift = word & 0x1F;
                    let sub2 = (word >> 5) & 0x7;
                    if sub2 == 0 && rt == 0 {
                        return Some(match shift {
                            0 => ("nop".to_string(), String::new()),
                            3 => ("ehb".to_string(), String::new()),
                            5 => ("pause".to_string(), String::new()),
                            6 => ("sync".to_string(), String::new()),
                            _ => (
                                "sll".to_string(),
                                format!("{}, {}, {}", nanomips_reg(rt), nanomips_reg(rs), shift),
                            ),
                        });
                    }
                    let mnemonic = match sub2 {
                        0 => "sll",
                        2 => "srl",
                        4 => "sra",
                        6 => "rotr",
                        _ => return None,
                    };
                    Some((
                        mnemonic.to_string(),
                        format!("{}, {}, {}", nanomips_reg(rt), nanomips_reg(rs), shift),
                    ))
                }
                0xD => {
                    if word & (1 << 11) != 0 || word & (1 << 5) != 0 {
                        return None;
                    }
                    let shift = word & 0x1F;
                    let shiftx = (((word >> 7) & 0xF) << 1) as u64;
                    let stripe = (word >> 6) & 1;
                    let operands = if stripe == 0 {
                        format!(
                            "{}, {}, {}, {}",
                            nanomips_reg(rt),
                            nanomips_reg(rs),
                            shift,
                            shiftx
                        )
                    } else {
                        format!(
                            "{}, {}, {}, {}, {}",
                            nanomips_reg(rt),
                            nanomips_reg(rs),
                            shift,
                            shiftx,
                            stripe
                        )
                    };
                    Some(("rotx".to_string(), operands))
                }
                0xE | 0xF => {
                    if word & (1 << 11) != 0 || word & (1 << 5) != 0 {
                        return None;
                    }
                    let lsb = word & 0x1F;
                    let msbd = (word >> 6) & 0x1F;
                    if sub == 0xE && msbd < lsb {
                        return None;
                    }
                    let size = if sub == 0xE { msbd - lsb + 1 } else { msbd + 1 };
                    Some((
                        if sub == 0xE { "ins" } else { "ext" }.to_string(),
                        format!(
                            "{}, {}, {}, {}",
                            nanomips_reg(rt),
                            nanomips_reg(rs),
                            lsb,
                            size
                        ),
                    ))
                }
                _ => None,
            }
        }
        0x21 => {
            let sub = (word >> 12) & 0xF;
            match sub {
                0x3 => {
                    if rt == 31 {
                        Some(("synci".to_string(), nanomips_mem_u(rs, imm12)))
                    } else {
                        Some((
                            "pref".to_string(),
                            format!("{rt}, {}", nanomips_mem_u(rs, imm12)),
                        ))
                    }
                }
                0x0 | 0x1 | 0x2 | 0x4 | 0x5 | 0x6 | 0x8 | 0x9 => {
                    let names = ["lb", "sb", "lbu", "pref", "lh", "sh", "lhu", "", "lw", "sw"];
                    Some((
                        names[sub as usize].to_string(),
                        format!("{}, {}", nanomips_reg(rt), nanomips_mem_u(rs, imm12)),
                    ))
                }
                _ => None,
            }
        }
        0x22 => {
            let mnemonic = match (word >> 14) & 0x3 {
                0 => "beqc",
                2 => "bgec",
                3 => "bgeuc",
                _ => return None,
            };
            Some((
                mnemonic.to_string(),
                format!(
                    "{}, {}, {}",
                    nanomips_reg(rs),
                    nanomips_reg(rt),
                    target15(branch15_raw)
                ),
            ))
        }
        0x2A => {
            let mnemonic = match (word >> 14) & 0x3 {
                0 => "bnec",
                2 => "bltc",
                3 => "bltuc",
                _ => return None,
            };
            Some((
                mnemonic.to_string(),
                format!(
                    "{}, {}, {}",
                    nanomips_reg(rs),
                    nanomips_reg(rt),
                    target15(branch15_raw)
                ),
            ))
        }
        0x29 => {
            if (word >> 10) & 1 != 0 {
                return None;
            }
            let group = (word >> 8) & 0x3;
            let sub = (word >> 11) & 0xF;
            let offset = sign_extend(
                (u64::from((word >> 15) & 1) << 8) | u64::from(word & 0xFF),
                9,
            );
            if group == 0 {
                return match sub {
                    0x3 => {
                        if rt == 31 {
                            Some(("synci".to_string(), nanomips_mem_s(rs, offset)))
                        } else {
                            Some((
                                "pref".to_string(),
                                format!("{rt}, {}", nanomips_mem_s(rs, offset)),
                            ))
                        }
                    }
                    0x0 | 0x1 | 0x2 | 0x4 | 0x5 | 0x6 | 0x8 | 0x9 => {
                        let names = ["lb", "sb", "lbu", "pref", "lh", "sh", "lhu", "", "lw", "sw"];
                        Some((
                            names[sub as usize].to_string(),
                            format!("{}, {}", nanomips_reg(rt), nanomips_mem_s(rs, offset)),
                        ))
                    }
                    _ => None,
                };
            }
            if group == 1 {
                return match sub {
                    0x4 => Some((
                        "ualh".to_string(),
                        format!("{}, {}", nanomips_reg(rt), nanomips_mem_s(rs, offset)),
                    )),
                    0x5 => Some((
                        "uash".to_string(),
                        format!("{}, {}", nanomips_reg(rt), nanomips_mem_s(rs, offset)),
                    )),
                    0x7 => Some((
                        "cache".to_string(),
                        format!("{rt}, {}", nanomips_mem_s(rs, offset)),
                    )),
                    _ => None,
                };
            }
            None
        }
        0x32 => {
            let sub = (word >> 18) & 0x7;
            let buimm7 = (u64::from((word >> 16) & 0x3) << 5) | u64::from((word >> 11) & 0x1F);
            let target = target12(branch12_raw);
            let compare = |mnemonic: &str| {
                Some((
                    mnemonic.to_string(),
                    format!("{}, 0x{buimm7:x}, {}", nanomips_reg(rt), target),
                ))
            };
            match sub {
                0 => compare("beqic"),
                2 => compare("bgeic"),
                3 => compare("bgeiuc"),
                4 => compare("bneic"),
                6 => compare("bltic"),
                7 => compare("bltiuc"),
                1 | 5 => {
                    let bitpos =
                        (u64::from((word >> 16) & 1) << 5) | u64::from((word >> 11) & 0x1F);
                    Some((
                        if sub == 1 { "bbeqzc" } else { "bbnezc" }.to_string(),
                        format!("{}, {}, {}", nanomips_reg(rt), bitpos, target),
                    ))
                }
                _ => None,
            }
        }
        0x38 => {
            let raw = (u64::from(word & 1) << 31)
                | (u64::from((word >> 2) & 0x3FF) << 21)
                | (u64::from((word >> 12) & 0x1FF) << 12);
            if (word >> 1) & 1 != 0 {
                let offset = sign_extend(raw, 32);
                let target = address.wrapping_add(4).wrapping_add(offset as u64) & !0xFFF;
                Some((
                    "aluipc".to_string(),
                    format!("{}, 0x{target:x}", nanomips_reg(rt)),
                ))
            } else {
                Some((
                    "lui".to_string(),
                    format!("{}, 0x{raw:x}", nanomips_reg(rt)),
                ))
            }
        }
        _ => None,
    }
}

fn decode_nanomips_16(half: u32, address: u64) -> Option<(String, String)> {
    let target11 = |raw: u64| -> String {
        let offset = sign_extend(raw, 11);
        format!(
            "0x{:x}",
            address.wrapping_add(2).wrapping_add(offset as u64)
        )
    };
    let branch11_raw = (u64::from(half & 1) << 10) | (u64::from((half >> 1) & 0x1FF) << 1);
    let target8 = |raw: u64| -> String {
        let offset = sign_extend(raw, 8);
        format!(
            "0x{:x}",
            address.wrapping_add(2).wrapping_add(offset as u64)
        )
    };
    let branch8_raw = (u64::from(half & 1) << 7) | (u64::from((half >> 1) & 0x3F) << 1);
    let rt3 = (half >> 7) & 0x7;
    let rs3 = (half >> 4) & 0x7;

    match (half >> 10) & 0x3F {
        0b000100 => {
            let rt = (half >> 5) & 0x1F;
            let rs = half & 0x1F;
            if rt != 0 {
                return Some((
                    "move".to_string(),
                    format!("{}, {}", nanomips_reg(rt), nanomips_reg(rs)),
                ));
            }
            let sub = (half >> 3) & 0x3;
            let code = half & 0x7;
            Some(match sub {
                1 if half & (1 << 2) == 0 => {
                    if half & 0x3 == 0 {
                        ("syscall".to_string(), String::new())
                    } else {
                        ("syscall".to_string(), format!("0x{:x}", half & 0x3))
                    }
                }
                2 => ("break".to_string(), format!("0x{code:x}")),
                3 => ("sdbbp".to_string(), format!("0x{code:x}")),
                _ => return None,
            })
        }
        0b000101 => {
            let offset = u64::from(half & 0xF) << 2;
            Some((
                "lw".to_string(),
                format!(
                    "{}, 0x{offset:x}({})",
                    nanomips_reg3(rt3),
                    nanomips_reg3(rs3)
                ),
            ))
        }
        0b000110 => Some(("bc".to_string(), target11(branch11_raw))),
        0b001100 => {
            let amount = match half & 0x7 {
                0 => 8,
                other => other,
            };
            let mnemonic = if (half >> 3) & 1 != 0 { "srl" } else { "sll" };
            Some((
                mnemonic.to_string(),
                format!("{}, {}, {}", nanomips_reg3(rt3), nanomips_reg3(rs3), amount),
            ))
        }
        0b001101 => {
            let offset = u64::from(half & 0x1F) << 2;
            Some((
                "lw".to_string(),
                format!("{}, 0x{offset:x}($sp)", nanomips_reg((half >> 5) & 0x1F)),
            ))
        }
        0b001110 => Some(("balc".to_string(), target11(branch11_raw))),
        0b010100 => {
            if half & 1 != 0 {
                return None;
            }
            let mnemonic = match (half >> 2) & 0x3 {
                0 => {
                    return Some((
                        "not".to_string(),
                        format!("{}, {}", nanomips_reg3(rt3), nanomips_reg3(rs3)),
                    ));
                }
                1 => "xor",
                2 => "and",
                _ => "or",
            };
            Some((
                mnemonic.to_string(),
                format!("{}, {}", nanomips_reg3(rt3), nanomips_reg3(rs3)),
            ))
        }
        0b010101 => {
            let offset = u64::from(half & 0x7F) << 2;
            Some((
                "lw".to_string(),
                format!("{}, 0x{offset:x}($gp)", nanomips_reg3(rt3)),
            ))
        }
        0b010111 => {
            let offset = half & 0x3;
            match (half >> 2) & 0x3 {
                0 => Some((
                    "lb".to_string(),
                    format!(
                        "{}, 0x{offset:x}({})",
                        nanomips_reg3(rt3),
                        nanomips_reg3(rs3)
                    ),
                )),
                1 => Some((
                    "sb".to_string(),
                    format!(
                        "{}, 0x{offset:x}({})",
                        nanomips_reg3_store(rt3),
                        nanomips_reg3(rs3)
                    ),
                )),
                2 => Some((
                    "lbu".to_string(),
                    format!(
                        "{}, 0x{offset:x}({})",
                        nanomips_reg3(rt3),
                        nanomips_reg3(rs3)
                    ),
                )),
                _ => None,
            }
        }
        0b011100 => {
            if half & (1 << 6) == 0 {
                return None;
            }
            let offset = u64::from(half & 0x3F) << 2;
            Some((
                "addiu".to_string(),
                format!("{}, $sp, 0x{offset:x}", nanomips_reg3(rt3)),
            ))
        }
        0b011111 => {
            let offset = u64::from((half >> 1) & 0x3) << 1;
            match (((half >> 3) & 1) << 1) | (half & 1) {
                0 => Some((
                    "lh".to_string(),
                    format!(
                        "{}, 0x{offset:x}({})",
                        nanomips_reg3(rt3),
                        nanomips_reg3(rs3)
                    ),
                )),
                1 => Some((
                    "sh".to_string(),
                    format!(
                        "{}, 0x{offset:x}({})",
                        nanomips_reg3_store(rt3),
                        nanomips_reg3(rs3)
                    ),
                )),
                2 => Some((
                    "lhu".to_string(),
                    format!(
                        "{}, 0x{offset:x}({})",
                        nanomips_reg3(rt3),
                        nanomips_reg3(rs3)
                    ),
                )),
                _ => None,
            }
        }
        0b100100 => {
            if (half >> 3) & 1 == 0 {
                let offset = u64::from(half & 0x7) << 2;
                Some((
                    "addiu".to_string(),
                    format!(
                        "{}, {}, 0x{offset:x}",
                        nanomips_reg3(rt3),
                        nanomips_reg3(rs3)
                    ),
                ))
            } else {
                let reg = (half >> 5) & 0x1F;
                if reg == 0 {
                    return Some(("nop".to_string(), String::new()));
                }
                let imm = sign_extend((u64::from((half >> 4) & 1) << 3) | u64::from(half & 0x7), 4);
                Some((
                    "addiu".to_string(),
                    format!(
                        "{}, {}, {}",
                        nanomips_reg(reg),
                        nanomips_reg(reg),
                        signed_hex(imm)
                    ),
                ))
            }
        }
        0b100101 => {
            let offset = u64::from(half & 0xF) << 2;
            Some((
                "sw".to_string(),
                format!(
                    "{}, 0x{offset:x}({})",
                    nanomips_reg3_store(rt3),
                    nanomips_reg3(rs3)
                ),
            ))
        }
        0b100110 => Some((
            "beqzc".to_string(),
            format!("{}, {}", nanomips_reg3(rt3), target8(branch8_raw)),
        )),
        0b101100 => {
            let mnemonic = if half & 1 != 0 { "subu" } else { "addu" };
            Some((
                mnemonic.to_string(),
                format!(
                    "{}, {}, {}",
                    nanomips_reg3((half >> 1) & 0x7),
                    nanomips_reg3(rs3),
                    nanomips_reg3(rt3)
                ),
            ))
        }
        0b101101 => {
            let offset = u64::from(half & 0x1F) << 2;
            Some((
                "sw".to_string(),
                format!("{}, 0x{offset:x}($sp)", nanomips_reg((half >> 5) & 0x1F)),
            ))
        }
        0b101110 => Some((
            "bnezc".to_string(),
            format!("{}, {}", nanomips_reg3(rt3), target8(branch8_raw)),
        )),
        0b110100 => {
            let raw = half & 0x7F;
            let imm: i64 = if raw == 127 { -1 } else { raw as i64 };
            Some((
                "li".to_string(),
                format!("{}, {}", nanomips_reg3(rt3), signed_hex(imm)),
            ))
        }
        0b110101 => {
            let offset = u64::from(half & 0x7F) << 2;
            Some((
                "sw".to_string(),
                format!("{}, 0x{offset:x}($gp)", nanomips_reg3_store(rt3)),
            ))
        }
        0b110110 => {
            let u = half & 0xF;
            if u == 0 {
                let reg = (half >> 5) & 0x1F;
                if (half >> 4) & 1 != 0 {
                    return Some(("jalrc".to_string(), nanomips_reg(reg).to_string()));
                }
                return Some(("jrc".to_string(), nanomips_reg(reg).to_string()));
            }
            let target = format!(
                "0x{:x}",
                address.wrapping_add(2).wrapping_add(u64::from(u) << 1)
            );
            if rs3 < rt3 {
                Some((
                    "beqc".to_string(),
                    format!("{}, {}, {}", nanomips_reg3(rs3), nanomips_reg3(rt3), target),
                ))
            } else {
                Some((
                    "bnec".to_string(),
                    format!("{}, {}, {}", nanomips_reg3(rs3), nanomips_reg3(rt3), target),
                ))
            }
        }
        0b111100 => {
            let imm = match half & 0xF {
                12 => 0xFFu64,
                13 => 0xFFFF,
                other => u64::from(other),
            };
            Some((
                "andi".to_string(),
                format!("{}, {}, 0x{imm:x}", nanomips_reg3(rt3), nanomips_reg3(rs3)),
            ))
        }
        _ => None,
    }
}
