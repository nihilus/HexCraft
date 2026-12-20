//! UPX-packed programs: unpacking must give back the original byte for byte.
//! The samples are described in `tests/data/upx/README.md`.

use hexcraft::filetype::identify;
use hexcraft::upx::{self, UpxError};

macro_rules! sample {
    ($name:literal) => {
        (
            $name,
            include_bytes!(concat!("data/upx/", $name)).as_slice(),
        )
    };
}

/// `(packed, original)`.
const PAIRS: [((&str, &[u8]), (&str, &[u8])); 10] = [
    (sample!("x86_64.upx"), sample!("x86_64.elf")),
    (sample!("x86_64.nrv2b"), sample!("x86_64.elf")),
    (sample!("x86_64.nrv2d"), sample!("x86_64.elf")),
    (sample!("x86_64.lzma"), sample!("x86_64.elf")),
    (sample!("i386.upx"), sample!("i386.elf")),
    (sample!("arm64.upx"), sample!("arm64.elf")),
    (sample!("arm.upx"), sample!("arm.elf")),
    (sample!("mips.upx"), sample!("mips.elf")),
    (sample!("ppc.upx"), sample!("ppc.elf")),
    (sample!("djgpp.upx"), sample!("djgpp.coff")),
];

#[test]
fn every_sample_unpacks_to_its_original() {
    for ((name, packed), (_, original)) in PAIRS {
        let unpacked = upx::unpack(packed).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(unpacked == original, "{name}: {} bytes", unpacked.len());
    }
}

#[test]
fn packed_files_are_recognised() {
    for ((name, packed), (_, original)) in PAIRS {
        let found = upx::detect(packed).unwrap_or_else(|| panic!("{name} not detected"));
        assert_eq!(found.unpacked_size, original.len(), "{name}");
        assert!(
            identify(packed).description.contains("UPX packed"),
            "{name}"
        );
        assert_eq!(upx::detect(original), None, "{name}");
        assert_eq!(upx::unpack(original), Err(UpxError::NotPacked), "{name}");
    }
}

/// Wiping the `UPX!` marks stops `upx -d`; the structure is still there.
#[test]
fn elf_unpacks_without_its_magic() {
    let ((_, packed), (_, original)) = PAIRS[0];
    let mut tampered = packed.to_vec();
    let mut found = 0;
    for at in 0..tampered.len() - 3 {
        if &tampered[at..at + 4] == b"UPX!" {
            tampered[at..at + 4].copy_from_slice(b"\0\0\0\0");
            found += 1;
        }
    }
    assert!(found >= 2, "{found}");
    assert!(upx::unpack(&tampered).unwrap() == original);
}

#[test]
fn damaged_files_never_panic() {
    for ((name, packed), _) in PAIRS {
        for length in (0..packed.len()).step_by(37) {
            let _ = upx::unpack(&packed[..length]);
        }
        let mut state = 0x9e37_79b9_u64;
        for _ in 0..1500 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let mut damaged = packed.to_vec();
            let at = (state >> 33) as usize % damaged.len();
            damaged[at] ^= (state >> 7) as u8 | 1;
            // Either an error or some bytes, never a panic or a hang.
            if let Ok(unpacked) = upx::unpack(&damaged) {
                assert!(unpacked.len() <= upx::MAX_UNPACKED_BYTES, "{name}");
            }
        }
    }
}

/// 65,535 program headers that all lie at the same offset.
#[test]
fn many_program_headers_stay_quick() {
    let mut header = vec![0u8; 64];
    header[..6].copy_from_slice(b"\x7FELF\x02\x01");
    header[16] = 2; // ET_EXEC
    header[18] = 0x3E; // x86-64
    header[32] = 64; // the program headers follow the ELF header
    let mut original = header.clone();
    original[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
    original.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    original.resize(128, 0);

    let size = original.len() as u32;
    let mut packed = header;
    packed.extend_from_slice(b"\0\0\0\0UPX!\0\0\0\0");
    // The size of the original and of its blocks, then one stored block.
    for value in [0, size, size, size, size, 8] {
        packed.extend_from_slice(&value.to_le_bytes());
    }
    packed.extend_from_slice(&original);

    let started = std::time::Instant::now();
    assert_eq!(
        upx::unpack(&packed),
        Err(UpxError::Corrupt("length does not match"))
    );
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

#[test]
fn program_headers_past_the_end_are_not_packed() {
    let mut file = vec![0u8; 128];
    file[..6].copy_from_slice(b"\x7FELF\x02\x01");
    file[16] = 2; // ET_EXEC
    file[32..40].copy_from_slice(&(u64::MAX - 2).to_le_bytes());
    assert_eq!(upx::unpack(&file), Err(UpxError::NotPacked));
}
