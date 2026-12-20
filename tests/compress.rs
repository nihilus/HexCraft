//! Integration tests for the compression detector and decompressor.
//!
//! Every compressed fixture was generated at authoring time and is embedded as
//! hex; the tool and settings that produced it are noted above its constant.
//! [`TEXT`] is the 124-byte plaintext below, and the `REPEAT_*` fixtures hold
//! [`repeated`], TEXT 2000 times.

use hexcraft::compress::{
    CompressError, Compression, compress_pkware_dcl, decompress, decompress_as, decompress_auto,
    decompress_lz4_block, decompress_lz4_block_prepended, decompress_lzo, decompress_pkware_dcl,
    decompress_snappy, detect, detect_and_decompress, detect_with_fallback,
};

const TEXT: &[u8] = b"Hello, HexCraft! The quick brown fox jumps over the lazy dog.\nHello, HexCraft! The quick brown fox jumps over the lazy dog.\n";

fn repeated() -> Vec<u8> {
    TEXT.repeat(2000)
}

/// The pseudo-random byte sequence [`LCG100_LZOP`] was made from: the same
/// LCG [`random_data_is_unknown`] uses, for `count` bytes.
fn lcg_bytes(count: usize) -> Vec<u8> {
    let mut state = 0x1234_5678u32;
    (0..count)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

/// Adler-32 over a short header, for patching a fixture's header checksum
/// after changing a header field.
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    b << 16 | a
}

/// The plaintext of [`DEFLATE64_BIG`] and of the Deflate64 ZIP fixtures.
fn deflate64_big_plain() -> Vec<u8> {
    let mut plain = Vec::new();
    plain.extend_from_slice(b"FAR_MARKER_12345");
    for i in 0..40_000u32 {
        plain.push(((i * 7 + 13) % 251) as u8);
    }
    plain.extend_from_slice(b"FAR_MARKER_12345");
    for _ in 0..1000 {
        plain.extend_from_slice(b"END");
    }
    plain
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

// python3: zlib.compressobj(6, zlib.DEFLATED, -15) over TEXT (raw DEFLATE). (66 bytes)
const TEXT_DEFLATE: &str = "
    f348cdc9c9d751f048ad702e4a4c2b515408c94855282ccd4cce56482aca2fcf
    5348cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb717950a4
    1b00
";

// 7-Zip 23.01: `7z a -tzip -mm=Deflate64 deflate64_big.zip big.txt`, the
// big.txt entry payload. big.txt is `FAR_MARKER_12345`, 40000 bytes of
// (i*7+13)%251, the marker again (a distance-40016 match, code 30), then
// "END" 1000 times. (611 bytes)
const DEFLATE64_BIG: &str = "
    e5de439218000000c1d8b66ddbb6b13137b66ddbb66ddbb66ddbd629f7fc20d5
    55f381fec1942a1a1058b16840f992018159b365cf9133628cf8c9d266c95da8
    64856a751bb7ead8a3ffb0b153662f5ab961fbbea3672edf7af8e2fdb720a123
    c54c903c5dd63c854b55ac5eaf49eb4e3d070c1f3775cee2551b77ec3f76f6ca
    ed472f3f7c0f1a2672ac8429d267cb5ba474a51af59bb6e9dc6be088f1d3e62e
    59bd69e781e3e7aede79fceae38f6061a3c44e943243f67c45cb54aed9a059db
    2ebd078d9c307dded2359b771d3c71fedadd27af3ffd0c1e2e6a9cc4a932e6c8
    5fac6c955a0d9bb7ebda67f0a88933e62f5bbb65f7a19317aedf7bfae6f3af10
    e1a3c54d923a53ce02c5cb55ad1dd8a27db7be43464f9ab960f9baad7b0e9fba
    78e3feb3b75f7e878c103d5ed2349973152c513ea04ea3961dbaf71b3a66f2ac
    852bd66fdb7be4f4a59b0f9ebffbfa27144fe7e93c9da7f3749eced3793a4fe7
    e93c9da7f3749eced3793a4fe7e93c9da7f3749eced3793a4fe7e93c9da7f374
    9eced3793a4fe7e93c9da7f3749eced3793a4fe7e93c9da7f3749eced3793a4f
    e7e93c9da7f3749eced3793a4fe7e93c9da7f3749eced3793a4fe7e93c9da7f3
    749eced3793a4fe7e93c9da7f3749eced3793a4fe7e93c9da7f3749eced3793a
    4fe7e93c9da7f3749eced3793a4fe7e93c9da7f3749eced3793a4fe7e93c9da7
    f3749eced3793a4fe7e93c9da7f3749eced3793a4fe7e93c9da7f3749eced379
    3a4fe7e93c9da7f3749eced3793a4fe7e93c9da7f3749eced3793a4fe7e93c9d
    a7f3749eced3793a4fe7e9ff11fddf9fb892954af0f1f1f1f1f1f1f1f1f1f1fd
    3ffd05
";

// Hand-encoded fixed-Huffman Deflate64 stream: 'A', then length code 285
// with a 5000-byte match at distance 1. The method-9 ZIP wrapping of this
// stream verifies with `7z t`. (6 bytes)
const DEFLATE64_LONG_MATCH: &str = "
    731c2d9c0000
";

// Hand-encoded fixed-Huffman Deflate64 stream: 'A', code 285 with a
// 65535-byte match at distance 1, then a 3-byte match at distance 65536
// (distance code 31). Verified with `7z t` in a method-9 ZIP. (10 bytes)
const DEFLATE64_MAX_MATCH_AND_DISTANCE: &str = "
    731ce5ff07c0ffff0300
";

// python3: zlib.compress(TEXT). (72 bytes)
const TEXT_ZLIB: &str = "
    789cf348cdc9c9d751f048ad702e4a4c2b515408c94855282ccd4cce56482aca
    2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb7179
    50a41b0096342b4f
";

// python3: gzip.compress(TEXT, mtime=0). (84 bytes)
const TEXT_GZIP: &str = "
    1f8b0800000000000203f348cdc9c9d751f048ad702e4a4c2b515408c9485528
    2ccd4cce56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae72456
    552aa4e4a7eb717950a41b00fa8043497c000000
";

// python3: gzip.compress(b"SECOND MEMBER\n", mtime=0); a second gzip member. (34 bytes)
const SECOND_GZIP_MEMBER: &str = "
    1f8b08000000000002030b7675f6f77351f075f575720de2020095207b270e00
    0000
";

// python3: bz2.compress(TEXT). (116 bytes)
const TEXT_BZIP2: &str = "
    425a6839314159265359925686dc00000fd78000106005084004003ffffff020
    00602aaa7a324d0d0d1a3d469b49b50634c4611a60000228a2eeaa6ab151051a
    b44d739ba173e2c66833326c82d4dc9826d9266831608aab1a24eaa3ead5ea35
    6cb92555766ebdf993f8bb9229c2848492b436e0
";

// python3: lzma.compress(TEXT, format=lzma.FORMAT_ALONE): 5D 00 00 80 00, an 8 MiB dictionary. (87 bytes)
const TEXT_LZMA: &str = "
    5d00008000ffffffffffffffff00241949986f16029d0cb1682e82a09a8cfec9
    39778d0164a55bd0e63d735124a27534e9777058e86d80e42fa5797591ba4f67
    001ad19a86a0f44a9d9938dd6a84da1957ffff73e60000
";

// python3: lzma.compress(TEXT, format=lzma.FORMAT_XZ). (128 bytes)
const TEXT_XZ: &str = "
    fd377a585a000004e6d6b4460200210116000000742fe5a3e0007b00435d0024
    1949986f16029d0cb1682e82a09a8cfec939778d0164a55bd0e63d735124a275
    34e9777058e86d80e42fa5797591ba4f67001ad19a86a0f44a9d9938dd6a83a6
    00000000e55dea8aaa3e069800015f7ca7c916441fb6f37d010000000004595a
";

// python3: gzip.compress(b"", mtime=0). (20 bytes)
const EMPTY_GZIP: &str = "
    1f8b080000000000020303000000000000000000
";

// python3: bz2.compress(b""). (14 bytes)
const EMPTY_BZIP2: &str = "
    425a683917724538509000000000
";

// python3: lzma.compress(b"", format=lzma.FORMAT_XZ). (32 bytes)
const EMPTY_XZ: &str = "
    fd377a585a000004e6d6b446000000001cdf44211fb6f37d010000000004595a
";

// zstd 1.5.5: `zstd -q -c text.bin`. (83 bytes)
const TEXT_ZSTD: &str = "
    28b52ffd247c350200e40348656c6c6f2c204865784372616674212054686520
    717569636b2062726f776e20666f78206a756d7073206f76657220746865206c
    617a7920646f672e0a0100be400a504a6c280d
";

// lzop: `lzop -c text.bin`; the header magic is 89 4C 5A 4F 00 0D 0A 1A 0A. (152 bytes)
const TEXT_LZOP: &str = "
    894c5a4f000d0a1a0a104020a00940010503000009000081b46b28f6e2000000
    0008746578742e62696e73fd08400000007c0000005a96342b4f002c48656c6c
    6f2c204865784372616674212054686520717569636b2062726f776e20666f78
    206a756d7073206f76657220746865206c617a7920646f672e0a200bf4000f76
    657220746865206c617a7920646f672e0a11000000000000
";

// lzop 1.04: TEXT piped through `lzop -c` (method 1, Adler-32 block and header checksums) (144 bytes)
const TEXT_LZOP_STDIN: &str = "
    894c5a4f000d0a1a0a104020a0094001050300000d000000006b30f24a000000
    00002cf903470000007c0000005a96342b4f002c48656c6c6f2c204865784372
    616674212054686520717569636b2062726f776e20666f78206a756d7073206f
    76657220746865206c617a7920646f672e0a200bf4000f76657220746865206c
    617a7920646f672e0a11000000000000
";

// lzop 1.04: TEXT piped through `lzop -c -F` (no block checksum) (140 bytes)
const TEXT_LZOP_NOCHECKSUM: &str = "
    894c5a4f000d0a1a0a104020a0094001050300000c000000006b30f24a000000
    00002ceb03460000007c0000005a002c48656c6c6f2c20486578437261667421
    2054686520717569636b2062726f776e20666f78206a756d7073206f76657220
    746865206c617a7920646f672e0a200bf4000f76657220746865206c617a7920
    646f672e0a11000000000000
";

// lzop 1.04: TEXT piped through `lzop -c --crc32` (CRC-32 block and header checksums) (144 bytes)
const TEXT_LZOP_CRC32: &str = "
    894c5a4f000d0a1a0a104020a0100101050300110c000000006b30f24a000000
    0000cd2704250000007c0000005a494380fa002c48656c6c6f2c204865784372
    616674212054686520717569636b2062726f776e20666f78206a756d7073206f
    76657220746865206c617a7920646f672e0a200bf4000f76657220746865206c
    617a7920646f672e0a11000000000000
";

// lzop 1.04: TEXT piped through `lzop -c --crc32 -F` (CRC-32 header checksum, no block checksum) (140 bytes)
const TEXT_LZOP_CRC32_NOCHECKSUM: &str = "
    894c5a4f000d0a1a0a104020a0100101050300100c000000006b30f24a000000
    000074dcdfcd0000007c0000005a002c48656c6c6f2c20486578437261667421
    2054686520717569636b2062726f776e20666f78206a756d7073206f76657220
    746865206c617a7920646f672e0a200bf4000f76657220746865206c617a7920
    646f672e0a11000000000000
";

// lzop 1.04: TEXT piped through `lzop -c -1` (method 2, LZO1X-1(15)) (144 bytes)
const TEXT_LZOP_M2: &str = "
    894c5a4f000d0a1a0a104020a0094002010300000d000000006b30f24a000000
    00002cc403440000007c0000005a96342b4f002c48656c6c6f2c204865784372
    616674212054686520717569636b2062726f776e20666f78206a756d7073206f
    76657220746865206c617a7920646f672e0a200bf4000f76657220746865206c
    617a7920646f672e0a11000000000000
";

// lzop 1.04: TEXT piped through `lzop -c -9` (method 3, LZO1X-999) (124 bytes)
const TEXT_LZOP_M3: &str = "
    894c5a4f000d0a1a0a104020a0094003090300000d000000006b30f24a000000
    00002d67034d0000007c0000004696342b4f4248656c6c6f2c20486578437261
    6674212054686520717569636b2062726f776e20666f78206a756d7073206f76
    657220745803076c617a7920646f672e0a201df40011000000000000
";

// lzop 1.04: empty input piped through `lzop -c` (header and end marker only) (42 bytes)
const EMPTY_LZOP: &str = "
    894c5a4f000d0a1a0a104020a0094001050300000d000000006b30f24a000000
    00002cf9034700000000
";

// lzop 1.04: the 100 bytes of `lcg_bytes(100)` below piped through `lzop -c`; incompressible, so its one block is stored (stored size equals uncompressed size) (154 bytes)
const LCG100_LZOP: &str = "
    894c5a4f000d0a1a0a104020a0094001050300000d000000006b30f24a000000
    00002cf903470000006400000064e6ad315d75cd254b84e2eaf2a68120674334
    b26e4be2995473767ff1cc75998d1eabcedb9739656eca98c3710b6efa89a43b
    2f146e3b1a47c51424caf617e8dc823a1a1ce60a1687c941a33eafbba02896f3
    b08a2d4f181f71d3644df1158581ff767bdb9408cb9900000000
";

// lzop 1.04: TEXT piped through `lzop -c --filter=1` (filtered data, which this decoder does not unfilter) (148 bytes)
const TEXT_LZOP_FILTER: &str = "
    894c5a4f000d0a1a0a104020a0095001050300080d00000001000000006b30f2
    4a000000000034df03600000007c0000005a96342b4f0031481d070003bdf428
    1d13cb2fef050eadff3414fdbb5104f4fa08b54210fd08f7b2460909a84a0bf8
    0303ad4f07ef0dae54f4fdbb4cf519ffa7440bf8c7dc3e1d070003200bf4000a
    f4fdbb4cf519ffa7440bf8c7dc11000000000000
";

// lzop 1.04: `lzop -c repeat.bin`, repeat.bin being TEXT 2200 times; two blocks (262144 and 10656 uncompressed bytes) (1722 bytes)
const REPEAT2200_LZOP: &str = "
    894c5a4f000d0a1a0a104020a00940010503000009000081b46b30f24a000000
    000a7265706561742e62696e7c5e086a00040000000005ef88a6b190002c4865
    6c6c6f2c204865784372616674212054686520717569636b2062726f776e2066
    6f78206a756d7073206f76657220746865206c617a7920646f672e0a20000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    000000000000000000000000000000000000000000000000000000000053f400
    003a6f78206a756d7073206f76657220746865206c617a7920646f672e0a4865
    6c6c6f2c204865784372616674212054686520717569636b2062726f776e2066
    6f78206a756d7073206f76657220200000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    00000000000000000000000000000053f400003a20717569636b2062726f776e
    20666f78206a756d7073206f76657220746865206c617a7920646f672e0a4865
    6c6c6f2c204865784372616674212054686520717569636b2062726f776e2066
    2000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0053f400003a204865784372616674212054686520717569636b2062726f776e
    20666f78206a756d7073206f76657220746865206c617a7920646f672e0a4865
    6c6c6f2c20486578437261667421205468652000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000053f400003a7a7920646f672e0a
    48656c6c6f2c204865784372616674212054686520717569636b2062726f776e
    20666f78206a756d7073206f76657220746865206c617a7920646f672e0a4865
    6c6c6f2c20000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    000000000053f400003a7073206f76657220746865206c617a7920646f672e0a
    48656c6c6f2c204865784372616674212054686520717569636b2062726f776e
    20666f78206a756d7073206f76657220746865206c6120000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    00000000000000000000000000000000000000000000d2f4000b20646f672e0a
    48656c6c6f2c2048110000000029a00000007fcc658a7f002c65784372616674
    212054686520717569636b2062726f776e20666f78206a756d7073206f766572
    20746865206c617a7920646f672e0a48656c6c6f2c2048200000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    005cf4000b746865206c617a7920646f672e0a11000000000000
";

// Hand-assembled from the lzop format the 1.04 binary writes, with both block checksum fields set (uncompressed-data Adler-32, then compressed-data Adler-32); verified with `lzop -d` at authoring time (148 bytes)
const TEXT_LZOP_ADLER_C: &str = "
    894c5a4f000d0a1a0a104020a00940010503000003000000006b30ee89000000
    00002dcb03780000007c0000005a96342b4f5bd71d33002c48656c6c6f2c2048
    65784372616674212054686520717569636b2062726f776e20666f78206a756d
    7073206f76657220746865206c617a7920646f672e0a200bf4000f7665722074
    6865206c617a7920646f672e0a11000000000000
";

// lz4 1.9.4: `lz4 -q -c text.bin` (64 KiB independent blocks, content checksum). (92 bytes)
const TEXT_LZ4_FRAME: &str = "
    04224d186440a749000000ff2f48656c6c6f2c20486578437261667421205468
    6520717569636b2062726f776e20666f78206a756d7073206f76657220746865
    206c617a7920646f672e0a3e002650646f672e0a00000000d2182a7a
";

// lz4 1.9.4: `lz4 -q -c --content-size text.bin` (content size and checksum). (100 bytes)
const TEXT_LZ4_CSIZE: &str = "
    04224d186c407c000000000000004449000000ff2f48656c6c6f2c2048657843
    72616674212054686520717569636b2062726f776e20666f78206a756d707320
    6f76657220746865206c617a7920646f672e0a3e002650646f672e0a00000000
    d2182a7a
";

// lz4 1.9.4: `lz4 -q -c -BX text.bin` (block checksums). (96 bytes)
const TEXT_LZ4_BLOCK_CHECKSUM: &str = "
    04224d187440bd49000000ff2f48656c6c6f2c20486578437261667421205468
    6520717569636b2062726f776e20666f78206a756d7073206f76657220746865
    206c617a7920646f672e0a3e002650646f672e0ad809a88d00000000d2182a7a
";

// lz4 1.9.4: `lz4 -q -c --no-frame-crc text.bin` (no content checksum). (88 bytes)
const TEXT_LZ4_NOCRC: &str = "
    04224d1860408249000000ff2f48656c6c6f2c20486578437261667421205468
    6520717569636b2062726f776e20666f78206a756d7073206f76657220746865
    206c617a7920646f672e0a3e002650646f672e0a00000000
";

// lz4 1.9.4: `lz4 -q -c -B4 repeat.bin`: 64 KiB independent blocks, four of them. (1292 bytes)
const REPEAT_LZ4_MULTI: &str = "
    04224d186440a749010000ff2f48656c6c6f2c20486578437261667421205468
    6520717569636b2062726f776e20666f78206a756d7073206f76657220746865
    206c617a7920646f672e0a3e00ffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffaa50672e0a486549010000ff2f6c6c6f2c2048
    65784372616674212054686520717569636b2062726f776e20666f78206a756d
    7073206f76657220746865206c617a7920646f672e0a48653e00ffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffaa500a48656c
    6c49010000ff2f6f2c204865784372616674212054686520717569636b206272
    6f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e
    0a48656c6c3e00ffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffaa50656c6c6f2c12010000ff2f204865784372616674212054
    686520717569636b2062726f776e20666f78206a756d7073206f766572207468
    65206c617a7920646f672e0a48656c6c6f2c3e00ffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff335064
    6f672e0a00000000ec2c283d
";

// lz4 1.9.4: `lz4 -q -c -B4 -BD repeat.bin`: linked blocks that reference earlier ones. (1166 bytes)
const REPEAT_LZ4_LINKED: &str = "
    04224d1844405e49010000ff2f48656c6c6f2c20486578437261667421205468
    6520717569636b2062726f776e20666f78206a756d7073206f76657220746865
    206c617a7920646f672e0a3e00ffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffaa50672e0a48650a0100000ffeffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffe8500a4865
    6c6c49010000ff2f6f2c204865784372616674212054686520717569636b2062
    726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67
    2e0a48656c6c3e00ffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffaa50656c6c6f2cd30000000ffeffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff71
    50646f672e0a00000000ec2c283d
";

// lz4 1.9.4: `lz4 -q -c -B4 -BD -BX --content-size repeat.bin` (linked, block checksums, content size). (1190 bytes)
const REPEAT_LZ4_LINKED_ALL: &str = "
    04224d185c40c0c80300000000004d49010000ff2f48656c6c6f2c2048657843
    72616674212054686520717569636b2062726f776e20666f78206a756d707320
    6f76657220746865206c617a7920646f672e0a3e00ffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffaa50672e0a486588c73903
    0a0100000ffeffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffe8500a48656c6c5d81b89449010000ff2f6f2c204865784372
    616674212054686520717569636b2062726f776e20666f78206a756d7073206f
    76657220746865206c617a7920646f672e0a48656c6c3e00ffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffaa50656c6c6f2c2a
    a42824d30000000ffeffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffff7150646f672e0ac82095250000
    0000ec2c283d
";

// lz4 1.9.4: `lz4 -q -c -12 repeat.bin` (LZ4HC: same bitstream format). (1064 bytes)
const REPEAT_LZ4_HC: &str = "
    04224d1864500815040000ff2f48656c6c6f2c20486578437261667421205468
    6520717569636b2062726f776e20666f78206a756d7073206f76657220746865
    206c617a7920646f672e0a3e00ffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    ffffffffffffffffffffffffffffffffffffffffffffffffff3650646f672e0a
    00000000ec2c283d
";

// lz4 1.9.4: `lz4 -q -l -c text.bin` (legacy format: 8 MiB blocks, no end marker). (81 bytes)
const TEXT_LZ4_LEGACY: &str = "
    02214c1849000000ff2f48656c6c6f2c20486578437261667421205468652071
    7569636b2062726f776e20666f78206a756d7073206f76657220746865206c61
    7a7920646f672e0a3e002650646f672e0a
";

// lz4_flex 0.14.2: lz4_flex::block::compress(TEXT) (a raw block, no frame). (74 bytes)
const TEXT_LZ4_BLOCK: &str = "
    ff2f48656c6c6f2c204865784372616674212054686520717569636b2062726f
    776e20666f78206a756d7073206f76657220746865206c617a7920646f672e0a
    3e00256020646f672e0a
";

// hand-made LZ4 frame with one stored (uncompressed) block: magic 04 22 4D 18,
// FLG 0x60 (independent blocks, no checksums), BD 0x40 (64 KiB), the block size
// with the uncompressed bit set, TEXT, and the end mark. The header checksum
// was computed with xxhash32. (139 bytes)
const TEXT_LZ4_STORED: &str = "
    04224d186040827c00008048656c6c6f2c204865784372616674212054686520
    717569636b2062726f776e20666f78206a756d7073206f76657220746865206c
    617a7920646f672e0a48656c6c6f2c2048657843726166742120546865207175
    69636b2062726f776e20666f78206a756d7073206f76657220746865206c617a
    7920646f672e0a00000000
";

// patched from TEXT_LZ4_FRAME: FLG dictionary bit set, id 0x12345678 inserted, header checksum recomputed with xxhash32. (96 bytes)
const TEXT_LZ4_DICTID: &str = "
    04224d186540785634123f49000000ff2f48656c6c6f2c204865784372616674
    212054686520717569636b2062726f776e20666f78206a756d7073206f766572
    20746865206c617a7920646f672e0a3e002650646f672e0a00000000d2182a7a
";

// hand-made skippable frame (magic 0x184D2A50, little-endian 50 2A 4D 18, 6-byte payload) followed by TEXT_LZ4_FRAME. (106 bytes)
const TEXT_LZ4_SKIP: &str = "
    502a4d1806000000736b69706d6504224d186440a749000000ff2f48656c6c6f
    2c204865784372616674212054686520717569636b2062726f776e20666f7820
    6a756d7073206f76657220746865206c617a7920646f672e0a3e002650646f67
    2e0a00000000d2182a7a
";

// skippable frame + TEXT_LZ4_FRAME + skippable frame (magic 0x184D2A5F) + TEXT_LZ4_FRAME again. (206 bytes)
const TEXT_LZ4_SKIP2: &str = "
    502a4d1806000000736b69706d6504224d186440a749000000ff2f48656c6c6f
    2c204865784372616674212054686520717569636b2062726f776e20666f7820
    6a756d7073206f76657220746865206c617a7920646f672e0a3e002650646f67
    2e0a00000000d2182a7a5f2a4d180000000004224d186440a749000000ff2f48
    656c6c6f2c204865784372616674212054686520717569636b2062726f776e20
    666f78206a756d7073206f76657220746865206c617a7920646f672e0a3e0026
    50646f672e0a00000000d2182a7a
";

// lz4_flex 0.14.2 FrameEncoder: BlockSize::Max64KB with content_size and
// content_checksum; cross-checked at authoring time with `lz4 -d` (1.9.4). (101 bytes)
const TEXT_LZ4_FLEX_CSIZE: &str = "
    04224d186c407c00000000000000444a000000ff2f48656c6c6f2c2048657843
    72616674212054686520717569636b2062726f776e20666f78206a756d707320
    6f76657220746865206c617a7920646f672e0a3e00256020646f672e0a000000
    00d2182a7a
";

// liblzo2 2.10: `lzo1x_1_compress(TEXT)`, miniLZO's fast compressor. (90 bytes)
const TEXT_LZO1X_1: &str = "
    002c48656c6c6f2c204865784372616674212054686520717569636b2062726f77
    6e20666f78206a756d7073206f76657220746865206c617a7920646f672e0a200b
    f4000f76657220746865206c617a7920646f672e0a110000
";

// liblzo2 2.10: `lzo1x_999_compress_level(TEXT, level 8)`, the compressor
// mksquashfs uses. (70 bytes)
const TEXT_LZO1X_999: &str = "
    4248656c6c6f2c204865784372616674212054686520717569636b2062726f776e
    20666f78206a756d7073206f76657220745803076c617a7920646f672e0a201d
    f400110000
";

// liblzo2 2.10: `lzo1x_1_compress(b"")`: just the end marker. (3 bytes)
const EMPTY_LZO: &str = "
    110000
";

// Hand-made streams, each validated with liblzo2's lzo1x_decompress_safe.

// A short literal run written without a token (first byte 20), then an M2
// match at distance 1: "abc" + 3 copies of 'c'. (9 bytes)
const SHORT_FIRST_LZO: &str = "
    146162634000110000
";

// 7 literals, a long M3 match, 4 literals, then the special two-byte M1
// match that follows a literal run (base distance 0x801). (30 bytes)
const SPECIAL_M1_LZO: &str = "
    0441424344454647200000000000000000e01800015758595a0000110000
";

// Long M3 matches build far history, then M4 matches with the top distance
// bit clear and set (distances 0x4104 and 0x8104). (154 bytes)
const M4_LZO: &str = "
    0441424344454647200000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    000000000000000000001d180012100420000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    00000000000000000000000000000000001b18001a1004110000
";

// Pure-Python Snappy raw-block encoder written from the format spec (no
// Snappy library or CLI was available); each stream below was checked with
// an independent spec decoder at authoring time.

// TEXT as a Snappy block: a 62-byte literal, then a 62-byte copy at offset
// 62. (68 bytes)
const TEXT_SNAPPY: &str = "
    7cf03d48656c6c6f2c204865784372616674212054686520717569636b206272
    6f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e
    0af63e00
";

// TEXT repeated 40 times as a Snappy block: the same literal, then 64-byte
// copies at offset 62 and a final 34-byte copy. (297 bytes)
const REPEAT40_SNAPPY: &str = "
    e026f03d48656c6c6f2c204865784372616674212054686520717569636b2062
    726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67
    2e0afe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00
    fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e
    00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe
    3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00
    fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e
    00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe
    3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00fe3e00
    fe3e00fe3e00863e00
";

fn unhex(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => panic!("invalid hex digit {:?}", byte as char),
        })
        .collect();
    assert!(digits.len().is_multiple_of(2), "odd number of hex digits");
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

/// (fixture, detected format); every fixture starts with its format's magic.
const DETECTED: &[(&str, Compression)] = &[
    (TEXT_ZLIB, Compression::Zlib),
    (TEXT_GZIP, Compression::Gzip),
    (TEXT_BZIP2, Compression::Bzip2),
    (TEXT_LZMA, Compression::Lzma),
    (TEXT_XZ, Compression::Xz),
    (TEXT_ZSTD, Compression::Zstd),
    (TEXT_LZ4_FRAME, Compression::Lz4Frame),
    (TEXT_LZ4_CSIZE, Compression::Lz4Frame),
    (TEXT_LZ4_BLOCK_CHECKSUM, Compression::Lz4Frame),
    (TEXT_LZ4_NOCRC, Compression::Lz4Frame),
    (TEXT_LZ4_FLEX_CSIZE, Compression::Lz4Frame),
    (TEXT_LZ4_STORED, Compression::Lz4Frame),
    (REPEAT_LZ4_MULTI, Compression::Lz4Frame),
    (REPEAT_LZ4_LINKED, Compression::Lz4Frame),
    (REPEAT_LZ4_LINKED_ALL, Compression::Lz4Frame),
    (REPEAT_LZ4_HC, Compression::Lz4Frame),
    (TEXT_LZ4_LEGACY, Compression::Lz4Legacy),
    (TEXT_LZOP, Compression::Lzop),
];

#[test]
fn detect_recognizes_each_format() {
    for &(hex, expected) in DETECTED {
        assert_eq!(detect(&unhex(hex)), Some(expected), "{expected}");
    }
}

#[test]
fn magic_is_a_prefix_of_the_detected_fixture() {
    for &(hex, expected) in DETECTED {
        let magic = expected.magic();
        assert!(!magic.is_empty(), "{expected} has no magic");
        assert!(
            unhex(hex).starts_with(magic),
            "{expected} magic {magic:02x?} is not a prefix of its fixture"
        );
    }
}

#[test]
fn formats_have_distinct_labels_and_extensions() {
    let all = [
        Compression::Deflate,
        Compression::Deflate64,
        Compression::Zlib,
        Compression::Gzip,
        Compression::Bzip2,
        Compression::Lzma,
        Compression::Xz,
        Compression::Lz4Frame,
        Compression::Lz4Legacy,
        Compression::Lzo1x,
        Compression::Snappy,
        Compression::Zstd,
        Compression::Lzop,
        Compression::Store,
    ];
    let mut labels: Vec<&str> = all.iter().map(|format| format.label()).collect();
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), all.len());
    assert_eq!(Compression::Gzip.extension(), "gz");
    assert_eq!(
        Compression::Lz4Frame.extension(),
        Compression::Lz4Legacy.extension()
    );
    assert!(all.iter().all(|format| !format.extension().is_empty()));
    // Raw DEFLATE, raw LZO1X, raw Snappy and stored data have no magic.
    assert!(Compression::Deflate.magic().is_empty());
    assert!(Compression::Deflate64.magic().is_empty());
    assert!(Compression::Lzo1x.magic().is_empty());
    assert!(Compression::Snappy.magic().is_empty());
    assert!(Compression::Store.magic().is_empty());
}

#[test]
fn detect_rejects_near_misses() {
    // gzip with a compression method other than DEFLATE.
    assert_eq!(detect(&[0x1f, 0x8b, 0x07]), None);
    // zlib with wrong header check bits.
    assert_eq!(detect(&[0x78, 0x00]), None);
    // LZMA header cut before the size field.
    assert_eq!(detect(&[0x5d, 0x00, 0x00, 0x01]), None);
    // LZMA with invalid properties.
    assert_eq!(
        detect(&[0xe1, 0x00, 0x00, 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]),
        None
    );
    // LZMA whose dictionary low bytes are not zero.
    assert_eq!(
        detect(&[0x5d, 0x01, 0x01, 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]),
        None
    );
    // A skippable magic with no following frame.
    assert_eq!(detect(&[0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0]), None);
}

#[test]
fn empty_input_is_unknown() {
    assert_eq!(detect(b""), None);
    assert_eq!(detect_with_fallback(b""), None);
    assert!(matches!(decompress(b"", 1024), Err(CompressError::Unknown)));
    assert!(matches!(
        decompress_auto(b"", 1024),
        Err(CompressError::Unknown)
    ));
}

#[test]
fn random_data_is_unknown() {
    let mut state = 0x1234_5678u32;
    let data: Vec<u8> = (0..256)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    assert_eq!(detect(&data), None);
    assert_eq!(detect_with_fallback(&data), None);
    assert!(matches!(
        decompress(&data, 4096),
        Err(CompressError::Unknown)
    ));
}

#[test]
fn raw_deflate_is_only_decoded_when_asked() {
    let data = unhex(TEXT_DEFLATE);
    assert_eq!(detect(&data), None);
    assert!(matches!(
        decompress(&data, 4096),
        Err(CompressError::Unknown)
    ));
    assert_eq!(decompress_auto(&data, 4096).unwrap(), TEXT);
    assert_eq!(
        decompress_as(Compression::Deflate, &data, 4096).unwrap(),
        TEXT
    );
    assert_eq!(detect_with_fallback(&data), Some(Compression::Deflate));
    assert_eq!(
        detect_and_decompress(&data, 4096).unwrap(),
        (Compression::Deflate, TEXT.to_vec())
    );
}

#[test]
fn deflate64_is_only_decoded_when_asked() {
    let data = unhex(DEFLATE64_BIG);
    assert_eq!(detect(&data), None);
    assert_eq!(detect_with_fallback(&data), None);
    assert!(matches!(
        decompress(&data, 43_032),
        Err(CompressError::Unknown)
    ));
    assert_eq!(
        decompress_as(Compression::Deflate64, &data, 43_032).unwrap(),
        deflate64_big_plain()
    );
}

#[test]
fn deflate64_long_match_uses_code_285() {
    let data = unhex(DEFLATE64_LONG_MATCH);
    assert_eq!(
        decompress_as(Compression::Deflate64, &data, 5001).unwrap(),
        vec![b'A'; 5001]
    );
}

#[test]
fn deflate64_max_match_and_distance() {
    let data = unhex(DEFLATE64_MAX_MATCH_AND_DISTANCE);
    assert_eq!(
        decompress_as(Compression::Deflate64, &data, 65_539).unwrap(),
        vec![b'A'; 65_539]
    );
}

#[test]
fn deflate64_limit_and_corruption_are_reported() {
    let data = unhex(DEFLATE64_LONG_MATCH);
    assert!(matches!(
        decompress_as(Compression::Deflate64, &data, 100),
        Err(CompressError::Limit)
    ));
    assert!(matches!(
        decompress_as(Compression::Deflate64, &[0x07], 4096),
        Err(CompressError::Corrupt(_))
    ));
    assert!(matches!(
        decompress_as(Compression::Deflate64, &data[..3], 8192),
        Err(CompressError::Truncated | CompressError::Corrupt(_))
    ));
}

// ---------------------------------------------------------------------------
// Round-trips
// ---------------------------------------------------------------------------

/// The fixture detects as `compression`, decodes to exactly `expected` with a
/// limit of exactly its length, and does so through both entry points.
fn check(compression: Compression, hex: &str, expected: &[u8]) {
    let data = unhex(hex);
    assert_eq!(detect(&data), Some(compression));
    assert_eq!(
        decompress(&data, expected.len()).unwrap(),
        expected,
        "{compression} via decompress"
    );
    assert_eq!(
        decompress_as(compression, &data, expected.len()).unwrap(),
        expected,
        "{compression} via decompress_as"
    );
}

#[test]
fn roundtrip_every_format() {
    check(Compression::Zlib, TEXT_ZLIB, TEXT);
    check(Compression::Gzip, TEXT_GZIP, TEXT);
    check(Compression::Bzip2, TEXT_BZIP2, TEXT);
    check(Compression::Lzma, TEXT_LZMA, TEXT);
    check(Compression::Xz, TEXT_XZ, TEXT);
    check(Compression::Zstd, TEXT_ZSTD, TEXT);
    check(Compression::Lz4Frame, TEXT_LZ4_FRAME, TEXT);
    check(Compression::Lz4Legacy, TEXT_LZ4_LEGACY, TEXT);
    check(Compression::Lzop, TEXT_LZOP, TEXT);

    // Empty streams are valid and produce empty output under a zero limit.
    check(Compression::Gzip, EMPTY_GZIP, b"");
    check(Compression::Lzop, EMPTY_LZOP, b"");
    check(Compression::Bzip2, EMPTY_BZIP2, b"");
    check(Compression::Xz, EMPTY_XZ, b"");
}

#[test]
fn concatenated_gzip_members_are_joined() {
    let mut data = unhex(TEXT_GZIP);
    data.extend_from_slice(&unhex(SECOND_GZIP_MEMBER));
    assert_eq!(detect(&data), Some(Compression::Gzip));
    let mut expected = TEXT.to_vec();
    expected.extend_from_slice(b"SECOND MEMBER\n");
    assert_eq!(decompress(&data, 4096).unwrap(), expected);
}

#[test]
fn store_is_the_identity() {
    assert_eq!(decompress_as(Compression::Store, TEXT, 4096).unwrap(), TEXT);
    assert!(matches!(
        decompress_as(Compression::Store, TEXT, TEXT.len() - 1),
        Err(CompressError::Limit)
    ));
}

#[test]
fn detect_and_decompress_returns_the_format() {
    assert_eq!(
        detect_and_decompress(&unhex(TEXT_BZIP2), 4096).unwrap(),
        (Compression::Bzip2, TEXT.to_vec())
    );
    assert_eq!(
        detect_and_decompress(&unhex(TEXT_ZSTD), 4096).unwrap(),
        (Compression::Zstd, TEXT.to_vec())
    );
}

// ---------------------------------------------------------------------------
// Output limits
// ---------------------------------------------------------------------------

#[test]
fn output_limit_is_enforced_for_every_decoder() {
    let cases = [
        (Compression::Deflate, TEXT_DEFLATE),
        (Compression::Zlib, TEXT_ZLIB),
        (Compression::Gzip, TEXT_GZIP),
        (Compression::Bzip2, TEXT_BZIP2),
        (Compression::Lzma, TEXT_LZMA),
        (Compression::Xz, TEXT_XZ),
        (Compression::Lz4Frame, TEXT_LZ4_FRAME),
        (Compression::Lz4Legacy, TEXT_LZ4_LEGACY),
        (Compression::Zstd, TEXT_ZSTD),
        (Compression::Lzop, TEXT_LZOP),
    ];
    for (compression, hex) in cases {
        let data = unhex(hex);
        assert!(
            matches!(
                decompress_as(compression, &data, TEXT.len() - 1),
                Err(CompressError::Limit)
            ),
            "{compression} ignored the limit"
        );
        assert_eq!(
            decompress_as(compression, &data, TEXT.len()).unwrap(),
            TEXT,
            "{compression} rejected output of exactly the limit"
        );
    }
}

// ---------------------------------------------------------------------------
// Broken input
// ---------------------------------------------------------------------------

#[test]
fn truncated_streams_are_rejected() {
    let cases = [
        (Compression::Deflate, TEXT_DEFLATE, 10),
        (Compression::Zlib, TEXT_ZLIB, 20),
        (Compression::Gzip, TEXT_GZIP, 30),
        (Compression::Bzip2, TEXT_BZIP2, 30),
        (Compression::Lzma, TEXT_LZMA, 30),
        (Compression::Xz, TEXT_XZ, 40),
        (Compression::Lz4Frame, TEXT_LZ4_FRAME, 30),
        (Compression::Lz4Legacy, TEXT_LZ4_LEGACY, 20),
        (Compression::Zstd, TEXT_ZSTD, 20),
        (Compression::Lzop, TEXT_LZOP, 30),
    ];
    for (compression, hex, keep) in cases {
        let data = unhex(hex);
        let error = decompress_as(compression, &data[..keep], 4096).unwrap_err();
        assert!(
            matches!(error, CompressError::Truncated),
            "{compression}: {error:?}"
        );
    }

    // A gzip member cut inside its trailer is truncated, never accepted.
    let gzip = unhex(TEXT_GZIP);
    assert!(matches!(
        decompress_as(Compression::Gzip, &gzip[..gzip.len() - 5], 4096),
        Err(CompressError::Truncated)
    ));
}

#[test]
fn corrupted_streams_are_rejected() {
    // gzip: the ISIZE trailer no longer matches the output.
    let mut gzip = unhex(TEXT_GZIP);
    let last = gzip.len() - 1;
    gzip[last] ^= 0xff;
    assert!(matches!(
        decompress_as(Compression::Gzip, &gzip, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // zlib: the Adler-32 trailer no longer matches the output.
    let mut zlib = unhex(TEXT_ZLIB);
    let last = zlib.len() - 1;
    zlib[last] ^= 0xff;
    assert!(matches!(
        decompress_as(Compression::Zlib, &zlib, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // DEFLATE: block type 3 is reserved.
    assert!(matches!(
        decompress_as(Compression::Deflate, &[0x07], 4096),
        Err(CompressError::Corrupt(_))
    ));

    // bzip2: a flipped payload byte breaks the block CRC.
    let mut bzip2 = unhex(TEXT_BZIP2);
    bzip2[40] ^= 0xff;
    assert!(matches!(
        decompress_as(Compression::Bzip2, &bzip2, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // LZMA: invalid properties in the header.
    let mut lzma = unhex(TEXT_LZMA);
    lzma[0] = 0xe1;
    assert!(matches!(
        decompress_as(Compression::Lzma, &lzma, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // XZ: a flipped payload byte breaks the block checksum.
    let mut xz = unhex(TEXT_XZ);
    xz[64] ^= 0xff;
    assert!(matches!(
        decompress_as(Compression::Xz, &xz, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // zstd: a flipped payload byte breaks the block or content checksum.
    let mut zstd = unhex(TEXT_ZSTD);
    zstd[30] ^= 0xff;
    assert!(matches!(
        decompress_as(Compression::Zstd, &zstd, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // LZ4 frame: a flipped block byte is caught by the content checksum.
    let mut lz4 = unhex(TEXT_LZ4_FRAME);
    lz4[20] ^= 0xff;
    assert!(matches!(
        decompress_as(Compression::Lz4Frame, &lz4, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // lzop: a flipped payload byte breaks the block Adler-32.
    let mut lzop = unhex(TEXT_LZOP);
    lzop[60] ^= 0xff;
    assert!(matches!(
        decompress_as(Compression::Lzop, &lzop, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // LZ4 legacy: the format has no checksum, but a flipped token byte makes
    // the block decoder see a match offset outside the output.
    let mut legacy = unhex(TEXT_LZ4_LEGACY);
    legacy[8] ^= 0xff;
    assert!(matches!(
        decompress_as(Compression::Lz4Legacy, &legacy, 4096),
        Err(CompressError::Corrupt(_))
    ));
}

// ---------------------------------------------------------------------------
// LZ4
// ---------------------------------------------------------------------------

#[test]
fn lz4_raw_block_and_size_prefixed_variants_decode() {
    let block = unhex(TEXT_LZ4_BLOCK);
    assert_eq!(decompress_lz4_block(&block, TEXT.len()).unwrap(), TEXT);
    assert!(matches!(
        decompress_lz4_block(&block, TEXT.len() - 1),
        Err(CompressError::Corrupt(_)) | Err(CompressError::Truncated)
    ));
    assert!(decompress_lz4_block(&block[..block.len() / 2], TEXT.len()).is_err());

    let mut prefixed = (TEXT.len() as u32).to_le_bytes().to_vec();
    prefixed.extend_from_slice(&block);
    assert_eq!(
        decompress_lz4_block_prepended(&prefixed, TEXT.len()).unwrap(),
        TEXT
    );
    assert!(matches!(
        decompress_lz4_block_prepended(&prefixed, TEXT.len() - 1),
        Err(CompressError::Limit)
    ));
    assert!(matches!(
        decompress_lz4_block_prepended(&prefixed[..3], 4096),
        Err(CompressError::Truncated)
    ));
    let mut lying = (TEXT.len() as u32 + 1).to_le_bytes().to_vec();
    lying.extend_from_slice(&block);
    assert!(decompress_lz4_block_prepended(&lying, 4096).is_err());
    let mut huge = u32::MAX.to_le_bytes().to_vec();
    huge.extend_from_slice(&block);
    assert!(matches!(
        decompress_lz4_block_prepended(&huge, 4096),
        Err(CompressError::Limit)
    ));
}

#[test]
fn lz4_frame_variants_decode() {
    // Content size and content checksum present.
    check(Compression::Lz4Frame, TEXT_LZ4_CSIZE, TEXT);
    // No content checksum.
    check(Compression::Lz4Frame, TEXT_LZ4_NOCRC, TEXT);
    // Block checksums.
    check(Compression::Lz4Frame, TEXT_LZ4_BLOCK_CHECKSUM, TEXT);
    // Written by lz4_flex's own frame encoder.
    check(Compression::Lz4Frame, TEXT_LZ4_FLEX_CSIZE, TEXT);
    // A stored (uncompressed) block.
    check(Compression::Lz4Frame, TEXT_LZ4_STORED, TEXT);
    // Multi-block, independent.
    check(Compression::Lz4Frame, REPEAT_LZ4_MULTI, &repeated());
    // Multi-block, linked: later blocks reference earlier ones.
    check(Compression::Lz4Frame, REPEAT_LZ4_LINKED, &repeated());
    // Linked, block checksums, content size and content checksum.
    check(Compression::Lz4Frame, REPEAT_LZ4_LINKED_ALL, &repeated());
    // LZ4HC produces the same format.
    check(Compression::Lz4Frame, REPEAT_LZ4_HC, &repeated());
}

#[test]
fn lz4_skippable_frames_are_ignored() {
    assert_eq!(detect(&unhex(TEXT_LZ4_SKIP)), Some(Compression::Lz4Frame));
    check(Compression::Lz4Frame, TEXT_LZ4_SKIP, TEXT);
    let mut twice = TEXT.to_vec();
    twice.extend_from_slice(TEXT);
    check(Compression::Lz4Frame, TEXT_LZ4_SKIP2, &twice);
}

#[test]
fn lz4_concatenated_frames_are_joined() {
    let mut data = unhex(TEXT_LZ4_FRAME);
    data.extend_from_slice(&unhex(TEXT_LZ4_FRAME));
    assert_eq!(detect(&data), Some(Compression::Lz4Frame));
    let mut expected = TEXT.to_vec();
    expected.extend_from_slice(TEXT);
    assert_eq!(decompress(&data, 4096).unwrap(), expected);
}

#[test]
fn lz4_legacy_frame_handles_end_markers_and_truncation() {
    let data = unhex(TEXT_LZ4_LEGACY);
    // An explicit zero end marker after the last block is accepted.
    let mut terminated = data.clone();
    terminated.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(decompress(&terminated, 4096).unwrap(), TEXT);
    // A block size that runs past the end of the input is truncation.
    let mut cut = data.clone();
    cut.extend_from_slice(&100u32.to_le_bytes());
    assert!(matches!(
        decompress(&cut, 4096),
        Err(CompressError::Truncated)
    ));
}

#[test]
fn lz4_dictionary_frames_are_unsupported() {
    let data = unhex(TEXT_LZ4_DICTID);
    assert_eq!(detect(&data), Some(Compression::Lz4Frame));
    let error = decompress(&data, 4096).unwrap_err();
    match &error {
        CompressError::PresetDictionary {
            format,
            dictionary_id,
        } => {
            assert_eq!(*format, Compression::Lz4Frame);
            assert_eq!(*dictionary_id, 0x1234_5678);
        }
        other => panic!("expected a preset dictionary error, got {other:?}"),
    }
    // The message names the dictionary id.
    assert!(error.to_string().contains("0x12345678"), "{error}");
}

#[test]
fn lz4_frame_structure_errors_are_rejected() {
    let frame = unhex(TEXT_LZ4_FRAME);

    // Unsupported version bits in FLG.
    let mut bad_version = frame.clone();
    bad_version[4] &= !0xc0;
    assert!(matches!(
        decompress_as(Compression::Lz4Frame, &bad_version, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // Reserved FLG bit.
    let mut reserved = frame.clone();
    reserved[4] |= 0x02;
    assert!(matches!(
        decompress_as(Compression::Lz4Frame, &reserved, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // Reserved BD bits.
    let mut bad_bd = frame.clone();
    bad_bd[5] |= 0x01;
    assert!(matches!(
        decompress_as(Compression::Lz4Frame, &bad_bd, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // A block that claims to be larger than the frame's maximum.
    let mut big_block = frame.clone();
    big_block[7..11].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
    assert!(matches!(
        decompress_as(Compression::Lz4Frame, &big_block, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // Trailing bytes after a complete frame are not another frame.
    let mut trailing = frame.clone();
    trailing.extend_from_slice(b"junk");
    assert!(matches!(
        decompress_as(Compression::Lz4Frame, &trailing, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // A frame cut anywhere is truncated.
    for keep in [
        5,
        7,
        11,
        20,
        frame.len() - 8,
        frame.len() - 4,
        frame.len() - 1,
    ] {
        assert!(
            matches!(
                decompress_as(Compression::Lz4Frame, &frame[..keep], 4096),
                Err(CompressError::Truncated)
            ),
            "cut at {keep}"
        );
    }
}

#[test]
fn lz4_block_api_roundtrips() {
    let block = unhex(TEXT_LZ4_BLOCK);
    assert_eq!(decompress_lz4_block(&block, TEXT.len()).unwrap(), TEXT);
    // A larger buffer is trimmed to the real output.
    assert_eq!(decompress_lz4_block(&block, TEXT.len() + 64).unwrap(), TEXT);
    // A size that is too small is an error, never a panic.
    assert!(matches!(
        decompress_lz4_block(&block, 8),
        Err(CompressError::Corrupt(_))
    ));
    // A block cut inside its length extension is truncated.
    assert!(matches!(
        decompress_lz4_block(&block[..1], TEXT.len()),
        Err(CompressError::Truncated)
    ));
    // A block cut inside its literals is reported as corrupt: the block
    // format has no end marker to tell truncation from a bad length.
    assert!(matches!(
        decompress_lz4_block(&block[..block.len() - 1], TEXT.len()),
        Err(CompressError::Corrupt(_))
    ));
}

#[test]
fn lzop_is_detected_and_decodes() {
    let data = unhex(TEXT_LZOP);
    assert_eq!(detect(&data), Some(Compression::Lzop));
    // The documented spelling of the magic is also accepted.
    assert_eq!(detect(b"lzop"), Some(Compression::Lzop));
    assert_eq!(decompress(&data, 4096).unwrap(), TEXT);
    assert_eq!(Compression::Lzop.label(), "lzop");
    assert_eq!(Compression::Lzop.extension(), "lzo");
}

#[test]
fn lzop_container_variants_decode() {
    check(Compression::Lzop, TEXT_LZOP_STDIN, TEXT);
    // No block checksum.
    check(Compression::Lzop, TEXT_LZOP_NOCHECKSUM, TEXT);
    // CRC-32 block and header checksums.
    check(Compression::Lzop, TEXT_LZOP_CRC32, TEXT);
    // CRC-32 header checksum, no block checksum.
    check(Compression::Lzop, TEXT_LZOP_CRC32_NOCHECKSUM, TEXT);
    // Method 2 (LZO1X-1(15)) and method 3 (LZO1X-999) are LZO1X streams.
    check(Compression::Lzop, TEXT_LZOP_M2, TEXT);
    check(Compression::Lzop, TEXT_LZOP_M3, TEXT);
    // Both block checksum fields (uncompressed, then compressed data).
    check(Compression::Lzop, TEXT_LZOP_ADLER_C, TEXT);
    // One stored block: the stored size equals the uncompressed size.
    check(Compression::Lzop, LCG100_LZOP, &lcg_bytes(100));
    // Two blocks, the first holding 262144 uncompressed bytes.
    check(Compression::Lzop, REPEAT2200_LZOP, &TEXT.repeat(2200));
    // Filtered data needs unfiltering, which is not implemented.
    assert!(matches!(
        decompress_as(Compression::Lzop, &unhex(TEXT_LZOP_FILTER), 4096),
        Err(CompressError::Unsupported(Compression::Lzop))
    ));
}

#[test]
fn lzop_output_limit_is_enforced_across_blocks() {
    let data = unhex(REPEAT2200_LZOP);
    let total = TEXT.len() * 2200;
    assert_eq!(
        decompress_as(Compression::Lzop, &data, total)
            .unwrap()
            .len(),
        total
    );
    // One byte short, in total and at the first block boundary alike.
    for limit in [total - 1, 262_144] {
        assert!(
            matches!(
                decompress_as(Compression::Lzop, &data, limit),
                Err(CompressError::Limit)
            ),
            "limit {limit}"
        );
    }
    assert!(matches!(
        decompress_as(Compression::Lzop, &unhex(TEXT_LZOP_STDIN), TEXT.len() - 1),
        Err(CompressError::Limit)
    ));
}

#[test]
fn lzop_rejects_bad_headers_checksums_and_truncation() {
    let data = unhex(TEXT_LZOP_STDIN);

    // Every proper prefix ends early: in the header, in a block or in the
    // end marker.
    for keep in 0..data.len() {
        assert!(
            matches!(
                decompress_as(Compression::Lzop, &data[..keep], 4096),
                Err(CompressError::Truncated)
            ),
            "cut at {keep}"
        );
    }

    // A wrong magic byte.
    let mut bad_magic = data.clone();
    bad_magic[0] ^= 0xff;
    assert!(matches!(
        decompress_as(Compression::Lzop, &bad_magic, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // The header checksum itself, and a header byte it covers (the mode).
    for offset in [21, 34] {
        let mut bad_header = data.clone();
        bad_header[offset] ^= 0xff;
        assert!(
            matches!(
                decompress_as(Compression::Lzop, &bad_header, 4096),
                Err(CompressError::Corrupt(_))
            ),
            "offset {offset}"
        );
    }

    // The block checksum field (bytes 46..50 of this fixture).
    let mut bad_block_checksum = data.clone();
    bad_block_checksum[49] ^= 0xff;
    assert!(matches!(
        decompress_as(Compression::Lzop, &bad_block_checksum, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // Junk after the end marker, and zero padding after it.
    let mut trailing = data.clone();
    trailing.extend_from_slice(b"junk");
    assert!(matches!(
        decompress_as(Compression::Lzop, &trailing, 4096),
        Err(CompressError::Corrupt(_))
    ));
    let mut padded = data.clone();
    padded.extend_from_slice(&[0, 0, 0, 0, 0]);
    assert_eq!(
        decompress_as(Compression::Lzop, &padded, 4096).unwrap(),
        TEXT
    );

    // Concatenated members are joined.
    let mut twice = data.clone();
    twice.extend_from_slice(&data);
    let mut expected = TEXT.to_vec();
    expected.extend_from_slice(TEXT);
    assert_eq!(
        decompress_as(Compression::Lzop, &twice, 4096).unwrap(),
        expected
    );
}

#[test]
fn lzop_unsupported_method_and_unknown_flags_are_typed() {
    // The stdin fixtures carry a 25-byte covered header (bytes 9..34) and
    // their header checksum at bytes 34..38, so a patched field can be
    // re-checksummed.
    let patch = |offset: usize, byte: u8| {
        let mut data = unhex(TEXT_LZOP_STDIN);
        data[offset] = byte;
        let checksum = adler32(&data[9..34]);
        data[34..38].copy_from_slice(&checksum.to_be_bytes());
        data
    };
    // Method 4 is not an LZO1X method lzop 1.04 writes.
    assert!(matches!(
        decompress_as(Compression::Lzop, &patch(15, 4), 4096),
        Err(CompressError::Unsupported(Compression::Lzop))
    ));
    // `flags` bit 14 is not defined by lzop 1.04.
    assert!(matches!(
        decompress_as(Compression::Lzop, &patch(19, 0x40), 4096),
        Err(CompressError::Corrupt(_))
    ));
}

// ---------------------------------------------------------------------------
// PKWARE DCL Implode/Explode
// ---------------------------------------------------------------------------

#[test]
fn pkware_dcl_reference_stream() {
    // The reference stream from blast.c: 1 KiB dictionary, coded literals.
    let data = unhex("00048224258f807f");
    assert_eq!(decompress_pkware_dcl(&data, 64).unwrap(), b"AIAIAIAIAIAIA");
}

#[test]
fn pkware_dcl_roundtrips() {
    for plain in [Vec::new(), TEXT.to_vec(), repeated()] {
        let packed = compress_pkware_dcl(&plain);
        assert_eq!(
            decompress_pkware_dcl(&packed, plain.len().max(1)).unwrap(),
            plain,
            "roundtrip of {} bytes",
            plain.len()
        );
        // An exact-limit stream succeeds, one byte less is a limit error
        // (an empty stream has nothing to cap).
        if !plain.is_empty() {
            assert!(matches!(
                decompress_pkware_dcl(&packed, plain.len() - 1),
                Err(CompressError::Limit)
            ));
        }
    }
}

#[test]
fn pkware_dcl_rejects_bad_headers() {
    assert!(matches!(
        decompress_pkware_dcl(&[], 4096),
        Err(CompressError::Truncated)
    ));
    // Literal mode is 0 or 1.
    assert!(matches!(
        decompress_pkware_dcl(&[0x02, 0x06, 0x00], 4096),
        Err(CompressError::Corrupt(_))
    ));
    // The dictionary size code is 4, 5 or 6.
    assert!(matches!(
        decompress_pkware_dcl(&[0x00, 0x07, 0x00], 4096),
        Err(CompressError::Corrupt(_))
    ));
    assert!(matches!(
        decompress_pkware_dcl(&[0x00, 0x06], 4096),
        Err(CompressError::Truncated)
    ));
}

#[test]
fn pkware_dcl_rejects_distance_before_start() {
    // Header (uncoded literals, 4 KiB), then a length/distance pair before
    // any literal: length 2 (length symbol 1), distance 1 (distance symbol 0
    // plus six zero bits).
    let mut bits: Vec<u8> = vec![
        1, // length/distance
        1, 0, 1, // length symbol 1
        1, 1, // distance symbol 0
        0, 0, 0, 0, 0, 0, // six low distance bits
    ];
    let mut packed = vec![0x00u8, 0x06];
    let mut byte = 0u8;
    let mut count = 0u32;
    for bit in bits.drain(..) {
        byte |= bit << count;
        count += 1;
        if count == 8 {
            packed.push(byte);
            byte = 0;
            count = 0;
        }
    }
    if count > 0 {
        packed.push(byte);
    }
    match decompress_pkware_dcl(&packed, 4096) {
        Err(CompressError::Corrupt(message)) => assert!(message.contains("distance"), "{message}"),
        other => panic!("expected a corrupt distance error, got {other:?}"),
    }
}

#[test]
fn pkware_dcl_truncation_and_mutation_never_panic() {
    let packed = compress_pkware_dcl(TEXT);
    for keep in 0..packed.len() {
        let _ = decompress_pkware_dcl(&packed[..keep], 4096);
    }
    for offset in 0..packed.len() {
        let mut copy = packed.clone();
        copy[offset] ^= 0xFF;
        let _ = decompress_pkware_dcl(&copy, 4096);
    }
    // A hostile stream of ones decodes a length/distance pair forever unless
    // the decoder bounds it; the limit must stop it.
    let hostile = [0x00u8, 0x06]
        .into_iter()
        .chain(std::iter::repeat(0xFF))
        .take(64)
        .collect::<Vec<u8>>();
    assert!(matches!(
        decompress_pkware_dcl(&hostile, 1024),
        Err(CompressError::Truncated | CompressError::Limit | CompressError::Corrupt(_))
    ));
}

// ---------------------------------------------------------------------------
// LZO1X
// ---------------------------------------------------------------------------

/// Appends `length` bytes copied from `distance` back, the way an LZO match
/// does, to model the expected output of a hand-made stream.
fn extend_match(output: &mut Vec<u8>, distance: usize, length: usize) {
    for _ in 0..length {
        let byte = output[output.len() - distance];
        output.push(byte);
    }
}

#[test]
fn lzo_reference_streams_decode() {
    assert_eq!(
        decompress_lzo(&unhex(TEXT_LZO1X_1), TEXT.len()).unwrap(),
        TEXT
    );
    assert_eq!(
        decompress_lzo(&unhex(TEXT_LZO1X_999), TEXT.len()).unwrap(),
        TEXT
    );
    assert_eq!(decompress_lzo(&unhex(EMPTY_LZO), 0).unwrap(), b"");
    // The expected length is a cap: LZO1X carries no size of its own.
    assert_eq!(decompress_lzo(&unhex(TEXT_LZO1X_1), 4096).unwrap(), TEXT);
}

#[test]
fn lzo_hand_made_streams_decode() {
    // A short first literal run followed by an M2 match.
    assert_eq!(
        decompress_lzo(&unhex(SHORT_FIRST_LZO), 6).unwrap(),
        b"abcccc"
    );

    // The special 3-byte match after a literal run.
    let mut expected = b"ABCDEFG".to_vec();
    extend_match(&mut expected, 7, 0x900 - 7);
    expected.extend_from_slice(b"WXYZ");
    extend_match(&mut expected, 0x801, 3);
    assert_eq!(
        decompress_lzo(&unhex(SPECIAL_M1_LZO), expected.len()).unwrap(),
        expected
    );

    // M4 matches at far distances, with and without the top distance bit.
    let mut expected = b"ABCDEFG".to_vec();
    extend_match(&mut expected, 7, 0x4104 - 7);
    extend_match(&mut expected, 0x4104, 4);
    extend_match(&mut expected, 7, 0x8104 - 0x4108);
    extend_match(&mut expected, 0x8104, 4);
    assert_eq!(
        decompress_lzo(&unhex(M4_LZO), expected.len()).unwrap(),
        expected
    );
    assert!(matches!(
        decompress_lzo(&unhex(M4_LZO), expected.len() - 1),
        Err(CompressError::Limit)
    ));
}

#[test]
fn lzo_rejects_truncated_corrupt_and_overrunning_streams() {
    let stream = unhex(TEXT_LZO1X_1);
    // Every proper prefix is truncated: the end marker comes last.
    for keep in 0..stream.len() {
        assert!(
            matches!(
                decompress_lzo(&stream[..keep], 4096),
                Err(CompressError::Truncated)
            ),
            "cut at {keep}"
        );
    }

    // One byte short of the output, and a hostile cap.
    assert!(matches!(
        decompress_lzo(&stream, TEXT.len() - 1),
        Err(CompressError::Limit)
    ));
    assert!(matches!(
        decompress_lzo(&stream, 0),
        Err(CompressError::Limit)
    ));
    assert!(matches!(
        decompress_lzo(&unhex(EMPTY_LZO), usize::MAX),
        Err(CompressError::Limit)
    ));

    // Trailing bytes after the end marker.
    let mut trailing = stream.clone();
    trailing.push(0);
    assert!(matches!(
        decompress_lzo(&trailing, 4096),
        Err(CompressError::Corrupt(_))
    ));

    // A match offset cut in half.
    assert!(matches!(
        decompress_lzo(&[0x01, b'a', b'b', b'c', b'd', 0x20, 0x00], 4096),
        Err(CompressError::Truncated)
    ));

    // A match reaching before the start of the 3 bytes of output.
    assert!(matches!(
        decompress_lzo(&[0x14, b'a', b'b', b'c', 0x21, 0xf0, 0xff], 4096),
        Err(CompressError::Corrupt(_))
    ));

    // A literal run whose extension bytes claim gigabytes.
    let mut hostile = vec![0x00];
    hostile.extend(std::iter::repeat_n(0x00, 64));
    hostile.push(0xff);
    assert!(matches!(
        decompress_lzo(&hostile, 4096),
        Err(CompressError::Limit)
    ));

    // A match whose length extension claims gigabytes.
    let mut hostile = vec![0x01, b'a', b'b', b'c', b'd', 0x20];
    hostile.extend(std::iter::repeat_n(0x00, 64));
    hostile.extend_from_slice(&[0xff, 0x00, 0x00]);
    assert!(matches!(
        decompress_lzo(&hostile, 64),
        Err(CompressError::Limit)
    ));

    // Empty input has no first byte.
    assert!(matches!(
        decompress_lzo(&[], 16),
        Err(CompressError::Truncated)
    ));
}

#[test]
fn lzo_mutations_never_panic() {
    let stream = unhex(TEXT_LZO1X_999);
    for offset in 0..stream.len() {
        let mut copy = stream.clone();
        copy[offset] ^= 0xff;
        let _ = decompress_lzo(&copy, 4096);
    }
    // Arbitrary pseudo-random input with arbitrary caps.
    let mut state = 0x2545_f491u32;
    for length in 0..256 {
        let data: Vec<u8> = (0..length)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        let _ = decompress_lzo(&data, length * 7);
        let _ = decompress_lzo(&data, 4096);
    }
}

#[test]
fn lzo1x_variant_decodes_through_decompress_as() {
    // The liblzo2 2.10 streams and hand-made streams above, reached through
    // the Compression::Lzo1x dispatch rather than decompress_lzo directly.
    assert_eq!(Compression::Lzo1x.label(), "lzo1x");
    assert_eq!(Compression::Lzo1x.extension(), "lzo");
    // Raw LZO1X has no magic, so detection never names it; a caller asks
    // for it with decompress_as, as with raw DEFLATE.
    assert_eq!(detect(&unhex(TEXT_LZO1X_1)), None);
    assert_eq!(
        decompress_as(Compression::Lzo1x, &unhex(TEXT_LZO1X_1), TEXT.len()).unwrap(),
        TEXT
    );
    assert_eq!(
        decompress_as(Compression::Lzo1x, &unhex(TEXT_LZO1X_999), TEXT.len()).unwrap(),
        TEXT
    );
    assert_eq!(
        decompress_as(Compression::Lzo1x, &unhex(SHORT_FIRST_LZO), 6).unwrap(),
        b"abcccc"
    );
    assert_eq!(
        decompress_as(Compression::Lzo1x, &unhex(EMPTY_LZO), 0).unwrap(),
        b""
    );
    // A limit past the decoder's own ceiling is clamped, not rejected.
    assert_eq!(
        decompress_as(Compression::Lzo1x, &unhex(EMPTY_LZO), usize::MAX).unwrap(),
        b""
    );

    // The caller's limit is enforced, and hostile input is a typed error.
    assert!(matches!(
        decompress_as(Compression::Lzo1x, &unhex(TEXT_LZO1X_1), TEXT.len() - 1),
        Err(CompressError::Limit)
    ));
    assert!(matches!(
        decompress_as(Compression::Lzo1x, &[], 16),
        Err(CompressError::Truncated)
    ));
    let stream = unhex(TEXT_LZO1X_1);
    assert!(matches!(
        decompress_as(Compression::Lzo1x, &stream[..stream.len() - 1], 4096),
        Err(CompressError::Truncated)
    ));
    let mut trailing = stream;
    trailing.push(0);
    assert!(matches!(
        decompress_as(Compression::Lzo1x, &trailing, 4096),
        Err(CompressError::Corrupt(_))
    ));
}

// ---------------------------------------------------------------------------
// Snappy
// ---------------------------------------------------------------------------

/// The Snappy preamble: uncompressed length as a varint.
fn snappy_varint(mut value: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// One Snappy literal element for `literal`, in the length tier its size
/// needs.
fn snappy_literal(stream: &mut Vec<u8>, literal: &[u8]) {
    let length = literal.len() - 1;
    if length < 60 {
        stream.push((length as u8) << 2);
    } else if length < 256 {
        stream.push(60 << 2);
        stream.push(length as u8);
    } else if length < 65536 {
        stream.push(61 << 2);
        stream.extend_from_slice(&(length as u16).to_le_bytes());
    } else {
        stream.push(62 << 2);
        stream.extend_from_slice(&(length as u32).to_le_bytes()[..3]);
    }
    stream.extend_from_slice(literal);
}

#[test]
fn snappy_decodes_fixtures() {
    assert_eq!(
        decompress_snappy(&unhex(TEXT_SNAPPY), TEXT.len()).unwrap(),
        TEXT
    );
    assert_eq!(
        decompress_snappy(&unhex(REPEAT40_SNAPPY), TEXT.len() * 40).unwrap(),
        TEXT.repeat(40)
    );
    assert_eq!(
        decompress_as(Compression::Snappy, &unhex(TEXT_SNAPPY), TEXT.len()).unwrap(),
        TEXT
    );
    assert_eq!(Compression::Snappy.label(), "snappy");
    assert_eq!(Compression::Snappy.extension(), "snappy");
    // A raw Snappy block has no magic, so detection never names it.
    assert_eq!(detect(&unhex(TEXT_SNAPPY)), None);

    // Every proper prefix of the fixture ends early: truncated, never a
    // short output or a panic.
    let stream = unhex(TEXT_SNAPPY);
    for end in 0..stream.len() {
        assert!(
            matches!(
                decompress_snappy(&stream[..end], 4096),
                Err(CompressError::Truncated)
            ),
            "prefix {end}"
        );
    }
}

#[test]
fn snappy_hand_encoded_elements() {
    // The empty block: a zero preamble and no elements.
    assert_eq!(decompress_snappy(&[0x00], 0).unwrap(), b"");
    // Short literals, the length carried in the tag itself.
    assert_eq!(decompress_snappy(&[0x01, 0x00, b'a'], 1).unwrap(), b"a");
    assert_eq!(
        decompress_snappy(&[0x05, 0x10, b'h', b'e', b'l', b'l', b'o'], 5).unwrap(),
        b"hello"
    );
    // Literals in each extended-length tier (1, 2 and 3 extra bytes).
    for length in [61usize, 300, 70_000] {
        let plain: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        let mut stream = snappy_varint(length);
        snappy_literal(&mut stream, &plain);
        assert_eq!(decompress_snappy(&stream, length).unwrap(), plain);
    }

    // Copy with a 1-byte offset, overlapping its own output: "abc" grown by
    // a 9-byte copy at offset 3.
    assert_eq!(
        decompress_snappy(&[0x0c, 0x08, b'a', b'b', b'c', 0x15, 0x03], 12).unwrap(),
        b"abcabcabcabc"
    );
    // The same copy kind at an offset above 255, its high bits in the tag:
    // 300 pattern bytes, then 4 more copied from the start.
    let plain300: Vec<u8> = (0..300).map(|index| (index % 251) as u8).collect();
    let mut stream = snappy_varint(304);
    snappy_literal(&mut stream, &plain300);
    stream.extend_from_slice(&[0x21, 44]);
    let mut expected = plain300.clone();
    expected.extend_from_slice(&plain300[..4]);
    assert_eq!(decompress_snappy(&stream, 304).unwrap(), expected);

    // Copy with a 2-byte offset, period 1 and maximum length 64.
    assert_eq!(
        decompress_snappy(&[0x40, 0x00, b'a', 0xfa, 0x01, 0x00], 64).unwrap(),
        vec![b'a'; 64]
    );
    assert_eq!(
        decompress_snappy(&[0x44, 0x0c, b'a', b'b', b'c', b'd', 0xfe, 0x04, 0x00], 68).unwrap(),
        b"abcd".repeat(17)
    );
    // An offset exactly the output length copies from the very start.
    assert_eq!(
        decompress_snappy(&[0x04, 0x04, b'a', b'b', 0x06, 0x02, 0x00], 4).unwrap(),
        b"abab"
    );

    // Copy with a 4-byte offset past u16 range: 70,000 pattern bytes, then
    // 10 more copied from offset 66,000.
    let plain: Vec<u8> = (0..70_000).map(|index| (index % 251) as u8).collect();
    let mut stream = snappy_varint(70_010);
    snappy_literal(&mut stream, &plain);
    stream.push(0x27);
    stream.extend_from_slice(&66_000u32.to_le_bytes());
    let mut expected = plain.clone();
    expected.extend_from_slice(&plain[4_000..4_010]);
    assert_eq!(decompress_snappy(&stream, 70_010).unwrap(), expected);
}

#[test]
fn snappy_rejects_bad_streams() {
    let truncated: &[&[u8]] = &[
        &[],
        &[0x80],
        &[0x04, 0x0c, b'A'],
        &[0x08, 0x0c, b'A', b'B', b'C', b'D'],
        &[0x64, 0xf0],
        &[0x08, 0x00, b'a', 0x0e, 0x01],
    ];
    for stream in truncated {
        assert!(
            matches!(
                decompress_snappy(stream, 4096),
                Err(CompressError::Truncated)
            ),
            "{stream:02x?}"
        );
    }

    let corrupt: &[&[u8]] = &[
        // A preamble that does not fit in 32 bits.
        &[0x80, 0x80, 0x80, 0x80, 0x10],
        &[0xff, 0xff, 0xff, 0xff, 0x7f],
        // A literal past the declared length.
        &[0x02, 0x0c, b'A', b'B', b'C', b'D'],
        // A copy past the declared length.
        &[0x04, 0x04, b'a', b'b', 0x0e, 0x02, 0x00],
        // Trailing bytes after the declared length is produced.
        &[0x01, 0x00, b'a', 0x00],
        // Copy offsets of zero, and past the output produced so far, in
        // each of the three copy kinds.
        &[0x05, 0x00, b'a', 0x01, 0x00],
        &[0x06, 0x04, b'a', b'b', 0x01, 0x03],
        &[0x05, 0x00, b'a', 0x0e, 0x00, 0x00],
        &[0x06, 0x04, b'a', b'b', 0x0e, 0x03, 0x00],
        &[0x05, 0x00, b'a', 0x0f, 0x00, 0x00, 0x00, 0x00],
        &[0x06, 0x04, b'a', b'b', 0x0f, 0x03, 0x00, 0x00, 0x00],
    ];
    for stream in corrupt {
        assert!(
            matches!(
                decompress_snappy(stream, 4096),
                Err(CompressError::Corrupt(_))
            ),
            "{stream:02x?}"
        );
    }

    // The caller's limit is enforced against the preamble, before any
    // allocation sized by the stream.
    assert!(matches!(
        decompress_snappy(&unhex(TEXT_SNAPPY), TEXT.len() - 1),
        Err(CompressError::Limit)
    ));
    assert!(matches!(
        decompress_as(Compression::Snappy, &unhex(TEXT_SNAPPY), TEXT.len() - 1),
        Err(CompressError::Limit)
    ));
    assert!(matches!(
        decompress_snappy(&[0xff, 0xff, 0xff, 0xff, 0x0f], 4096),
        Err(CompressError::Limit)
    ));
}
