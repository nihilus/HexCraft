//! Integration tests for the DEFLATE (RFC 1951), zlib (RFC 1950) and gzip
//! (RFC 1952) decoder.
//!
//! Every compressed fixture was generated with python3's zlib/gzip modules as
//! noted above its constant; the plaintext is embedded or reconstructed and
//! compared exactly. Streams that must be rejected are either truncated or
//! corrupted fixtures, or bit-level streams built by [`BitWriter`].

use hexcraft::checksums::Algorithm;
use hexcraft::inflate::{
    InflateError, MAX_OUTPUT_SIZE, gunzip_members, gzip_decompress, inflate, inflate_with_limit,
    zlib_decompress,
};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const TEXT: &[u8] = b"Hello, HexCraft! The quick brown fox jumps over the lazy dog.\nHello, HexCraft! The quick brown fox jumps over the lazy dog.\n";

// python3: raw deflate of TEXT (level 6, wbits=-15).
const TEXT_RAW: &str = "
    f348cdc9c9d751f048ad702e4a4c2b515408c94855282ccd4cce56482aca2fcf5348cbaf
    50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb717950a41b00
";

// python3: zlib.compress(TEXT).
const TEXT_ZLIB: &str = "
    789cf348cdc9c9d751f048ad702e4a4c2b515408c94855282ccd4cce56482aca2fcf5348
    cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb717950a41b0096342b4f
";

// python3: gzip.compress(TEXT, mtime=0).
const TEXT_GZIP: &str = "
    1f8b0800000000000203f348cdc9c9d751f048ad702e4a4c2b515408c94855282ccd4cce
    56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb7179
    50a41b00fa8043497c000000
";

// python3: raw deflate of b"".
const EMPTY_RAW: &str = "
    0300
";

// python3: zlib.compress(b"").
const EMPTY_ZLIB: &str = "
    789c030000000001
";

// python3: gzip.compress(b"", mtime=0).
const EMPTY_GZIP: &str = "
    1f8b080000000000020303000000000000000000
";

// A 256-byte pseudo-random block: an LCG (seed 0x12345678,
// state = state * 1664525 + 1013904223 mod 2^32) keeping the high byte.
const LARGE_BLOCK: &str = "
    75cd254b84e2eaf2a68120674334b26e4be2995473767ff1cc75998d1eabcedb9739656e
    ca98c3710b6efa89a43b2f146e3b1a47c51424caf617e8dc823a1a1ce60a1687c941a33e
    afbba02896f3b08a2d4f181f71d3644df1158581ff767bdb9408cb99a2a83c03251dadbc
    2b63ffc09f5e576a9998424b71dd79c0e9c14c70186ff63df949623dc63c1ed377c68af8
    1c1f7d49e0fbe66ef1d236ee95b08e892dedf09df4580d40adb5530c928b63ca41bb1372
    72489831af4a8e775e0be327d2a5f67940ba5b30bb17131c99553f21efcf892efc7ecae6
    ae90b8d9a3d0949f4a3128260c098c0993e886cdacfa783c4b6c305cae510cafb2e24fa7
    c5308d99
";

// python3: zlib.compress(LARGE_BLOCK * 4096, 9) - 1 MiB of input.
const LARGE_ZLIB: &str = "
    78daedcfdd6b0c000000f0072f66e769636bcd46192b8d5b49b11b1b0f6c474b88a23d18
    29e9b8699b2534f9e8c69618760f9acc57b18f564ae661d2568ea1ed49a334758df23174
    316afe08afbfdf7ff0ab1b2e089f1afff4fd76d3fc7deb96f745c2e3f1ad87eb4f4cbea8
    8bb7e4dd7b397675e5de48a2fd69343d3215bb59b22c335292b37e307361229535f1f6e4
    aa9cdce4acb9679f9577aeeee9bf5e78e5476f735155767e7474cfa6c939a79ba6eb8f8e
    b5cd7c1ebf713734a3605ed7e32535d3031dd5dbf7c7dbd786a3ef1a073e3ed97828fb60
    aaf477c5eed2a150de68c350f3afdcfc6315efff242393232bbe5cee6d8d157dfe76ede7
    8ed9655d0fb6042e9eab4994f767d4d66e682feea96c6da84effb078e456aab1ecd1ce60
    7f56466e7cdb9a055f5fc596fe3d9e48765f78f8a6f3755b476571e1a240daf9b44b1367
    86ef4f1d09850f0477756f0ef4f48d57dd190cb6c4ebfcfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd
    fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfffbff0ff21987d4
";

// python3: raw deflate of b"abcdefghij" * 10000.
const REPETITIVE_RAW: &str = "
    edc6490100200800b0ac7820da3f8035786cafc5986be7a9fbc2cccccccccccccccccccc
    cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
    cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
    cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
    cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
    cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
    cccccc9aed03
";

// python3: raw deflate of b"stored block payload: no compression at all. " * 20
// with level 0, which emits stored blocks.
const STORED_RAW: &str = "
    0184037bfc73746f72656420626c6f636b207061796c6f61643a206e6f20636f6d707265
    7373696f6e20617420616c6c2e2073746f72656420626c6f636b207061796c6f61643a20
    6e6f20636f6d7072657373696f6e20617420616c6c2e2073746f72656420626c6f636b20
    7061796c6f61643a206e6f20636f6d7072657373696f6e20617420616c6c2e2073746f72
    656420626c6f636b207061796c6f61643a206e6f20636f6d7072657373696f6e20617420
    616c6c2e2073746f72656420626c6f636b207061796c6f61643a206e6f20636f6d707265
    7373696f6e20617420616c6c2e2073746f72656420626c6f636b207061796c6f61643a20
    6e6f20636f6d7072657373696f6e20617420616c6c2e2073746f72656420626c6f636b20
    7061796c6f61643a206e6f20636f6d7072657373696f6e20617420616c6c2e2073746f72
    656420626c6f636b207061796c6f61643a206e6f20636f6d7072657373696f6e20617420
    616c6c2e2073746f72656420626c6f636b207061796c6f61643a206e6f20636f6d707265
    7373696f6e20617420616c6c2e2073746f72656420626c6f636b207061796c6f61643a20
    6e6f20636f6d7072657373696f6e20617420616c6c2e2073746f72656420626c6f636b20
    7061796c6f61643a206e6f20636f6d7072657373696f6e20617420616c6c2e2073746f72
    656420626c6f636b207061796c6f61643a206e6f20636f6d7072657373696f6e20617420
    616c6c2e2073746f72656420626c6f636b207061796c6f61643a206e6f20636f6d707265
    7373696f6e20617420616c6c2e2073746f72656420626c6f636b207061796c6f61643a20
    6e6f20636f6d7072657373696f6e20617420616c6c2e2073746f72656420626c6f636b20
    7061796c6f61643a206e6f20636f6d7072657373696f6e20617420616c6c2e2073746f72
    656420626c6f636b207061796c6f61643a206e6f20636f6d7072657373696f6e20617420
    616c6c2e2073746f72656420626c6f636b207061796c6f61643a206e6f20636f6d707265
    7373696f6e20617420616c6c2e2073746f72656420626c6f636b207061796c6f61643a20
    6e6f20636f6d7072657373696f6e20617420616c6c2e2073746f72656420626c6f636b20
    7061796c6f61643a206e6f20636f6d7072657373696f6e20617420616c6c2e2073746f72
    656420626c6f636b207061796c6f61643a206e6f20636f6d7072657373696f6e20617420
    616c6c2e20
";

// UTF-8 of "fixed Huffman: ✓ ñ é 日本語 🦀 abcabcabc 0123456789 " * 4, which
// uses 9-bit literal codes for the non-ASCII bytes.
const FIXED_PLAIN: &str = "
    666978656420487566666d616e3a20e29c9320c3b120c3a920e697a5e69cace8aa9e20f0
    9fa68020616263616263616263203031323334353637383920666978656420487566666d
    616e3a20e29c9320c3b120c3a920e697a5e69cace8aa9e20f09fa6802061626361626361
    6263203031323334353637383920666978656420487566666d616e3a20e29c9320c3b120
    c3a920e697a5e69cace8aa9e20f09fa68020616263616263616263203031323334353637
    383920666978656420487566666d616e3a20e29c9320c3b120c3a920e697a5e69cace8aa
    9e20f09fa68020616263616263616263203031323334353637383920
";

// python3: raw deflate with strategy Z_FIXED, which forces fixed Huffman codes.
const FIXED_RAW: &str = "
    4bcbac484d51f0284d4bcb4dccb352783467b2c2e18d0a87572a3c9bbef4d99c352f56cd
    53f8307f598342625232042918181a199b989a995b582aa40d4dcd00
";

// 60 numbered lines plus bytes(range(256)) * 4.
const DYNAMIC_PLAIN: &str = "
    6c696e65203030303a20486578437261667420696e666c617465732064796e616d696320
    487566666d616e20626c6f636b732077697468203020636f6465206c656e677468732061
    6e642064697374616e636520302e0a6c696e65203030313a20486578437261667420696e
    666c617465732064796e616d696320487566666d616e20626c6f636b7320776974682031
    20636f6465206c656e6774687320616e642064697374616e636520312e0a6c696e652030
    30323a20486578437261667420696e666c617465732064796e616d696320487566666d61
    6e20626c6f636b732077697468203220636f6465206c656e6774687320616e6420646973
    74616e636520322e0a6c696e65203030333a20486578437261667420696e666c61746573
    2064796e616d696320487566666d616e20626c6f636b732077697468203320636f646520
    6c656e6774687320616e642064697374616e636520332e0a6c696e65203030343a204865
    78437261667420696e666c617465732064796e616d696320487566666d616e20626c6f63
    6b732077697468203420636f6465206c656e6774687320616e642064697374616e636520
    342e0a6c696e65203030353a20486578437261667420696e666c617465732064796e616d
    696320487566666d616e20626c6f636b732077697468203520636f6465206c656e677468
    7320616e642064697374616e636520352e0a6c696e65203030363a204865784372616674
    20696e666c617465732064796e616d696320487566666d616e20626c6f636b7320776974
    68203620636f6465206c656e6774687320616e642064697374616e636520362e0a6c696e
    65203030373a20486578437261667420696e666c617465732064796e616d696320487566
    666d616e20626c6f636b732077697468203720636f6465206c656e6774687320616e6420
    64697374616e636520372e0a6c696e65203030383a20486578437261667420696e666c61
    7465732064796e616d696320487566666d616e20626c6f636b732077697468203820636f
    6465206c656e6774687320616e642064697374616e636520382e0a6c696e65203030393a
    20486578437261667420696e666c617465732064796e616d696320487566666d616e2062
    6c6f636b732077697468203920636f6465206c656e6774687320616e642064697374616e
    636520392e0a6c696e65203031303a20486578437261667420696e666c61746573206479
    6e616d696320487566666d616e20626c6f636b73207769746820313020636f6465206c65
    6e6774687320616e642064697374616e63652031302e0a6c696e65203031313a20486578
    437261667420696e666c617465732064796e616d696320487566666d616e20626c6f636b
    73207769746820313120636f6465206c656e6774687320616e642064697374616e636520
    31312e0a6c696e65203031323a20486578437261667420696e666c617465732064796e61
    6d696320487566666d616e20626c6f636b73207769746820313220636f6465206c656e67
    74687320616e642064697374616e63652031322e0a6c696e65203031333a204865784372
    61667420696e666c617465732064796e616d696320487566666d616e20626c6f636b7320
    7769746820313320636f6465206c656e6774687320616e642064697374616e6365203133
    2e0a6c696e65203031343a20486578437261667420696e666c617465732064796e616d69
    6320487566666d616e20626c6f636b73207769746820313420636f6465206c656e677468
    7320616e642064697374616e63652031342e0a6c696e65203031353a2048657843726166
    7420696e666c617465732064796e616d696320487566666d616e20626c6f636b73207769
    746820313520636f6465206c656e6774687320616e642064697374616e63652031352e0a
    6c696e65203031363a20486578437261667420696e666c617465732064796e616d696320
    487566666d616e20626c6f636b732077697468203020636f6465206c656e677468732061
    6e642064697374616e63652031362e0a6c696e65203031373a2048657843726166742069
    6e666c617465732064796e616d696320487566666d616e20626c6f636b73207769746820
    3120636f6465206c656e6774687320616e642064697374616e63652031372e0a6c696e65
    203031383a20486578437261667420696e666c617465732064796e616d69632048756666
    6d616e20626c6f636b732077697468203220636f6465206c656e6774687320616e642064
    697374616e63652031382e0a6c696e65203031393a20486578437261667420696e666c61
    7465732064796e616d696320487566666d616e20626c6f636b732077697468203320636f
    6465206c656e6774687320616e642064697374616e63652031392e0a6c696e6520303230
    3a20486578437261667420696e666c617465732064796e616d696320487566666d616e20
    626c6f636b732077697468203420636f6465206c656e6774687320616e64206469737461
    6e63652032302e0a6c696e65203032313a20486578437261667420696e666c6174657320
    64796e616d696320487566666d616e20626c6f636b732077697468203520636f6465206c
    656e6774687320616e642064697374616e63652032312e0a6c696e65203032323a204865
    78437261667420696e666c617465732064796e616d696320487566666d616e20626c6f63
    6b732077697468203620636f6465206c656e6774687320616e642064697374616e636520
    32322e0a6c696e65203032333a20486578437261667420696e666c617465732064796e61
    6d696320487566666d616e20626c6f636b732077697468203720636f6465206c656e6774
    687320616e642064697374616e63652032332e0a6c696e65203032343a20486578437261
    667420696e666c617465732064796e616d696320487566666d616e20626c6f636b732077
    697468203820636f6465206c656e6774687320616e642064697374616e63652032342e0a
    6c696e65203032353a20486578437261667420696e666c617465732064796e616d696320
    487566666d616e20626c6f636b732077697468203920636f6465206c656e677468732061
    6e642064697374616e63652032352e0a6c696e65203032363a2048657843726166742069
    6e666c617465732064796e616d696320487566666d616e20626c6f636b73207769746820
    313020636f6465206c656e6774687320616e642064697374616e63652032362e0a6c696e
    65203032373a20486578437261667420696e666c617465732064796e616d696320487566
    666d616e20626c6f636b73207769746820313120636f6465206c656e6774687320616e64
    2064697374616e63652032372e0a6c696e65203032383a20486578437261667420696e66
    6c617465732064796e616d696320487566666d616e20626c6f636b732077697468203132
    20636f6465206c656e6774687320616e642064697374616e63652032382e0a6c696e6520
    3032393a20486578437261667420696e666c617465732064796e616d696320487566666d
    616e20626c6f636b73207769746820313320636f6465206c656e6774687320616e642064
    697374616e636520302e0a6c696e65203033303a20486578437261667420696e666c6174
    65732064796e616d696320487566666d616e20626c6f636b73207769746820313420636f
    6465206c656e6774687320616e642064697374616e636520312e0a6c696e65203033313a
    20486578437261667420696e666c617465732064796e616d696320487566666d616e2062
    6c6f636b73207769746820313520636f6465206c656e6774687320616e64206469737461
    6e636520322e0a6c696e65203033323a20486578437261667420696e666c617465732064
    796e616d696320487566666d616e20626c6f636b732077697468203020636f6465206c65
    6e6774687320616e642064697374616e636520332e0a6c696e65203033333a2048657843
    7261667420696e666c617465732064796e616d696320487566666d616e20626c6f636b73
    2077697468203120636f6465206c656e6774687320616e642064697374616e636520342e
    0a6c696e65203033343a20486578437261667420696e666c617465732064796e616d6963
    20487566666d616e20626c6f636b732077697468203220636f6465206c656e6774687320
    616e642064697374616e636520352e0a6c696e65203033353a2048657843726166742069
    6e666c617465732064796e616d696320487566666d616e20626c6f636b73207769746820
    3320636f6465206c656e6774687320616e642064697374616e636520362e0a6c696e6520
    3033363a20486578437261667420696e666c617465732064796e616d696320487566666d
    616e20626c6f636b732077697468203420636f6465206c656e6774687320616e64206469
    7374616e636520372e0a6c696e65203033373a20486578437261667420696e666c617465
    732064796e616d696320487566666d616e20626c6f636b732077697468203520636f6465
    206c656e6774687320616e642064697374616e636520382e0a6c696e65203033383a2048
    6578437261667420696e666c617465732064796e616d696320487566666d616e20626c6f
    636b732077697468203620636f6465206c656e6774687320616e642064697374616e6365
    20392e0a6c696e65203033393a20486578437261667420696e666c617465732064796e61
    6d696320487566666d616e20626c6f636b732077697468203720636f6465206c656e6774
    687320616e642064697374616e63652031302e0a6c696e65203034303a20486578437261
    667420696e666c617465732064796e616d696320487566666d616e20626c6f636b732077
    697468203820636f6465206c656e6774687320616e642064697374616e63652031312e0a
    6c696e65203034313a20486578437261667420696e666c617465732064796e616d696320
    487566666d616e20626c6f636b732077697468203920636f6465206c656e677468732061
    6e642064697374616e63652031322e0a6c696e65203034323a2048657843726166742069
    6e666c617465732064796e616d696320487566666d616e20626c6f636b73207769746820
    313020636f6465206c656e6774687320616e642064697374616e63652031332e0a6c696e
    65203034333a20486578437261667420696e666c617465732064796e616d696320487566
    666d616e20626c6f636b73207769746820313120636f6465206c656e6774687320616e64
    2064697374616e63652031342e0a6c696e65203034343a20486578437261667420696e66
    6c617465732064796e616d696320487566666d616e20626c6f636b732077697468203132
    20636f6465206c656e6774687320616e642064697374616e63652031352e0a6c696e6520
    3034353a20486578437261667420696e666c617465732064796e616d696320487566666d
    616e20626c6f636b73207769746820313320636f6465206c656e6774687320616e642064
    697374616e63652031362e0a6c696e65203034363a20486578437261667420696e666c61
    7465732064796e616d696320487566666d616e20626c6f636b7320776974682031342063
    6f6465206c656e6774687320616e642064697374616e63652031372e0a6c696e65203034
    373a20486578437261667420696e666c617465732064796e616d696320487566666d616e
    20626c6f636b73207769746820313520636f6465206c656e6774687320616e6420646973
    74616e63652031382e0a6c696e65203034383a20486578437261667420696e666c617465
    732064796e616d696320487566666d616e20626c6f636b732077697468203020636f6465
    206c656e6774687320616e642064697374616e63652031392e0a6c696e65203034393a20
    486578437261667420696e666c617465732064796e616d696320487566666d616e20626c
    6f636b732077697468203120636f6465206c656e6774687320616e642064697374616e63
    652032302e0a6c696e65203035303a20486578437261667420696e666c61746573206479
    6e616d696320487566666d616e20626c6f636b732077697468203220636f6465206c656e
    6774687320616e642064697374616e63652032312e0a6c696e65203035313a2048657843
    7261667420696e666c617465732064796e616d696320487566666d616e20626c6f636b73
    2077697468203320636f6465206c656e6774687320616e642064697374616e6365203232
    2e0a6c696e65203035323a20486578437261667420696e666c617465732064796e616d69
    6320487566666d616e20626c6f636b732077697468203420636f6465206c656e67746873
    20616e642064697374616e63652032332e0a6c696e65203035333a204865784372616674
    20696e666c617465732064796e616d696320487566666d616e20626c6f636b7320776974
    68203520636f6465206c656e6774687320616e642064697374616e63652032342e0a6c69
    6e65203035343a20486578437261667420696e666c617465732064796e616d6963204875
    66666d616e20626c6f636b732077697468203620636f6465206c656e6774687320616e64
    2064697374616e63652032352e0a6c696e65203035353a20486578437261667420696e66
    6c617465732064796e616d696320487566666d616e20626c6f636b732077697468203720
    636f6465206c656e6774687320616e642064697374616e63652032362e0a6c696e652030
    35363a20486578437261667420696e666c617465732064796e616d696320487566666d61
    6e20626c6f636b732077697468203820636f6465206c656e6774687320616e6420646973
    74616e63652032372e0a6c696e65203035373a20486578437261667420696e666c617465
    732064796e616d696320487566666d616e20626c6f636b732077697468203920636f6465
    206c656e6774687320616e642064697374616e63652032382e0a6c696e65203035383a20
    486578437261667420696e666c617465732064796e616d696320487566666d616e20626c
    6f636b73207769746820313020636f6465206c656e6774687320616e642064697374616e
    636520302e0a6c696e65203035393a20486578437261667420696e666c61746573206479
    6e616d696320487566666d616e20626c6f636b73207769746820313120636f6465206c65
    6e6774687320616e642064697374616e636520312e0a000102030405060708090a0b0c0d
    0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031
    32333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455
    565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70717273747576777879
    7a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d
    9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1
    c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5
    e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00010203040506070809
    0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d
    2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f5051
    52535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475
    767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f90919293949596979899
    9a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbd
    bebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1
    e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405
    060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829
    2a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d
    4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071
    72737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495
    969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9
    babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdd
    dedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0001
    02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425
    262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40414243444546474849
    4a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d
    6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f9091
    92939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5
    b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9
    dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfd
    feff
";

// python3: raw deflate of DYNAMIC_PLAIN (level 6), which zlib emits as a
// dynamic Huffman block.
const DYNAMIC_RAW: &str = "
    edd8e57353511005705c8abbc3c3bde4def75e9316a74871774d236d689a4293d2167777
    7777777777777777779961d87c5b7a3ec33f7066eeccfe76cf5ca7c365530c0643801264
    8b098c34db3d8ac365779a3d36b7628d7599c31d162528ca6e0f37bb9460678425ccad44
    3b3ca18a41b144586d8ad3e60af184ba15b3cbaa581d6e8fd965f915e7ebe3fc1d2bd058
    c1c40a8a9568ac646225c5aa68accac4aa14aba1b11a13ab51ac8ec6ea4cac4eb17e68ac
    1f13eb47b14634d6c8c41a29d684c69a985813c5faa3b1fe4cacff9f58012b131c3341ce
    04ee8c8546d2042c4d70d4045913b035c16113a44dc0da04c74d9037017b131c3841e204
    2c8e1d0a22276072ec4c9039019b634782d009181d3b11a44ec2eab88190844ec2e8b879
    90644ec2e6b80d2c899c84c9712b589238098be376b024701206c72d6149de24ec8dddc2
    92c0491c1c274e9238098b63b7b024721226c76e61a2a1e2878e5dc2948bdf39d61ce5c2
    e4b88920192a7ee4e2d2fc54181c370de44285bd71b3402a54981b370a644285b1719340
    2254981ab77ce906a930346ef77a8b9f0643e376afb7f76930346ef77a6b9f86f749b6ec
    10350da7c6b61dc2a6e17d92ad3bc44dc3fb24db77089c86df3776f912390dbf6f6c0326
    741a8c8e1d0a52a7e1e72d4ecd4f87d5b1e798d4e9b03a6e22bccd4f87d5b10d98d0e930
    3af61a93391d36c7366022a7c3e4d8064ce274581cdb80099c0e83631b3079d3f13e19a7
    ef3e1df7f697ffbe78f113244c943849d264c97d52a44c953a4dda74e93364cc94394bd6
    6cd973e4cc953b8f92375ffe02050b152e52b458f112257d4b19845435ddcf68f20f285d
    a66cb9f2152a560aac5ca56ab5a0ea356ad6aa5da76ebdfa0d1a366adca469b3e62d5ab6
    6adda66d3b73b0c56ab387843ada8739c35d111d3a46ba3d519da263623b77e9daad7b8f
    9ebd7af7e9dbafff808183060f193a6cf88891a3468f193b6efc848993264f993a6dfa8c
    99b366cf993b6ffe82858b162f59ba6cf98a95ab56af59bb6efd868d9b366fd9ba6dfb8e
    9dbb76efd9bb6fff8183870e1f397aecf88993a74e9f397beefc858b972e5fb97aedfa8d
    9bb76edfb97beffe83878f1e3f79faecf98b97af5ebf79fbeefd878f9f3e7ff9faedfb8f
    ffeffffffe7ff9fd3f01
";

const NAME_PLAIN: &[u8] = b"gzip member with a file name\n";

// python3: written by gzip.GzipFile(filename="hexcraft.txt", mtime=0), so the
// header carries FNAME ("hexcraft.txt\0").
const GZIP_NAME: &str = "
    1f8b08080000000002ff68657863726166742e747874004bafca2c50c84dcd4d4a2d5228
    cf2cc950485448cbcc4955c84bcc4de502005d8c55951d000000
";

const FIRST: &[u8] = b"first member\n";
const SECOND: &[u8] = b"second member\n";

// python3: gzip.compress(FIRST, mtime=0) + gzip.compress(SECOND, mtime=0).
const CONCAT_GZIP: &str = "
    1f8b08000000000002034bcb2c2a2e51c84dcd4d4a2de20200a7f4850a0d0000001f8b08
    000000000002032b4e4dcecf4b51c84dcd4d4a2de2020036184b0e0e000000
";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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

/// Builds a raw DEFLATE stream bit by bit, LSB-first like the format.
#[derive(Default)]
struct BitWriter {
    data: Vec<u8>,
    current: u8,
    used: u8,
}

impl BitWriter {
    fn bit(&mut self, set: bool) {
        if set {
            self.current |= 1 << self.used;
        }
        self.used += 1;
        if self.used == 8 {
            self.data.push(self.current);
            self.current = 0;
            self.used = 0;
        }
    }

    /// Write an integer LSB-first.
    fn bits(&mut self, value: u32, count: u32) {
        for index in 0..count {
            self.bit((value >> index) & 1 == 1);
        }
    }

    /// Write a canonical Huffman code, which DEFLATE packs MSB-first.
    fn code(&mut self, value: u32, count: u32) {
        for index in (0..count).rev() {
            self.bit((value >> index) & 1 == 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.used > 0 {
            self.data.push(self.current);
        }
        self.data
    }
}

/// Write a symbol in the fixed literal/length code of RFC 1951 §3.2.6.
fn fixed_symbol(writer: &mut BitWriter, symbol: u16) {
    match symbol {
        0..=143 => writer.code(u32::from(symbol) + 0x30, 8),
        144..=255 => writer.code(u32::from(symbol) - 144 + 0x190, 9),
        256..=279 => writer.code(u32::from(symbol) - 256, 7),
        _ => writer.code(u32::from(symbol) - 280 + 0xc0, 8),
    }
}

fn start_fixed_block(writer: &mut BitWriter) {
    writer.bits(1, 1); // BFINAL
    writer.bits(1, 2); // BTYPE = fixed Huffman
}

// ---------------------------------------------------------------------------
// Valid streams
// ---------------------------------------------------------------------------

#[test]
fn empty_streams() {
    assert_eq!(inflate(&unhex(EMPTY_RAW)).unwrap(), Vec::<u8>::new());
    assert_eq!(
        zlib_decompress(&unhex(EMPTY_ZLIB)).unwrap(),
        Vec::<u8>::new()
    );
    assert_eq!(
        gzip_decompress(&unhex(EMPTY_GZIP)).unwrap(),
        Vec::<u8>::new()
    );
    assert_eq!(
        gunzip_members(&unhex(EMPTY_GZIP)).unwrap(),
        vec![Vec::<u8>::new()]
    );
}

#[test]
fn short_text_through_each_wrapper() {
    assert_eq!(inflate(&unhex(TEXT_RAW)).unwrap().as_slice(), TEXT);
    assert_eq!(zlib_decompress(&unhex(TEXT_ZLIB)).unwrap().as_slice(), TEXT);
    assert_eq!(gzip_decompress(&unhex(TEXT_GZIP)).unwrap().as_slice(), TEXT);
}

#[test]
fn one_mebibyte() {
    let plain = unhex(LARGE_BLOCK).repeat(4096);
    assert_eq!(plain.len(), 1024 * 1024);
    assert_eq!(zlib_decompress(&unhex(LARGE_ZLIB)).unwrap(), plain);
}

#[test]
fn highly_repetitive_data() {
    let plain = "abcdefghij".repeat(10_000);
    assert_eq!(inflate(&unhex(REPETITIVE_RAW)).unwrap(), plain.into_bytes());
}

#[test]
fn stored_blocks() {
    let plain = "stored block payload: no compression at all. ".repeat(20);
    assert_eq!(inflate(&unhex(STORED_RAW)).unwrap(), plain.into_bytes());
}

#[test]
fn consecutive_stored_blocks() {
    let mut data = vec![0x00, 0x03, 0x00, 0xfc, 0xff]; // non-final block: "abc"
    data.extend_from_slice(b"abc");
    data.extend_from_slice(&[0x01, 0x02, 0x00, 0xfd, 0xff]); // final block: "de"
    data.extend_from_slice(b"de");
    assert_eq!(inflate(&data).unwrap(), b"abcde");
}

#[test]
fn fixed_huffman() {
    assert_eq!(inflate(&unhex(FIXED_RAW)).unwrap(), unhex(FIXED_PLAIN));
}

#[test]
fn dynamic_huffman() {
    assert_eq!(inflate(&unhex(DYNAMIC_RAW)).unwrap(), unhex(DYNAMIC_PLAIN));
}

#[test]
fn gzip_with_file_name() {
    assert_eq!(
        gzip_decompress(&unhex(GZIP_NAME)).unwrap().as_slice(),
        NAME_PLAIN
    );
}

#[test]
fn gzip_optional_header_fields() {
    // Rebuild a member header with FTEXT, FEXTRA, FCOMMENT and FHCRC set,
    // keeping the deflate data and trailer of TEXT_GZIP.
    let member = unhex(TEXT_GZIP);
    let mut header = vec![
        0x1f,
        0x8b,
        8,
        0x01 | 0x02 | 0x04 | 0x10,
        0,
        0,
        0,
        0,
        0,
        0xff,
    ];
    header.extend_from_slice(&3u16.to_le_bytes());
    header.extend_from_slice(b"abc");
    header.extend_from_slice(b"a comment\0");
    let crc = Algorithm::Crc32.raw(&header);
    let crc = u32::from_be_bytes([crc[0], crc[1], crc[2], crc[3]]);
    header.extend_from_slice(&((crc & 0xffff) as u16).to_le_bytes());
    let hcrc_index = header.len() - 2;
    let mut data = header;
    data.extend_from_slice(&member[10..]);

    assert_eq!(gzip_decompress(&data).unwrap().as_slice(), TEXT);

    data[hcrc_index] ^= 0xff;
    assert!(matches!(
        gzip_decompress(&data),
        Err(InflateError::GzipHeaderChecksumMismatch { .. })
    ));
}

#[test]
fn concatenated_gzip_members() {
    let data = unhex(CONCAT_GZIP);
    assert_eq!(
        gunzip_members(&data).unwrap(),
        vec![FIRST.to_vec(), SECOND.to_vec()]
    );
    let mut expected = FIRST.to_vec();
    expected.extend_from_slice(SECOND);
    assert_eq!(gzip_decompress(&data).unwrap(), expected);
}

#[test]
fn trailing_bytes_after_final_block_are_ignored_by_raw_inflate() {
    let mut data = unhex(TEXT_RAW);
    data.extend_from_slice(b"trailing bytes");
    assert_eq!(inflate(&data).unwrap().as_slice(), TEXT);
}

// ---------------------------------------------------------------------------
// Corrupted streams
// ---------------------------------------------------------------------------

#[test]
fn zlib_bad_adler32() {
    let mut data = unhex(TEXT_ZLIB);
    let last = data.len() - 1;
    data[last] ^= 0xff;
    assert!(matches!(
        zlib_decompress(&data),
        Err(InflateError::ZlibChecksumMismatch { .. })
    ));
}

#[test]
fn gzip_bad_crc32() {
    let mut data = unhex(TEXT_GZIP);
    let crc_index = data.len() - 8;
    data[crc_index] ^= 0xff;
    assert!(matches!(
        gzip_decompress(&data),
        Err(InflateError::GzipChecksumMismatch { .. })
    ));
}

#[test]
fn gzip_bad_isize() {
    let mut data = unhex(TEXT_GZIP);
    let last = data.len() - 1;
    data[last] ^= 0x01;
    assert!(matches!(
        gzip_decompress(&data),
        Err(InflateError::GzipLengthMismatch { .. })
    ));
}

#[test]
fn truncated_streams() {
    let raw = unhex(TEXT_RAW);
    assert!(inflate(&raw[..raw.len() / 2]).is_err());

    let zlib = unhex(TEXT_ZLIB);
    assert_eq!(
        zlib_decompress(&zlib[..zlib.len() - 2]).unwrap_err(),
        InflateError::Truncated
    );

    let gzip = unhex(TEXT_GZIP);
    assert_eq!(
        gzip_decompress(&gzip[..gzip.len() - 4]).unwrap_err(),
        InflateError::Truncated
    );
}

#[test]
fn invalid_block_type() {
    // BFINAL = 1, BTYPE = 3.
    assert_eq!(
        inflate(&[0x07]).unwrap_err(),
        InflateError::InvalidBlockType
    );
}

#[test]
fn stored_length_mismatch() {
    // Stored block with LEN = 5 but NLEN = 0.
    assert_eq!(
        inflate(&[0x01, 0x05, 0x00, 0x00, 0x00]).unwrap_err(),
        InflateError::StoredLengthMismatch { len: 5, nlen: 0 }
    );
}

#[test]
fn distance_too_far_back() {
    let mut writer = BitWriter::default();
    start_fixed_block(&mut writer);
    fixed_symbol(&mut writer, 257); // length 3
    writer.code(0, 5); // distance code 0 => distance 1, with no output yet
    assert_eq!(
        inflate(&writer.finish()).unwrap_err(),
        InflateError::DistanceTooFar {
            distance: 1,
            output_len: 0
        }
    );
}

#[test]
fn reserved_length_symbol() {
    let mut writer = BitWriter::default();
    start_fixed_block(&mut writer);
    fixed_symbol(&mut writer, 286);
    assert_eq!(
        inflate(&writer.finish()).unwrap_err(),
        InflateError::InvalidLengthSymbol(286)
    );
}

#[test]
fn reserved_distance_symbol() {
    let mut writer = BitWriter::default();
    start_fixed_block(&mut writer);
    fixed_symbol(&mut writer, 257); // length 3
    writer.code(30, 5); // reserved distance symbol
    assert_eq!(
        inflate(&writer.finish()).unwrap_err(),
        InflateError::InvalidDistanceSymbol(30)
    );
}

#[test]
fn zlib_header_errors() {
    // Wrong compression method (CM = 9).
    assert!(matches!(
        zlib_decompress(&[0x79, 0x9c]),
        Err(InflateError::ZlibHeader(_))
    ));
    // Window size above 32 KiB (CINFO = 8), with valid check bits.
    assert!(matches!(
        zlib_decompress(&[0x88, 0x1c]),
        Err(InflateError::ZlibHeader(_))
    ));
    // Bad FCHECK.
    assert!(matches!(
        zlib_decompress(&[0x78, 0x9d]),
        Err(InflateError::ZlibHeader(_))
    ));
    // FDICT set: a preset dictionary is required.
    assert!(matches!(
        zlib_decompress(&[0x78, 0x20, 0x00, 0x00, 0x00, 0x00]),
        Err(InflateError::ZlibHeader(_))
    ));
}

// ---------------------------------------------------------------------------
// Malformed Huffman descriptions
// ---------------------------------------------------------------------------

#[test]
fn over_subscribed_code_lengths() {
    let mut writer = BitWriter::default();
    writer.bits(1, 1); // BFINAL
    writer.bits(2, 2); // BTYPE = dynamic
    writer.bits(0, 5); // HLIT = 257
    writer.bits(0, 5); // HDIST = 1
    writer.bits(0, 4); // HCLEN = 4
    // Three code-length symbols of length 1 cannot fit in a binary tree.
    writer.bits(1, 3);
    writer.bits(1, 3);
    writer.bits(1, 3);
    writer.bits(0, 3);
    assert_eq!(
        inflate(&writer.finish()).unwrap_err(),
        InflateError::OverSubscribedHuffman
    );
}

#[test]
fn incomplete_literal_table() {
    let mut writer = BitWriter::default();
    writer.bits(1, 1); // BFINAL
    writer.bits(2, 2); // BTYPE = dynamic
    writer.bits(0, 5); // HLIT = 257
    writer.bits(0, 5); // HDIST = 1
    writer.bits(12, 4); // HCLEN = 16
    // Code-length code lengths for symbols 16, 17, 18, 0, 8, 7, 9, 6, 10, 5,
    // 11, 4, 12, 3, 13, 2: only 0 and 2 are used, one bit each.
    let code_lengths = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for length in code_lengths {
        writer.bits(length, 3);
    }
    // Symbol 2 has code 1, symbol 0 has code 0. Three literal lengths of 2
    // leave one code of that length unused: an incomplete tree.
    writer.code(2, 1);
    writer.code(2, 1);
    writer.code(2, 1);
    for _ in 3..257 {
        writer.code(0, 1);
    }
    writer.code(0, 1); // distance length 0
    assert_eq!(
        inflate(&writer.finish()).unwrap_err(),
        InflateError::IncompleteHuffman
    );
}

#[test]
fn repeat_without_previous_length() {
    let mut writer = BitWriter::default();
    writer.bits(1, 1); // BFINAL
    writer.bits(2, 2); // BTYPE = dynamic
    writer.bits(0, 5); // HLIT = 257
    writer.bits(0, 5); // HDIST = 1
    writer.bits(0, 4); // HCLEN = 4
    writer.bits(1, 3); // symbol 16 has length 1
    writer.bits(0, 3);
    writer.bits(0, 3);
    writer.bits(0, 3);
    writer.code(0, 1); // first code is a repeat of the previous length
    writer.bits(0, 2);
    assert_eq!(
        inflate(&writer.finish()).unwrap_err(),
        InflateError::InvalidRepeat
    );
}

// ---------------------------------------------------------------------------
// Decompression bombs
// ---------------------------------------------------------------------------

/// A fixed-Huffman stream that repeats a distance-1 match of 258 bytes.
fn bomb_stream(matches: usize) -> Vec<u8> {
    let mut writer = BitWriter::default();
    start_fixed_block(&mut writer);
    fixed_symbol(&mut writer, 0); // one literal byte gives the match history
    for _ in 0..matches {
        fixed_symbol(&mut writer, 285); // length 258, no extra bits
        writer.code(0, 5); // distance 1
    }
    fixed_symbol(&mut writer, 256); // end of block
    writer.finish()
}

#[test]
fn bomb_is_rejected_at_the_output_cap() {
    assert_eq!(MAX_OUTPUT_SIZE, 256 * 1024 * 1024);
    let bomb = bomb_stream(64);
    let plain = inflate(&bomb).unwrap();
    assert_eq!(plain.len(), 64 * 258 + 1);
    assert!(plain.iter().all(|&byte| byte == 0));

    assert_eq!(
        inflate_with_limit(&bomb, 1024).unwrap_err(),
        InflateError::OutputLimitExceeded { limit: 1024 }
    );
}
