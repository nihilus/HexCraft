# Mach-O samples

Built on Linux from the `.c` files here with clang 18
(`-target {arm64,x86_64}-apple-macos13 -O1 -c`) and Rust's `rust-lld -flavor
darwin`. `libext.dylib` uses chained fixups, `libext-x86.dylib` the older bind
opcodes (`-no_fixup_chains`). `libadd.a` is written by GNU `ar`, `libadd-bsd.a`
by `llvm-ar --format=darwin`, `fat.o` by `llvm-lipo`. The expected values in the
tests are what `llvm-objdump`, `llvm-otool` and `llvm-ar` 18 print.

`make.py` wraps `libadd.dylib`, compressed by the `lzfse` tool (`.lzfse`) and
by `compress_lzss` of Apple's XNU sources (`.lzss`), in `complzss`, IM4P and
IMG4 containers. It also assembles a small dyld shared cache. These containers
and the cache follow the published layouts only: no Apple file was at hand.
