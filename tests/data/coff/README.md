# Object file samples

Made with GNU binutils 2.42 from the `.s` files here: assembled to ELF, then
converted with `objcopy -O <target>`. The `.exe.ecoff` files were linked with
`ld -e start` first. The expected values in `tests/coff.rs` are what
`objdump -f -h -t -d` prints for them.

| File | objcopy target |
|---|---|
| `mipseb.ecoff`, `mips.exe.ecoff` | `ecoff-bigmips` |
| `mipsel.ecoff` | `ecoff-littlemips` |
| `alpha.ecoff`, `alpha.exe.ecoff` | `ecoff-littlealpha` |
| `xcoff32.o` | `aixcoff-rs6000` |
| `xcoff64.o` | `aix5coff64-rs6000` |
| `i386.coff` | `pe-i386` |

`locals-mips.ecoff` and `locals-alpha.ecoff` are hand-built by
`python3 make_locals.py .`, because neither the assembler nor `objcopy` writes
ECOFF's per-file local symbols. `objdump -t` reads them as the tests expect.
