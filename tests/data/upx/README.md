# UPX samples

The originals are small static programs: `make.py` writes the sources (and
`djgpp.coff`, a go32 COFF executable), which were assembled and linked with GNU
binutils 2.42. Each was packed with UPX 4.2.2: `upx -o NAME.upx NAME.elf`, the
`.nrv2b`, `.nrv2d` and `.lzma` files with `--nrv2b` and so on, and
`djgpp.coff` with `--coff`. `upx -d` restores every one byte for byte.
