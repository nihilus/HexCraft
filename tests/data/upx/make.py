"""Small static programs for UPX to pack: many calls (so its call filter has
something to do) and a compressible table."""
import struct, sys

CALL = {
    "x86_64": ("call f{n}", "ret"), "i386": ("call f{n}", "ret"),
    "arm64": ("bl f{n}", "ret"), "arm": ("bl f{n}", "bx lr"),
    "mips": ("jal f{n}\n\tnop", "jr $ra\n\tnop"), "ppc": ("bl f{n}", "blr"),
}

def source(arch):
    call, ret = CALL[arch]
    lines = ["\t.text", "\t.globl _start", "_start:"]
    lines += ["\t" + call.format(n=n % 40) for n in range(1500)]
    lines += ["\t" + ret]
    lines += [f"f{n}:\n\t{ret}" for n in range(40)]
    lines += ["\t.data", "table:"]
    lines += [f"\t.long {n % 97}" for n in range(2500)]
    return "\n".join(lines) + "\n"

def djgpp():
    """A go32 COFF executable: headers, .text, .data, .bss."""
    text = b"".join(b"\xe8" + struct.pack("<i", (n % 40) * 16) for n in range(1500))
    text += b"\xc3" * (8192 - len(text))
    data = b"".join(struct.pack("<I", n % 97) for n in range(2048))
    head, base = 0xA8, 0x10A8
    text_size, data_size = len(text), len(data)
    out = struct.pack("<HHIIIHH", 0x14C, 3, 0, 0, 0, 28, 0x10F)
    out += struct.pack("<HHIIIIII", 0o413, 0, text_size, data_size, 0x1000,
                       base, base, base + text_size)
    for name, address, size, offset, flags in (
        (b".text", base, text_size, head, 0x20),
        (b".data", base + text_size, data_size, head + text_size, 0x40),
        (b".bss", base + text_size + data_size, 0x1000, 0, 0x80),
    ):
        out += struct.pack("<8sIIIIIIHHI", name, address, address, size, offset, 0, 0, 0, 0, flags)
    assert len(out) == head
    return out + text + data

for arch in CALL:
    open(f"{sys.argv[1]}/{arch}.s", "w").write(source(arch))
open(f"{sys.argv[1]}/djgpp.coff", "wb").write(djgpp())
