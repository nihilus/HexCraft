"""Hand-built ECOFF objects with one file descriptor and two local symbols."""
import struct, sys

TEXT, DATA = 1, 2
ST_GLOBAL_PROC, ST_STATIC, ST_STATIC_PROC = 6, 2, 14
NO_INDEX = 0xFFFFF

def build(alpha):
    order = "<" if alpha else ">"
    def pack(fmt, *values):
        return struct.pack(order + fmt, *values)
    def bits(st, sc):
        word = st | sc << 6 | NO_INDEX << 12 if alpha else st << 26 | sc << 21 | NO_INDEX
        return pack("I", word)
    def symbol(iss, value, st, sc):
        if alpha:
            return pack("QI", value, iss) + bits(st, sc)
        return pack("II", iss, value) + bits(st, sc)

    header_bytes, section_bytes, symbolic_bytes = (24, 64, 144) if alpha else (20, 40, 96)
    code = bytes.fromhex("0180fa6b0180fa6b" if alpha else "03e0000800000000")
    text_at = header_bytes + section_bytes
    symbolic_at = text_at + len(code)

    local_strings = b"a.c\0helper\0tally\0\0\0\0"
    external_strings = b"start\0\0\0"
    locals_ = symbol(4, 4, ST_STATIC_PROC, TEXT) + symbol(11, 8, ST_STATIC, DATA)
    external = symbol(0, 0, ST_GLOBAL_PROC, TEXT)
    external = external + pack("B3xi", 0, 0) if alpha else pack("BBh", 0, 0, 0) + external
    if alpha:
        fdr = pack("QQQQiiii", 0, 0, 0, len(local_strings), 0, 0, 0, 2) + bytes(48)
    else:
        fdr = pack("IiiiiI", 0, 0, 0, len(local_strings), 0, 2) + bytes(48)

    strings_at = symbolic_at + symbolic_bytes
    external_strings_at = strings_at + len(local_strings)
    locals_at = external_strings_at + len(external_strings)
    fdr_at = locals_at + len(locals_)
    external_at = fdr_at + len(fdr)

    if alpha:
        symbolic = pack("HH11I", 0x1992, 0x30B, 0, 0, 0, 2, 0, 0, len(local_strings),
                        len(external_strings), 1, 0, 1)
        symbolic += pack("12Q", 0, 0, 0, 0, locals_at, 0, 0, strings_at,
                         external_strings_at, fdr_at, 0, external_at)
        head = pack("HHiQiHH", 0x183, 1, 0, symbolic_at, symbolic_bytes, 0, 0)
        section = pack("8sQQQQQQHHI", b".text", 0, 0, len(code), text_at, 0, 0, 0, 0, 0x20)
    else:
        symbolic = pack("HH23i", 0x7009, 0x30B,
                        0, 0, 0,                                # lines
                        0, 0, 0, 0,                             # dense numbers, procedures
                        2, locals_at, 0, 0, 0, 0,               # symbols, opt, aux
                        len(local_strings), strings_at,
                        len(external_strings), external_strings_at,
                        1, fdr_at, 0, 0, 1, external_at)
        head = pack("HHiIiHH", 0x160, 1, 0, symbolic_at, symbolic_bytes, 0, 0)
        section = pack("8sIIIIIIHHI", b".text", 0, 0, len(code), text_at, 0, 0, 0, 0, 0x20)
    assert len(head) == header_bytes and len(section) == section_bytes
    assert len(symbolic) == symbolic_bytes, len(symbolic)
    assert len(fdr) == (96 if alpha else 72), len(fdr)
    return (head + section + code + symbolic + local_strings + external_strings
            + locals_ + fdr + external)

for name, alpha in (("locals-mips.ecoff", False), ("locals-alpha.ecoff", True)):
    open(f"{sys.argv[1]}/{name}", "wb").write(build(alpha))
