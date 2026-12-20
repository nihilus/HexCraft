#!/usr/bin/env python3
"""Build the container samples from libadd.dylib and its compressed forms.

libadd.lzfse was written by the `lzfse` tool and libadd.lzss by
`compress_lzss` from Apple's XNU sources. The containers around them, and
dyld_shared_cache_arm64e, are assembled here from the published layouts: no
Apple file was at hand.
"""
import pathlib
import struct
import zlib

here = pathlib.Path(__file__).resolve().parent
image = (here / "libadd.dylib").read_bytes()


def der(tag, contents):
    length = len(contents)
    if length < 0x80:
        return bytes([tag, length]) + contents
    digits = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(digits)]) + digits + contents


def im4p(payload, keys=None):
    fields = der(0x16, b"IM4P") + der(0x16, b"krnl") + der(0x16, b"test kernel")
    fields += der(0x04, payload)
    if keys is not None:
        fields += der(0x04, keys)
    return der(0x30, fields)


complzss = b"complzss" + struct.pack(
    ">III", zlib.adler32(image), len(image), len((here / "libadd.lzss").read_bytes())
)
complzss = complzss.ljust(0x180, b"\0") + (here / "libadd.lzss").read_bytes()
(here / "kernelcache.complzss").write_bytes(complzss)

lzfse = (here / "libadd.lzfse").read_bytes()
(here / "kernelcache.im4p").write_bytes(im4p(lzfse))
manifest = der(0xA0, der(0x30, der(0x16, b"IM4M")))
(here / "kernelcache.img4").write_bytes(
    der(0x30, der(0x16, b"IMG4") + im4p(complzss) + manifest)
)
(here / "encrypted.im4p").write_bytes(im4p(bytes(range(64)), keys=b"\x30\x00"))

# A cache with one mapping and one image.
header_bytes = 0x228
mapping_at = header_bytes
images_at = mapping_at + 32
path_at = images_at + 32
path = b"/usr/lib/libadd.dylib\0"
image_at = 0x1000
base = 0x180000000
header = bytearray(header_bytes)
header[:16] = b"dyld_v1  arm64e\0"
struct.pack_into("<II", header, 0x10, mapping_at, 1)
struct.pack_into("<II", header, 0x1C0, images_at, 1)
cache = bytes(header)
cache += struct.pack("<QQQII", base, image_at + len(image), 0, 5, 5)
cache += struct.pack("<QQQII", base + image_at, 0, 0, path_at, 0)
cache += path
cache = cache.ljust(image_at, b"\0") + image
(here / "dyld_shared_cache_arm64e").write_bytes(cache)
