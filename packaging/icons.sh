#!/bin/sh
# Regenerates the raster icons from docs/icon.svg and, for 64 px and below, from
# docs/icon-small.svg, which has no fine detail. The outputs are committed, so
# building needs none of these tools. Needs inkscape and python3.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

render() {
	inkscape "$1" -w "$2" -h "$2" -o "$3" >/dev/null 2>&1
}

# macOS icons sit on Apple's grid: an 824 px body centred on a 1024 px canvas.
on_apple_grid() {
	printf '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">\n'
	sed 's|<svg |<svg x="100" y="100" width="824" height="824" |' "$1"
	printf '</svg>\n'
}
on_apple_grid "$root/docs/icon.svg" >"$tmp/macos.svg"
on_apple_grid "$root/docs/icon-small.svg" >"$tmp/macos-small.svg"

mkdir -p "$root/packaging/windows" "$root/packaging/macos" "$root/packaging/icons"
render "$root/docs/icon.svg" 512 "$root/docs/icon.png"
render "$tmp/macos.svg" 1024 "$root/packaging/macos/icon.png"

for size in 16 22 24 32 48 64; do
	render "$root/docs/icon-small.svg" "$size" "$root/packaging/icons/$size.png"
	cp "$root/packaging/icons/$size.png" "$tmp/tile-$size.png"
done
for size in 128 256; do
	render "$root/docs/icon.svg" "$size" "$tmp/tile-$size.png"
done
for size in 16 32 64; do
	render "$tmp/macos-small.svg" "$size" "$tmp/mac-$size.png"
done
for size in 128 256 512 1024; do
	render "$tmp/macos.svg" "$size" "$tmp/mac-$size.png"
done

python3 - "$tmp" "$root/packaging" <<'EOF'
import struct
import sys

tmp, packaging = sys.argv[1:]


def png(name):
    with open(f"{tmp}/{name}.png", "rb") as file:
        return file.read()


sizes = (16, 24, 32, 48, 64, 128, 256)
images = [png(f"tile-{size}") for size in sizes]
offset = 6 + 16 * len(images)
entries = b""
for size, image in zip(sizes, images):
    entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(image), offset)
    offset += len(image)
with open(f"{packaging}/windows/hexcraft.ico", "wb") as file:
    file.write(struct.pack("<HHH", 0, 1, len(images)) + entries + b"".join(images))

chunks = b""
for kind, size in (("icp4", 16), ("icp5", 32), ("ic07", 128), ("ic08", 256), ("ic09", 512),
                   ("ic10", 1024), ("ic11", 32), ("ic12", 64), ("ic13", 256), ("ic14", 512)):
    image = png(f"mac-{size}")
    chunks += kind.encode() + struct.pack(">I", 8 + len(image)) + image
with open(f"{packaging}/macos/hexcraft.icns", "wb") as file:
    file.write(b"icns" + struct.pack(">I", 8 + len(chunks)) + chunks)
EOF
