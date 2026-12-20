#!/bin/sh
# Wraps a macOS build of HexCraft in HexCraft.app, so Finder and the Dock show its icon.
#   packaging/macos/bundle.sh [binary] [output-directory]
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
binary=${1:-$root/target/release/hexcraft}
app=${2:-$root/target}/HexCraft.app
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)

mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$binary" "$app/Contents/MacOS/hexcraft"
chmod 755 "$app/Contents/MacOS/hexcraft"
cp "$root/packaging/macos/hexcraft.icns" "$app/Contents/Resources/hexcraft.icns"
cat >"$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>hexcraft</string>
	<key>CFBundleIconFile</key>
	<string>hexcraft</string>
	<key>CFBundleIdentifier</key>
	<string>io.github.nihilus.hexcraft</string>
	<key>CFBundleName</key>
	<string>HexCraft</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$version</string>
	<key>CFBundleVersion</key>
	<string>$version</string>
	<key>NSHighResolutionCapable</key>
	<true/>
</dict>
</plist>
EOF
printf 'built %s\n' "$app"
