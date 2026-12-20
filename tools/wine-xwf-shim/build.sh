#!/bin/sh
# Build the shim executable, its import library and the sample X-Tension.
#
#   ./build.sh
#
# Environment: BUILD_DIR (default: ./target), MINGW_DLLTOOL, RUSTUP_TOOLCHAIN
# is fixed to 1.97 as requested.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
target=x86_64-pc-windows-gnu
toolchain=+1.97
build_dir=${BUILD_DIR:-"$here/target"}
dlltool=${MINGW_DLLTOOL:-x86_64-w64-mingw32-dlltool}

command -v cargo >/dev/null || { echo "cargo not found" >&2; exit 1; }
command -v "$dlltool" >/dev/null || { echo "$dlltool not found" >&2; exit 1; }

echo "==> shim executable"
cargo "$toolchain" build --manifest-path "$here/Cargo.toml" \
    --target "$target" --release --target-dir "$build_dir"

implib_dir="$build_dir/$target/release"

echo "==> import library for the plugin"
"$dlltool" --dllname wine-xwf-shim.exe --def "$here/exports.def" \
    --output-lib "$implib_dir/libwine_xwf_shim.a"

echo "==> sample X-Tension"
WINE_XWF_SHIM_IMPLIB="$implib_dir" cargo "$toolchain" build \
    --manifest-path "$here/sample-plugin/Cargo.toml" \
    --target "$target" --release --target-dir "$build_dir/sample"

echo
echo "shim:   $implib_dir/wine-xwf-shim.exe"
echo "plugin: $build_dir/sample/$target/release/sample_plugin.dll"
