#!/bin/sh
# Rebuild the embedded bootstrap DLL (src/clr.rs BOOTSTRAP_DLL) from
# Bootstrap.cs next to this script. Uses the .NET Framework csc under
# Wine when WINE_CSC is unset and no csc/mcs is on PATH natively;
# override with WINE_CSC=/path/to/csc.exe (a Windows path).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
dll="$out/ShimBootstrap.dll"
if command -v csc >/dev/null 2>&1; then
    csc /nologo /target:library "/out:$dll" "$here/Bootstrap.cs"
elif [ -n "${WINE_CSC:-}" ] || [ -f "$HOME/.wine/drive_c/windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe" ]; then
    csc=${WINE_CSC:-"$HOME/.wine/drive_c/windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe"}
    # Wine csc wants Windows paths for /out: convert via winepath when present.
    if command -v winepath >/dev/null 2>&1; then
        windll=$(winepath -w "$dll")
        winsrc=$(winepath -w "$here/Bootstrap.cs")
    else
        windll="Z:$(echo "$dll" | sed 's|/|\\|g')"
        winsrc="Z:$(echo "$here/Bootstrap.cs" | sed 's|/|\\|g')"
    fi
    wine "$csc" /nologo /target:library "/out:$windll" "$winsrc"
elif command -v mcs >/dev/null 2>&1; then
    mcs -target:library -out:"$dll" "$here/Bootstrap.cs"
else
    echo "regen.sh: no csc/mcs found (set WINE_CSC to a .NET Framework csc.exe)" >&2
    exit 1
fi
BOOTSTRAP_DLL_BIN="$dll" python3 - "$here/../src/clr.rs" <<'PY'
import os, re, sys
path = sys.argv[1]
data = open(os.environ["BOOTSTRAP_DLL_BIN"], "rb").read()
lines = []
for i in range(0, len(data), 16):
    lines.append("    " + ", ".join("0x%02x" % b for b in data[i:i+16]) + ",")
blob = "\n".join(lines)
src = open(path).read()
pat = re.compile(r"static BOOTSTRAP_DLL: &\[u8\] = &\[\n.*?\n\];", re.S)
if not pat.search(src):
    sys.exit("BOOTSTRAP_DLL array not found in " + path)
open(path, "w").write(pat.sub("static BOOTSTRAP_DLL: &[u8] = &[\n" + blob + "\n];", src, count=1))
print("embedded %d bytes" % len(data))
PY
echo "regen.sh: $here/../src/clr.rs updated; rebuild with ../build.sh"
