#!/bin/bash
# Requires a direct Rust toolchain on PATH with x86_64-pc-windows-gnu std,
# plus x86_64-w64-mingw32 tools (LLVM-MinGW on Apple Silicon).
# This builds and inspects the executable. It does not run Windows tests.
set -euo pipefail
out=${1:?usage: bash windows-cross.sh OUTPUT [--temporary-llvm]}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
if [[ ${2:-} == --temporary-llvm ]]; then
  [[ $(uname -s) == Darwin ]]
  package=llvm-mingw-20251007-ucrt-macos-universal
  curl -qfsSL "https://github.com/mstorsjo/llvm-mingw/releases/download/20251007/$package.tar.xz" -o "$scratch/tool.tar.xz"
  (cd "$scratch" && printf '%s  tool.tar.xz\n' b9d1b2e008379403c730dc2e4db3c48a4365cb1ad79a1a08460d82f69bb6f515 | shasum -a 256 -c - && tar xf tool.tar.xz)
  export PATH="$scratch/$package/bin:$PATH"
elif [[ $# != 1 ]]; then
  exit 2
fi
export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc
export AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=$CC_x86_64_pc_windows_gnu
for tool in "$CC_x86_64_pc_windows_gnu" "$AR_x86_64_pc_windows_gnu" x86_64-w64-mingw32-dlltool; do
  command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }
done
# Rust's GNU target requests libgcc and libgcc_eh by name. LLVM-MinGW
# provides those operations in compiler-rt builtins and static libunwind.
cc=$(command -v "$CC_x86_64_pc_windows_gnu")
runtime=$("$cc" -print-libgcc-file-name)
if [[ $runtime == *libclang_rt.builtins* ]]; then
  lib="$scratch/lib"
  mkdir "$lib"
  unwind=$("$cc" -print-file-name=libunwind.a)
  [[ -f $runtime && -f $unwind ]]
  ln -s "$runtime" "$lib/libgcc.a"
  ln -s "$unwind" "$lib/libgcc_eh.a"
  printf '#!/bin/sh\nexec "%s" -L"%s" "$@"\n' "$cc" "$lib" > "$lib/link-cc"
  chmod +x "$lib/link-cc"
  export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$lib/link-cc"
fi
python3 "$(dirname "$0")/accept.py" "$out" --build-only x86_64-pc-windows-gnu
file "$out/situ.exe" | grep -E 'PE32\+ executable.*x86-64'
