#!/bin/bash
# Compiles Windows test programs with MSVC from Git Bash.
#   bash tools/cl.sh 64|32 out.exe source.c [cl options]        /LD builds a DLL, /MD links the shared CRT
bits=$1; out=$2; shift 2
vc=$(ls -d "/c/Program Files/Microsoft Visual Studio/2022/"*/VC/Tools/MSVC/* "/c/Program Files (x86)/Microsoft Visual Studio/2022/"*/VC/Tools/MSVC/* 2>/dev/null | while read -r d; do [ -f "$d/lib/x64/libcmt.lib" ] && [ -f "$d/lib/x86/libcmt.lib" ] && echo "$d"; done | sort -t/ -k9 -V | tail -1)
kit="/c/Program Files (x86)/Windows Kits/10"
v=$(ls "$kit/Include" | grep ^10 | while read -r d; do [ -f "$kit/Include/$d/um/windows.h" ] && [ -f "$kit/Lib/$d/um/x86/kernel32.lib" ] && echo "$d"; done | sort -V | tail -1)
a=$([ "$bits" = 64 ] && echo x64 || echo x86)
w() { echo "$1" | sed "s|^/\([a-zA-Z]\)/|\1:/|"; }
full() { local d=.; [[ $1 == */* ]] && d=${1%/*}; echo "$(cd "${d:-/}" && pwd -W)/${1##*/}"; }
export INCLUDE="$(w "$vc/include");$(w "$kit/Include/$v/ucrt");$(w "$kit/Include/$v/um");$(w "$kit/Include/$v/shared")"
export LIB="$(w "$vc/lib/$a");$(w "$kit/Lib/$v/ucrt/$a");$(w "$kit/Lib/$v/um/$a")"
export PATH="$vc/bin/Hostx64/$a:$vc/bin/Hostx64/x64:$PATH" MSYS2_ARG_CONV_EXCL='*'
# mktemp is not available in every Git Bash
tmp=${TMPDIR:-/tmp}/pretend-cl-$$-$RANDOM$RANDOM
mkdir "$tmp" || exit 1
src=(); for x in "$@"; do if [ -f "$x" ]; then src+=("$(full "$x")"); else src+=("$x"); fi; done
o=$(full "$out")
(cd "$tmp" || exit 1; cl.exe /nologo /O1 /W3 /D_CRT_SECURE_NO_WARNINGS "${src[@]}" "/Fe:$o" | grep -v '^[a-z_0-9]*\.c\(pp\)\?$\|Creating library'); r=${PIPESTATUS[0]}
rm -rf "$tmp"
[ -f "$out" ]
