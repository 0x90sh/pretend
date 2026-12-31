#!/bin/bash
# Compiles test drivers with the WDK from Git Bash. They only run inside Pretend.
#   bash tools/drv.sh out.sys source.c [cl options] [-- linker options]
out=$1; shift
vc=$(ls -d "/c/Program Files/Microsoft Visual Studio/2022/"*/VC/Tools/MSVC/* "/c/Program Files (x86)/Microsoft Visual Studio/2022/"*/VC/Tools/MSVC/* 2>/dev/null | while read -r d; do [ -f "$d/lib/x64/libcmt.lib" ] && echo "$d"; done | sort -t/ -k9 -V | tail -1)
kit="/c/Program Files (x86)/Windows Kits/10"
v=$(ls "$kit/Include" | grep ^10 | while read -r d; do [ -f "$kit/Include/$d/km/ntifs.h" ] && [ -f "$kit/Lib/$d/km/x64/ntoskrnl.lib" ] && echo "$d"; done | sort -V | tail -1)
w() { echo "$1" | sed "s|^/\([a-zA-Z]\)/|\1:/|"; }
full() { local d=.; [[ $1 == */* ]] && d=${1%/*}; echo "$(cd "${d:-/}" && pwd -W)/${1##*/}"; }
export INCLUDE="$(w "$kit/Include/$v/km");$(w "$kit/Include/$v/km/crt");$(w "$kit/Include/$v/shared");$(w "$vc/include")"
export LIB="$(w "$vc/lib/x64");$(w "$kit/Lib/$v/km/x64")"
export PATH="$vc/bin/Hostx64/x64:$PATH" MSYS2_ARG_CONV_EXCL='*'
tmp=${TMPDIR:-/tmp}/pretend-drv-$$-$RANDOM$RANDOM
mkdir "$tmp" || exit 1
src=(); link=(); into=src
for x in "$@"; do
  if [ "$x" = -- ]; then into=link
  elif [ $into = link ]; then link+=("$x")
  elif [ -f "$x" ]; then src+=("$(full "$x")")
  else src+=("$x"); fi
done
o=$(full "$out")
# a stale file would hide a failed build
rm -f "$out"
(cd "$tmp" || exit 1
 cl.exe /nologo /kernel /O1 /W3 /GS /Gy /D_AMD64_ /DAMD64 /DNTDDI_VERSION=0x0A00000C /D_WIN32_WINNT=0x0A00 "${src[@]}" "/Fe:$o" \
   /link /driver /subsystem:native,10.00 /entry:GsDriverEntry /nodefaultlib /release /integritycheck \
   ntoskrnl.lib hal.lib wdmsec.lib fltMgr.lib ndis.lib fwpkclnt.lib BufferOverflowFastFailK.lib "${link[@]}" | grep -v '^[a-z_0-9]*\.c\(pp\)\?$\|Creating library'); r=${PIPESTATUS[0]}
rm -rf "$tmp"
[ -f "$out" ]
