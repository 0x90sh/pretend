#!/bin/bash
# Builds the test programs in every variant the toolchain supports: build.sh DIRECTORY [NAME...]
# x: dynamic, x.s: static, x.m: static with musl, x.32: 32 bit
here=$(cd "$(dirname "$0")" && pwd)
out=$1; shift
mkdir -p "$out/inc32/gnu"; touch "$out/inc32/gnu/stubs-32.h"
O="-O1 -g -w -pthread -U_FORTIFY_SOURCE"
[ $# = 0 ] && set -- $(cd "$here" && ls *.c *.cc | sed 's/\.cc*$//')
make1() { # name, form, command
    [ "$out/bin/$1$2" -nt "$here/$src" ] && [ "$out/bin/$1$2" -nt "$here/t.h" ] && return
    shift 2; "$@" 2>>"$out/build.log" || echo "cannot build: $*" | cut -c1-200
}
mkdir -p "$out/bin"; : > "$out/build.log"
for n in "$@"; do
    src=$n.c; cc=gcc
    [ -f "$here/$n.cc" ] && src=$n.cc && cc=g++
    # "// not: m 32" in a source excludes variants, "// flags: -lm" adds compiler flags
    not=$(sed -n 's/^\/\/ not: //p' "$here/$src"); flags=$(sed -n 's/^\/\/ flags: //p' "$here/$src")
    form() { [[ " $not " != *" $1 "* ]]; }
    make1 $n "" $cc $O -o "$out/bin/$n" "$here/$src" $flags &
    form s && make1 $n .s $cc $O -static -o "$out/bin/$n.s" "$here/$src" $flags &
    form m && [ $cc = gcc ] && command -v musl-gcc >/dev/null && make1 $n .m musl-gcc $O -idirafter /usr/include -idirafter /usr/include/x86_64-linux-gnu -static -o "$out/bin/$n.m" "$here/$src" ${flags/-ldl/} &
    form 32 && [ $cc = gcc ] && [ -f /lib32/libc.so.6 ] && make1 $n .32 gcc $O -m32 -fno-pie -no-pie -nostdlib -fno-stack-protector -I"$out/inc32" -idirafter /usr/include/x86_64-linux-gnu -o "$out/bin/$n.32" "$here/start32.S" "$here/$src" /lib32/libc.so.6 /lib32/libm.so.6 /lib32/libgcc_s.so.1 -Wl,--dynamic-linker=/lib32/ld-linux.so.2 &
    wait
done
