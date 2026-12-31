#!/bin/bash
# Cross compiles a C program.
#   bash tests/linux/cross.sh TARGET SOURCE OUT [-static]      such as mips-linux-gnu
# Uses a cross gcc if available, otherwise clang-18 with the linker of Rust. The libraries come from
# the packages libc6-dev-*-cross and libgcc-13-dev-*-cross, installed or unpacked in CROSS.
# Prints their location.
lt=${PRETEND_LT:-$HOME/.cache/pretend/lt-any}
cross=${CROSS:-$HOME/.cache/pretend/cross/root}
O="-O1 -g -w -pthread -U_FORTIFY_SOURCE -DANY"

# TARGET
root_of() {
    local r
    for r in / "$cross"; do [ -d "$r/usr/$1/include" ] && echo "$r" && return; done
    return 1
}

# TARGET SOURCE OUT [-static]
build() {
    command -v $1-gcc > /dev/null && [ "$root" = / ] && { $1-gcc $O $4 -o "$3" "$2" -lm; return; }
    local x l=$root/usr/$1/lib g=$(ls -d "$root"/usr/lib/gcc-cross/$1/* | head -1)
    case $1 in
    mips64*) x="-march=mips64r2 -Wl,-z,execstack" ;;
    mips*) x="-march=mips32r2 -Wl,-z,execstack" ;;
    powerpc64le*) x=-mcpu=power8 ;;
    powerpc-*) x=-msecure-plt ;;
    esac
    clang-18 --target=$1 $O $x $4 -fno-builtin-malloc -nostdinc -isystem $(clang-18 -print-resource-dir)/include -isystem "$root/usr/$1/include" \
        -fuse-ld="$lt/ld.lld" -Wl,-w -B"$g" -B"$l" -L"$g" -L"$l" --sysroot="$root" -o "$3" "$2" -lm
}

mkdir -p "$lt"
# without rustc in the path, the link from an earlier run is still good
rust=$(rustc --print sysroot 2> /dev/null) && ln -sf "$rust/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" "$lt/ld.lld"
if [ "$0" = "${BASH_SOURCE[0]}" ]; then
    root=$(root_of "$1") || exit 3
    build "$@" && echo "$root"
fi
