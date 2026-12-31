#!/bin/bash
# Compares the test programs built for other processors with the native build.
#   bash tests/linux/other.sh [-p PROCESSOR]... [NAME...]
# Uses C where a C library is available, and Go for every processor it supports. See cross.sh.
top=$(cd "$(dirname "$0")/../.." && pwd)
here=$top/tests/linux
[ "$(id -u)" != 0 ] || { echo "not as root, the programs try what should be refused"; exit 1; }
all="hello files memory misc pipes process pty queue raw signals sockets threads twins"
go="tour"
only=
while [ "$1" = -p ]; do only="$only $2"; shift 2; done
[ $# != 0 ] && all=$* go=$*
wanted() { [ -z "$only" ] || [[ " $only " == *" $1 "* ]]; }
new() { [ ! -f "$2" ] || [ "$1" -nt "$2" ] || [ "$here/t.h" -nt "$2" ] || [ "$here/code.h" -nt "$2" ]; }

. "$here/cross.sh"
mkdir -p "$lt/bin"
(cd "$top" && nice cargo build --release -q -p pretend-os --example check) || exit 1
check=${CARGO_TARGET_DIR:-$top/target}/release/examples/check
run() { PRETEND_LT=$lt nice "$check" --own --list --twice --cut 20 "$@"; }

: > "$lt/list"
for n in $all; do
    [ -f "$here/$n.c" ] || continue
    for s in "" .s; do
        new "$here/$n.c" "$lt/bin/$n$s" && gcc $O ${s:+-static} -o "$lt/bin/$n$s" "$here/$n.c" -lm
        echo "$n$s" >> "$lt/list"
    done
done
[ -s "$lt/list" ] && while read -r p t; do
    wanted $p || continue
    root=$(root_of $t) || { echo "== C for $p: no libc6-dev-*-cross"; continue; }
    mkdir -p "$lt/$p"
    while read -r n; do
        new "$here/${n%.s}.c" "$lt/$p/$n" && build $t "$here/${n%.s}.c" "$lt/$p/$n" $([[ $n == *.s ]] && echo -static)
    done < "$lt/list"
    echo "== C for $p"
    run --cross "$root" --libs $t --bin "$lt/$p" "$lt/list" < /dev/null
done <<< "arm64 aarch64-linux-gnu
mipsel mipsel-linux-gnu
mips mips-linux-gnu
mips64el mips64el-linux-gnuabi64
mips64 mips64-linux-gnuabi64
ppc64le powerpc64le-linux-gnu
ppc powerpc-linux-gnu
s390x s390x-linux-gnu"

: > "$lt/list"
for n in $go; do
    [ -f "$here/$n.go" ] || continue
    new "$here/$n.go" "$lt/bin/$n" && CGO_ENABLED=0 go build -o "$lt/bin/$n" "$here/$n.go"
    echo "$n" >> "$lt/list"
done
[ -s "$lt/list" ] && for a in arm64 riscv64 arm mipsle mips mips64le mips64 ppc64le ppc64 s390x; do
    wanted $a || continue
    mkdir -p "$lt/go-$a"
    while read -r n; do
        new "$here/$n.go" "$lt/go-$a/$n" && CGO_ENABLED=0 GOARCH=$a GOARM=7 GOPPC64=power8 go build -o "$lt/go-$a/$n" "$here/$n.go"
    done < "$lt/list"
    echo "== Go for $a"
    run --bin "$lt/go-$a" "$lt/list" < /dev/null
done
true
