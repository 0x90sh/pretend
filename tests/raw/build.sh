# Builds the firmware images in tests/raw/bin from the C sources. Only needed after a change.
#   bash tools/w.sh run bash tests/raw/build.sh
cd "$(dirname "$0")/../.."
L=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
o=$(mktemp)
one() {
    p=$1 n=$2 t=$3; shift 3
    clang --target=$t -O1 -ffreestanding -fno-pic -fno-builtin -nostdlib -c tests/raw/$p.c -o $o "$@" &&
        $L -flavor gnu -static -z max-page-size=4096 -e _start -Ttext=0x10000 --image-base=0x10000 $o -o tests/raw/bin/$p.$n && echo $p.$n
}
both() {
    one door "$@"
    one floats "$@"
}
both riscv64 riscv64-unknown-elf -mcmodel=medany -march=rv64gc -mabi=lp64d
both riscv32 riscv32-unknown-elf -mcmodel=medany -march=rv32gc -mabi=ilp32d
both arm64 aarch64-unknown-elf
both arm64be aarch64_be-unknown-elf
both arm armv7a-none-eabihf -marm
both thumb armv7a-none-eabihf -mthumb
both cortexm thumbv7m-none-eabi
both s390x s390x-unknown-linux-gnu
both mips mips-unknown-linux-gnu -march=mips32r2 -mno-abicalls -G0
both mipsel mipsel-unknown-linux-gnu -march=mips32r2 -mno-abicalls -G0
both mips64 mips64-unknown-linux-gnu -march=mips64r2 -mno-abicalls -G0
both ppc ppc32-unknown-linux-gnu
both ppc64 ppc64-unknown-linux-gnu -mabi=elfv2 -mcpu=970
both ppc64le ppc64le-unknown-linux-gnu -mcpu=pwr8
both sparc64 sparcv9-unknown-linux-gnu -mcpu=v9 -mcmodel=medlow
clang --target=thumbv7em-none-eabihf -mcpu=cortex-m4 -O1 -ffreestanding -fno-pic -fno-builtin -nostdlib -c tests/raw/clock.c -o $o &&
    $L -flavor gnu -static -z max-page-size=16 -e main -T tests/raw/clock.ld $o -o tests/raw/bin/clock.cortexm
# soft float ABI
one floats mips-soft mips-unknown-linux-gnu -march=mips32r2 -mno-abicalls -G0 -msoft-float
one floats riscv32-soft riscv32-unknown-elf -mcmodel=medany -march=rv32imac -mabi=ilp32
one floats x64 x86_64-unknown-linux-gnu
one floats x86 i386-unknown-linux-gnu
one follow x64 x86_64-unknown-linux-gnu -mno-sse
one follow arm64 aarch64-unknown-linux-gnu
one follow arm armv7a-none-linux-gnueabihf -marm
one follow riscv64 riscv64-unknown-linux-gnu -mcmodel=medany -march=rv64gc -mabi=lp64d
one follow s390x s390x-unknown-linux-gnu
one follow ppc ppc32-unknown-linux-gnu
one follow mips mips-unknown-linux-gnu -march=mips32r2 -mno-abicalls -G0
# not supported by lld
own() {
    n=$1 t=$2; shift 2
    for p in door floats; do
        $PRE clang --target=$t -O1 -w -ffreestanding -fno-pic -fno-builtin -fno-asynchronous-unwind-tables -nostdlib -c tests/raw/$p.c -o $o "$@" &&
            python3 -c 'import sys; sys.path.insert(0, "tests/other"); import programs; programs.link(*sys.argv[1:])' $o tests/raw/bin/$p.$n && echo $p.$n
    done
}
own sparc sparc-unknown-linux-gnu -mcpu=v8
# clang 18 needs two unused words behind the code
export PRETEND_KEEP=0x10ff0
PRE="$HOME/.cache/pretend/ucvenv/bin/python tests/other/m68k_mend.py"
own m68k m68k-unknown-linux-gnu -mcpu=68020
rm $o
