#!/bin/bash
cd "$(dirname "$0")"
clang -O2 -mgeneral-regs-only -ffreestanding -fno-stack-protector -fno-pic -fno-pie -fno-builtin -fno-vectorize -fno-slp-vectorize \
  -fcf-protection=none -fno-asynchronous-unwind-tables -nostdlib -static -Wl,-Ttext=0x10000000,--build-id=none,-e,g_mix guest.c -o /tmp/guest.elf || exit 1
objcopy -O binary /tmp/guest.elf guest.bin; nm /tmp/guest.elf | grep ' T g_' | awk '{print $1,$3}' > guest.sym; cat guest.sym; ls -l guest.bin
objdump -d /tmp/guest.elf --no-show-raw-insn | awk -F'\t' 'NF>1{split($2,a," ");print a[1]}' | sort | uniq -c | sort -rn | awk '{printf "%s:%s ",$2,$1}'; echo; rm /tmp/guest.elf
