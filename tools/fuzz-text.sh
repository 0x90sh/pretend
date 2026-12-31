#!/bin/bash
# Fuzzes Capstone with random and mutated code for every processor, using clang sanitizers.
# Runs on Linux with clang and uses the Capstone sources that cargo has fetched.
#   bash tools/w.sh run bash tools/fuzz-text.sh            4 minutes per processor
#   bash tools/w.sh run bash tools/fuzz-text.sh 30 memory  30 seconds per processor with MemorySanitizer
cd "$(dirname "$0")" || exit 1
seconds=${1:-240}
check=${2:-address,undefined}
version=$(grep -A1 '^name = "capstone-sys"' ../Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')
src=$(ls -d "$HOME"/.cargo/registry/src/*/capstone-sys-"$version"/capstone | head -1)
out=${CARGO_TARGET_DIR:-$HOME/.cache/pretend/fuzz}/fuzz-text/${check%%,*}
mkdir -p "$out"
has=$(printf -- '-DCAPSTONE_HAS_%s ' ARM ARM64 MIPS POWERPC RISCV SPARC SYSZ M68K TRICORE)
# TriCore address calculations overflow signed integers, which only affects the printed number
flags="-O1 -g -w -fsanitize=fuzzer-no-link,$check -fno-sanitize=shift-base,signed-integer-overflow -fno-sanitize-recover=undefined -DCAPSTONE_USE_SYS_DYN_MEM $has -I$src/include"
if [ ! -e "$out/fuzz" ] || [ fuzz-text.c -nt "$out/fuzz" ]; then
  ls "$src"/*.c "$src"/arch/{ARM,AArch64,Mips,PowerPC,RISCV,Sparc,SystemZ,M68K,TriCore}/*.c | xargs -P 4 -I{} sh -c 'clang '"$flags"' -c {} -o '"$out"'/$(echo {} | md5sum | cut -c1-16).o' || exit 1
  clang $flags -fsanitize=fuzzer fuzz-text.c "$out"/*.o -o "$out/fuzz" || exit 1
fi
one() {
  mkdir -p "$out/$1"
  if ARCH=$1 "$out/fuzz" -max_len=32 -max_total_time="$seconds" -timeout=5 -rss_limit_mb=1500 -print_final_stats=1 -artifact_prefix="$out/$1-" "$out/$1" >"$out/$1.log" 2>&1; then
    echo "ok $1  $(sed -n 's/stat::number_of_executed_units: *//p' "$out/$1.log") inputs, $(grep -o 'cov: [0-9]*' "$out/$1.log" | tail -1) places"
  else
    echo "FAILED $1, see $out/$1.log"
    grep -m3 'ERROR\|runtime error\|SUMMARY' "$out/$1.log"
  fi
}
export -f one
export out seconds
printf '%s\n' arm64 arm riscv mips ppc sparc sysz m68k tricore | xargs -P "${PRETEND_JOBS:-4}" -I{} bash -c 'one {}'
