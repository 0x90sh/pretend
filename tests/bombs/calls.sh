#!/bin/bash
# Windows system calls with excessive sizes and invalid addresses.
#   bash tests/bombs/calls.sh PROGRAM windows.exe [SEEDS] [SECONDS]
# If the program stops at an unsupported call, exits or blocks, it is restarted without that call.
# BAD marks a finding: the engine crashed or exceeded its time limit.
export PROGRAM=$(realpath "$1") EXE=$(realpath "$2") PRETEND_PLACE=here PRETEND_MEMORY=${PRETEND_MEMORY:-6000}
work=$(mktemp -d); export PRETEND_HOME=$work
trap 'timeout 10 "$PROGRAM" stop > /dev/null 2>&1; rm -rf "$work"' EXIT
touch "$work/mark"
ulimit -v $((24 << 20)); ulimit -c 0
s="timeout 60 nice -n 15 $PROGRAM" t=${4:-4} skip=${SKIP:-}
$s open "$EXE" --files "C:\\this-is-the-emulator=$work/mark" -- none > /dev/null || exit 1
for seed in $(seq 1 "${3:-5}"); do
    for try in $(seq 400); do
        $s stop > /dev/null 2>&1
        $s open "$EXE" --files "C:\\this-is-the-emulator=$work/mark" -- giant_calls "$seed" $skip > /dev/null
        from=$(date +%s%N)
        out=$($s run s1 --time "$t" 2>&1 | head -1)
        took=$((($(date +%s%N) - from) / 1000000))
        [ $took -lt $((t * 1000 + 1500)) ] && [[ $out != *"did not answer"* ]] || echo "BAD: seed $seed, $took ms: $out"
        # the register still holds the system call number
        nr=$(($($s look s1 regs 2> /dev/null | grep -o 'rax *0x[0-9a-f]*' | grep -o '0x.*')))
        [[ $out == unknown* || $out == waiting* || $out == ended* ]] && [ $nr != 0 ] && [[ " $skip " != *" $nr "* ]] || break
        skip+=" $nr"
    done
    echo "seed $seed, $try starts: $out"
done
echo "left out:$skip"
