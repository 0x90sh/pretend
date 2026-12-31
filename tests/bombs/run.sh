#!/bin/bash
# Programs that exhaust resources. They only run in the emulator, never on the host.
#   bash tests/bombs/run.sh PROGRAM [SECONDS] [NAME...]
# PROGRAM is the pretend binary. EXE=windows.exe selects the Windows version, compiled from windows.c
# with tools/cl.sh, and requires PRETEND_SYSROOT. Prints how each program stopped, whether it can be
# continued, the duration and the peak memory of the engine. BAD marks a finding. The limit per
# program is 2048 MB, and the engine can hold two copies.
here=$(cd "$(dirname "$0")" && pwd)
export EXE PROGRAM=$(realpath "$1") T=${2:-5}; shift $(($# > 1 ? 2 : 1))
export WORK=$(mktemp -d) PRETEND_PLACE=here PRETEND_MEMORY=${PRETEND_MEMORY:-6000}
# stop the engine even if interrupted
trap 'for h in "$WORK"/*/; do [ -d "$h" ] && PRETEND_HOME=${h%/} timeout 10 "$PROGRAM" stop > /dev/null 2>&1; done; rm -rf "$WORK"' EXIT
trap 'exit 1' INT TERM HUP
if [ "$EXE" ]; then
    export OS=windows MARK='C:\this-is-the-emulator'
else
    export OS=linux MARK=/this-is-the-emulator EXE=$WORK/bombs
    gcc -O1 -g -w -pthread -o "$EXE" "$here/linux.c" || exit 1
fi
touch "$WORK/mark"
# scan the Windows files once and share the list
mkdir "$WORK/first"
PRETEND_HOME=$WORK/first "$PROGRAM" open "$EXE" -- none > /dev/null 2>&1
PRETEND_HOME=$WORK/first timeout 10 "$PROGRAM" stop > /dev/null 2>&1
[ $# != 0 ] || set -- $(grep -o 'B([a-z_]*)' "$here/$OS.c" | sed '1d; s/B(\(.*\))/\1/')
one() {
    export PRETEND_HOME=$WORK/$1; mkdir -p "$PRETEND_HOME"
    cp "$WORK/first/windows.txt" "$PRETEND_HOME" 2> /dev/null
    ulimit -v $((24 << 20)); ulimit -c 0
    local from=$SECONDS bad="" s="timeout $((T + 20)) nice -n 15 $PROGRAM"
    $s open "$EXE" --files "$MARK=$WORK/mark" -- "$1" > /dev/null || bad+=" open"
    local first=$($s run s1 --time $T 2>&1 | head -1)
    local more=$($s run s1 --time 1 2>&1 | head -1)
    # go back to an early moment and to the last one
    $s look s1 main@20000 regs > /dev/null 2>&1 || bad+=" back"
    $s look s1 end regs > /dev/null 2>&1 || bad+=" end"
    $s calls s1 > /dev/null 2>&1 || bad+=" calls"
    local pid=$( (echo '{"cmd":"about"}'; sleep 0.5) | timeout 10 "$PROGRAM" pipe | grep -o '"pid":[0-9]*' | cut -d: -f2)
    local top=$(( $(awk '/VmHWM/ {print $2}' /proc/${pid:-0}/status 2>/dev/null || echo 0) >> 10 )) took=$((SECONDS - from))
    timeout 10 "$PROGRAM" stop > /dev/null 2>&1
    [ $top != 0 ] || bad+=" engine-gone"
    [ $top -lt ${MOST:-4600} ] || bad+=" memory"
    [ $took -lt $((3 * T + 15)) ] || bad+=" slow"
    printf '%-17s %4s s %6s MB  %s\n%35s%s\n' "$1" $took $top "$first" "then: " "$more${bad:+   BAD:$bad}"
}
export -f one
printf '%s\n' "$@" | xargs -P ${J:-4} -I{} bash -c 'one {}'
