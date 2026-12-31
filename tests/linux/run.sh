#!/bin/bash
# Runs the test programs on the host and in the emulator and compares the output.
#   bash tests/linux/run.sh [NAME...]
# Each program runs twice, and once more in 50 steps with the state saved and restored in between.
set -e
top=$(cd "$(dirname "$0")/../.." && pwd)
lt=${PRETEND_LT:-$HOME/.cache/pretend/lt}
target=${CARGO_TARGET_DIR:-$top/target}
[ "$(id -u)" != 0 ] || { echo "not as root, the programs try what should be refused"; exit 1; }
mkdir -p "$lt"
[ $# != 0 ] || set -- $(cd "$top/tests/linux" && ls *.c *.cc | sed 's/\.cc*$//')
bash "$top/tests/linux/build.sh" "$lt" "$@"
(cd "$top" && nice cargo build --release -q -p pretend-os --example check)
for n in "$@"; do
    for form in "" .s .m .32; do
        [ ! -f "$lt/bin/$n$form" ] || echo "$n$form"
    done
done > "$lt/list"
PRETEND_LT=$lt nice "$target/release/examples/check" --own --list --twice --cut 50 "$lt/list"
