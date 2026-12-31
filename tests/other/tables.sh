#!/bin/bash
# Compares address translation with Unicorn, see tables.py. From Windows:
#   bash tools/w.sh run bash tests/other/tables.sh mips32 --count 3000
cd "$(dirname "$0")/../.." || exit 1
export V=${PRETEND_UC:-$HOME/.cache/pretend/ucvenv}
[ -x "$V/bin/python" ] || { echo "run.sh makes the Python environment"; exit 1; }
cargo build --release -q -p pretend-bare || exit 1
export PRETEND_LIB=$CARGO_TARGET_DIR/release/libpretend_bare.so
exec "$V/bin/python" tests/other/tables.py "$@"
