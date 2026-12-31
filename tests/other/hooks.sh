#!/bin/bash
# Runs random programs with random hooks on Unicorn and on Pretend through pretend_unicorn.py, see
# hooks.py. From Windows:
#   bash tools/w.sh run bash tests/other/hooks.sh [COUNT] [SEED] [-v]
cd "$(dirname "$0")/../.." || exit 1
V=${PRETEND_UC:-$HOME/.cache/pretend/ucvenv}
if [ ! -x "$V/bin/python" ] || ! "$V/bin/python" -c "import unicorn" 2>/dev/null; then
  python3 -m venv "$V" && "$V/bin/pip" install -q unicorn==2.1.4 capstone || exit 1
fi
cargo build --release -q -p pretend-bare || exit 1
export PRETEND_LIB=$CARGO_TARGET_DIR/release/libpretend_bare.so
exec "$V/bin/python" tests/other/hooks.py "$@"
