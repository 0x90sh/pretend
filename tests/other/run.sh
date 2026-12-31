#!/bin/bash
# Compares single instructions with Unicorn, see judge.py. From Windows:
#   bash tools/w.sh run bash tests/other/run.sh riscv64 --count 20000
# Installs Unicorn and Capstone into a virtual environment in ~/.cache/pretend.
cd "$(dirname "$0")/../.." || exit 1
export V=${PRETEND_UC:-$HOME/.cache/pretend/ucvenv}
if [ ! -x "$V/bin/python" ] || ! "$V/bin/python" -c "import unicorn, capstone" 2>/dev/null; then
  python3 -m venv "$V" && "$V/bin/pip" install -q unicorn==2.1.4 capstone || exit 1
fi
cargo build --release -q -p pretend-judge || exit 1
export PRETEND_JUDGE=$CARGO_TARGET_DIR/release/pretend-judge PRETEND_CASES=$HOME/.cache/pretend/cases/$(basename "$PWD")
exec "$V/bin/python" tests/other/judge.py "$@"
