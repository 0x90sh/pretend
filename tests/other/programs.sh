#!/bin/bash
# Compiles C programs for every processor and runs them without an operating system, see programs.py.
# From Windows:
#   bash tools/w.sh run bash tests/other/programs.sh riscv64
cd "$(dirname "$0")/../.." || exit 1
cargo build --release -q -p pretend-judge || exit 1
export PRETEND_JUDGE=$CARGO_TARGET_DIR/release/pretend-judge PRETEND_CASES=$HOME/.cache/pretend/cases/$(basename "$PWD")
export PRETEND_LLD=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
exec python3 tests/other/programs.py "$@"
