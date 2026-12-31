#!/bin/bash
# Builds and runs parts of the workspace in WSL at low priority.
#   wsl -- bash /mnt/d/.../tools/wsl.sh judge forms --states 200
#   wsl -- bash /mnt/d/.../tools/wsl.sh cargo test -p pretend-core
# Build output goes to the Linux home directory, since /mnt is slow. PRETEND_TARGET overrides it.
export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")/.." || exit 1
export CARGO_TARGET_DIR=${PRETEND_TARGET:-$HOME/.cache/pretend/$(basename "$PWD")}
export CARGO_BUILD_JOBS=${PRETEND_JOBS:-10}
what=$1; shift
case $what in
  judge)
    nice -n 10 cargo build --release -q -p pretend-judge || { echo "BUILD FAILED"; exit 1; }
    exec nice -n 10 "$CARGO_TARGET_DIR/release/pretend-judge" "$@" ;;
  cargo) exec nice -n 10 cargo "$@" ;;
  run) exec nice -n 10 "$@" ;;
  *) echo "judge, cargo or run"; exit 1 ;;
esac
