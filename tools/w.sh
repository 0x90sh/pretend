#!/bin/bash
# Runs tools/wsl.sh from Git Bash: bash tools/w.sh judge forms --states 100
# PRETEND_WSL names the distribution, otherwise it is the default one.
here=$(cd "$(dirname "$0")" && pwd | sed 's|^/\([a-z]\)/|/mnt/\1/|')
MSYS_NO_PATHCONV=1 exec wsl ${PRETEND_WSL:+-d "$PRETEND_WSL"} -- bash "$here/wsl.sh" "$@"
