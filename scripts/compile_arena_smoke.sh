#!/usr/bin/env bash

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$repo_root"

mkdir -p tests

echo "[INFO] Compiling Arena smoke test..."

gcc -Wall -Wextra -Werror -O2 \
    -Iinclude \
    src/arena_smoke.c \
    -o tests/arena_smoke \
    $(pkg-config --cflags --libs libbpf)

echo "[PASS] Compilation successful."
