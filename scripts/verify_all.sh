#!/usr/bin/env bash
# 一键验证 6 道基础题：每題跑 exp，检查是否拿到 uid。
# 用法（在服务器上）：
#   cd ~/2A-ROP && ./scripts/verify_all.sh
# 依赖：~/pwnvenv/bin/python（或设置 PY=/path/to/python）

set -u
cd "$(dirname "$0")/.." || exit 1

PY="${PY:-$HOME/pwnvenv/bin/python}"
export TERM="${TERM:-xterm}"

PASS=0
FAIL=0

for t in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3; do
    printf '\n=== %s ===\n' "$t"
    out=$( { sleep 2; echo id; } | timeout 20 "$PY" "exp/$t.py" 2>&1 )
    if printf '%s' "$out" | grep -q 'uid='; then
        printf 'OK   %s\n' "$(printf '%s' "$out" | grep 'uid=' | head -1)"
        PASS=$((PASS + 1))
    else
        printf 'FAIL %s\n' "$t"
        printf '%s\n' "$out" | tail -8
        FAIL=$((FAIL + 1))
    fi
done

printf '\n===== summary: %d passed, %d failed =====\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
