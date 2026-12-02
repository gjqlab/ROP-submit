#!/usr/bin/env bash
# 复现 ret2shellcode 的 .bss 权限对比：默认 rw-p，setarch -X 后 rwxp。
# 用法：在 ~/2A-ROP 下执行 ./scripts/reproduce_vmmap.sh
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=src/ret2shellcode

echo "============================================================"
echo "[1] 默认启动：.bss 应该是 rw-p"
echo "============================================================"
gdb -q -batch \
    -ex 'set pagination off' \
    -ex 'b *0x080485b4' \
    -ex 'r < /dev/null' \
    -ex 'info proc mappings' \
    "$BIN" 2>/dev/null | grep '0x804'

echo
echo "============================================================"
echo "[2] setarch i386 -X：.bss 应该变成 rwxp"
echo "============================================================"
gdb -q -batch \
    -ex 'set pagination off' \
    -ex 'set exec-wrapper setarch i386 -X' \
    -ex 'b *0x080485b4' \
    -ex 'r < /dev/null' \
    -ex 'info proc mappings' \
    "$BIN" 2>/dev/null | grep '0x804'

echo
echo "关键行："
echo "  默认       0x804a000 ... rw-p"
echo "  setarch -X 0x804a000 ... rwxp"
