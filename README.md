# 软件与系统安全 · 实验 2A

32 位 Linux 栈溢出与 ROP：6 道基础题 + 1 道进阶题（ret2dlresolve）。

## 目录

```text
src/        靶子二进制（ctf-wiki/ctf-challenges，与课件同款）+ libc.so.6
exp/        6 道基础题的 exp
scripts/    7 个可运行的 demo + 一键验证 + 两个复现小工具
advanced/   2015-XDCTF-pwn200 靶子与源码
```

不包含报告、截图、录屏脚本和长文档；这些放在提交材料的 `report/` 与视频里。

## 快速验证

```bash
cd <repo>
source ~/pwnvenv/bin/activate      # 需要 pwntools、gdb、32 位 libc

./scripts/verify_all.sh            # 期望：6 passed, 0 failed
python scripts/demo_ret2dlresolve.py
```

单独跑一题：

```bash
python scripts/demo_ret2text.py
python scripts/demo_ret2shellcode.py
python scripts/demo_ret2syscall.py
python scripts/demo_ret2libc1.py
python scripts/demo_ret2libc2.py
python scripts/demo_ret2libc3.py
```

## 两个复现小工具

```bash
# ret2shellcode: 默认 .bss 是 rw-p，setarch -X 后 rwxp
./scripts/reproduce_vmmap.sh

# ret2dlresolve: 打印 ROP 链（从返回地址 0x70 开始）
python scripts/show_rop_chain.py
```

## 靶子与 libc

- `src/` 下的二进制来自 CTF-Wiki `ctf-challenges`，与课件地址一致；
- 如果重新下载，记得 `chmod +x src/ret2*`；
- `src/libc.so.6` 是当前 Ubuntu 24.04 的 32 位 glibc 2.39，`ret2libc3` 用它算偏移；
- 换机器时执行 `ldd src/ret2libc3`，把运行时 libc 复制成 `src/libc.so.6`；
- `ret2shellcode` 在 Ubuntu 24.04 上需要 `setarch i386 -X`，demo 已处理。

## Git 提交建议

不要一次性 `git add .` 然后只提交一次；按题目分多次提交，保留“做题过程”：

```bash
git init
git add src/ exp/ret2text.py scripts/demo_ret2text.py
git commit -m "feat: ret2text - offset 0x70, jump 0x0804863a"
git add exp/ret2shellcode.py scripts/demo_ret2shellcode.py
git commit -m "feat: ret2shellcode - strncpy to buf2, setarch -X"
# ... 依次提交 ret2syscall / ret2libc1-3 / ret2dlresolve / 最终整理
```

提交后把仓库链接写进报告封面。
