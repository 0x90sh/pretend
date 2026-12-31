"""Runs a Cortex-M firmware that uses a serial port, a clock controller and an LED."""
import json
import os
import struct

from unicorn import *
from unicorn.arm_const import *

FLASH, RAM = 0x08000000, 0x20000000
code = bytes.fromhex(json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "code.json")))["firmware"])
uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
uc.mem_map(FLASH, 0x10000, UC_PROT_READ | UC_PROT_EXEC)
uc.mem_map(RAM, 0xC00)
uc.mem_write(FLASH, code)

said, asked, led = [], [0], []


def serial_read(uc, offset, size, user):
    asked[0] += 1
    return 0x80 if asked[0] % 3 else 0


def serial_write(uc, offset, size, value, user):
    said.append(chr(value))


def clock_read(uc, offset, size, regs):
    return regs.get(offset, 0) | (2 if offset == 0 and regs.get(0, 0) & 1 else 0)


def clock_write(uc, offset, size, value, regs):
    regs[offset] = value


uc.mmio_map(0x40011000, 0x400, serial_read, None, serial_write, None)
uc.mmio_map(0x40023800, 0x400, clock_read, regs := {8: 0x1234}, clock_write, regs)
uc.mem_map(0x40020000, 0x400)
uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, kind, at, n, v, _: led.append((hex(at), n, v)), None, 0x40020000, 0x400203FF)
uc.hook_add(UC_HOOK_INTR, lambda uc, n, _: print("interrupt", n, uc.mem_read(uc.reg_read(UC_ARM_REG_PC) - 2, 2).hex(), hex(uc.reg_read(UC_ARM_REG_CONTROL)), hex(uc.reg_read(UC_ARM_REG_SP))))
blocks = set()
uc.hook_add(UC_HOOK_BLOCK, lambda uc, at, n, _: blocks.add(at))

sp, start = struct.unpack("<II", code[:8])
uc.reg_write(UC_ARM_REG_SP, sp)
uc.emu_start(start, 0, count=100000)
print("".join(said))
print(led, asked, regs, len(blocks) > 10)
print([(hex(a), hex(b), p) for a, b, p in uc.mem_regions()])
print(hex(uc.reg_read(UC_ARM_REG_MSP)), hex(uc.reg_read(UC_ARM_REG_PSP)), uc.mem_read(RAM, 8).hex())

for at in (RAM + 0xBFC, RAM + 0xBFE, RAM + 0xC00, 0x40020400):
    uc.reg_write(UC_ARM_REG_R0, at)
    uc.mem_write(RAM + 0x800, b"\x01\x68\x00\xbf")
    try:
        uc.emu_start(RAM + 0x801, RAM + 0x804)
        print(hex(at), "ok")
    except UcError as e:
        print(hex(at), e)
