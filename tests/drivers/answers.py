# rules for a driver: one processor register and one port get another answer, the rest is passed on
from pretend import PASS, instruction, port


@instruction("rdmsr")
def entry(m, insn):
    if m.ecx & 0xFFFFFFFF != 0xC0000082:
        return PASS
    m.eax, m.edx = 0x1234, 0x5678


@port(0xCFC, 4)
def pci(m, at, size, value=None):
    return PASS if value is not None else 0x11112222
