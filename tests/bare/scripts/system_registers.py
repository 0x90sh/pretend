"""Accesses model specific and coprocessor registers through the functions Unicorn has for them."""

from unicorn import UC_ARCH_ARM, UC_ARCH_ARM64, UC_ARCH_X86, UC_MODE_64, UC_MODE_ARM, Uc

u = Uc(UC_ARCH_X86, UC_MODE_64)
for n, v in [(0xC0000102, 0x1122334455), (0xC0000100, 0x7000), (0xC0000082, 0xFFFF800000001000)]:
    u.msr_write(n, v)
    print(hex(n), hex(u.msr_read(n)))

u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
for where, v in [((3, 3, 13, 0, 2), 0x1234567890), ((3, 3, 13, 0, 3), 77)]:
    u.cpr_write(*where, v)
    print(where, hex(u.cpr_read(*where)))

u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
for where, v in [((15, 0, 13, 0, 2, 0, False), 0x12345678), ((15, 0, 13, 0, 3, 0, False), 99)]:
    u.cpr_write(*where, v)
    print(where, hex(u.cpr_read(*where)))
