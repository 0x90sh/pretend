"""Rule for the serial port of door.c.

What the program writes goes to its output, what it reads comes from its input.
"""
from pretend import device


@device(0x10000000, 8)
def line(m, at, size, value):
    if value is not None:
        m.output(value)
    elif at & 7 == 5:
        return 1
    else:
        return (m.input(1) or b"\n")[0]
