"""Rules for the three system calls of follow.c, for processors without Linux support."""
from pretend import syscall


@syscall("3")
def read(m, fd, to, n):
    data = m.input(n)
    m.write(to, data)
    return len(data)


@syscall("4")
def write(m, fd, at, n):
    m.output(m.read(at, n))
    return n


@syscall("1")
def leave(m, code):
    m.exit(code)
