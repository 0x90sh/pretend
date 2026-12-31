"""Describes the processors for `judge.py`.

Each one defines how Unicorn and Capstone are set up, which registers are compared, and which
differences are errors of Unicorn.
"""
import importlib, os, sys


class Arch:
    # Code around every case that loads and stores the registers Unicorn does not expose, and how
    # many instructions it has.
    before, behind, extra = b'', b'', 0
    avoid = None
    apart = None
    # (code) -> (name, operands, bytes), or None for words that Capstone does not know or gives a
    # wrong length.
    reads = None
    theirs = None
    choose = None
    ended = None
    # The current case: code, start registers, data, the result of Unicorn (event, number, registers,
    # memory changes) and that of the engine (event, number, address, registers, memory changes).
    case = b'', b'', b'', (), ()

    def __init__(self, name, uc, cs, bits, regs, unit=4, nop=b'', mode=0, feat=0, thumb=0, model=None, setup=None, intr=None, known=None, group=None, order='little', fix=None, same=None, alone=None, room=0x100000, words=None, row=None, data=None, key=None, code=7, side=None, more=0, leave=None, wrap=None):
        """The parameters that are not self-explanatory:

        - regs: (name in the engine, number in Unicorn, how it is filled, bits[, 'skip'])
        - cs: arguments for Capstone, or another object with a `disasm_lite` method
        - intr: results of the engine by the interrupt numbers of Unicorn
        - code: access rights of the code page
        - more: number of NOPs that run after the instruction
        - known(name, word, what): True for a difference that was checked and where the engine is right
        - fix(name, regs): returns other start values for an instruction
        - same(name, register, unicorn, engine): True if the values count as equal. For the register
          'memory' both are the changes as {offset: byte}, and self.base holds the original contents.
        - alone(name): True for instructions that are left out of sequences, because a known difference
          would affect the following instructions
        - words(rnd): an instruction to start from, where random words rarely form valid ones
        - row(name, code): code around the instruction that reveals state Unicorn does not expose, as (code,
          number of instructions, offset of the instruction). The number may be a pair (Unicorn, engine).
        - data(rnd, base): other initial contents of the memory
        - key(name): name under which an instruction is counted, for assemblers that add a condition to it
        - side(arch): replaces `judge.Side`, for registers that Unicorn does not expose
        - leave(name): True for instructions that this processor does not have and that are not generated
        - wrap = (n, m, f): f(name, word, regs, rnd) returns n instructions to run before the word, m to run
          after it, and the registers, for state that Unicorn exposes or accepts only through code
        """
        self.name, self.uc, self.cs, self.bits, self.regs = name, uc, cs, bits, regs
        self.unit, self.nop, self.mode, self.feat, self.thumb, self.model = unit, nop, mode, feat, thumb, model
        self.setup, self.intr, self.known, self.order = setup, intr or {}, known, order
        self.room, self.code = room, code
        self.fix, self.same, self.alone = fix, same, alone or (lambda n: n == '?')
        self.words, self.row, self.data = words, row, data
        self.key = key or (lambda n: n)
        self.side, self.more, self.leave = side, more, leave
        self.wrap = wrap
        self.take = self.tell = self.named = None
        self.group = group or (lambda r: r.rstrip('0123456789') or r)

    @property
    def front(self):
        """Number of bytes before the tested instruction."""
        return self.wrap[0] * self.unit if self.wrap else len(self.before)


ALL = {}


def load():
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'families')
    sys.path.insert(0, here)
    for f in sorted(os.listdir(here)):
        if f.endswith('.py'):
            for a in importlib.import_module(f[:-3]).processors():
                ALL[a.name] = a


load()
