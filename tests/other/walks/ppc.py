"""Address translation of PowerPC, for ../tables.py.

Covers blocks, segments, hashed tables, radix trees and the software-loaded TLBs of small
processors.
"""
import ctypes
import struct

import unicorn as u
from unicorn import ppc_const as P

RAM, CODE, SETUP = 0x100000, 0x10000, 0x400
G = [getattr(P, f"UC_PPC_REG_{i}") for i in range(32)]
SHOWN = (7, 8, 9, 10)
IR, DR, PR = 0x20, 0x10, 0x4000
ISYNC, SYNC = 0x4C00012C, 0x7C0004AC


def x(xo, d=0, a=0, b=0, rc=0):
    return 31 << 26 | d << 21 | a << 16 | b << 11 | xo << 1 | rc


def mtspr(n, r):
    return x(467, r, n & 31, n >> 5)


def mfspr(n, r):
    return x(339, r, n & 31, n >> 5)


def mfcr(r):
    return x(19, r)


def picture():
    """Memory in which every word identifies its address and is an executable li."""
    return b"".join(struct.pack(">I", 14 << 26 | SHOWN[i >> 16] << 21 | i & 0xFFFF) for i in range(RAM // 4))


PICTURE = bytearray(picture())
KINDS = {"read": 0x80E40000, "byte": 0x88E40000, "write": 0x91640000, "store": 0x99640000}
for i, w in enumerate(KINDS.values()):
    struct.pack_into(">I", PICTURE, CODE + 0x40 * i, w)
PICTURE = bytes(PICTURE)


class Form:
    table = (0, 0)
    ways = "read read byte write store run".split()
    msr, bits, sort = 0, 32, u.UC_MODE_PPC32

    def __init__(self, model):
        self.model = model

    def start(self):
        uc = u.Uc(u.UC_ARCH_PPC, self.sort | u.UC_MODE_BIG_ENDIAN)
        if self.model is not None:
            uc.ctl_set_cpu_model(self.model)
        uc.mem_map(0, RAM)
        uc.mem_write(0, PICTURE)
        return uc

    def kernel(self, words, regs):
        """Runs kernel code at its real address."""
        # first, because on a 603 one of its bits swaps registers
        self.become(self.msr)
        for r, v in regs.items():
            self.uc.reg_write(G[r], v)
        self.uc.ctl_flush_tb()
        self.uc.mem_write(SETUP, struct.pack(f">{len(words) + 1}I", *words, ISYNC))
        self.uc.emu_start(SETUP, SETUP + 4 * len(words))

    def put(self, n, v):
        self.kernel([mtspr(n, 3), ISYNC], {3: v})

    def become(self, msr):
        self.uc.reg_write(P.UC_PPC_REG_MSR, msr)

    def after(self, before):
        return bytes(self.uc.mem_read(0, RAM))

    def accesses(self, R):
        """Runs random accesses on one machine with one random table.

        All random values of an access are drawn before it runs.
        """
        uc = self.uc = self.start()
        seen = self.fill(R)
        image, (table, size) = bytearray(uc.mem_read(0, RAM)), self.table
        for _ in range(40):
            what, at = R.choice(self.ways), R.choice(seen) ^ (R.choice([0, 0, 0, 1 << R.randrange(12, self.bits)]) | R.randrange(1 << 12))
            at &= ~3 if what not in ("byte", "store") else ~0
            if what == "run" and at & 0xFFF == 0xFFC:
                at -= 4
            how, text = self.mode(R, what == "run")
            asked = self.ask(R, at) if hasattr(self, "ask") and R.random() < 0.15 else None
            if asked:
                yield asked
                continue
            for r in SHOWN:
                uc.reg_write(G[r], 1)
            uc.reg_write(G[4], at)
            uc.reg_write(G[11], 0x11223344)

            self.become(how)
            uc.ctl(u.UC_CTL_TLB_FLUSH, u.UC_CTL_IO_WRITE)
            told = []
            h = uc.hook_add(u.UC_HOOK_INTR, lambda uc, n, _: (told.append(n), uc.emu_stop()))
            try:
                uc.emu_start(at if what == "run" else CODE + 0x40 * [*KINDS].index(what), (1 << self.bits) - 16, count=1)
                end = f"exception {told}" if told else "ok"
            except u.UcError as e:
                end = f"exception {told}" if told else f"error {e.errno}"
            uc.hook_del(h)
            self.become(self.msr)
            now = self.after(image)
            changed = [p for p in range(0x1000, RAM, 0x1000) if now[p:p + 0x1000] != image[p:p + 0x1000]]
            if end == "ok" and not [p for p in changed if not table <= p < table + size]:
                end += " " + " ".join(hex(uc.reg_read(G[r])) for r in SHOWN)
            for p in changed:
                end += " written " + ", ".join(f"{p + i:x}={now[p + i]:x}" for i in range(0x1000) if now[p + i] != image[p + i])
                image[p:p + 0x1000] = now[p:p + 0x1000]
                if not table <= p < table + size:
                    image[p:p + 0x1000] = PICTURE[p:p + 0x1000]
                    uc.mem_write(p, PICTURE[p:p + 0x1000])
            yield f"{what} {at:#x} {text}{self.odd(what, at, text == 'user')}", end

    def mode(self, R, run):
        user = R.random() < 0.5
        return (IR if run else DR) | (PR if user else 0), "user" if user else "kernel"

    def odd(self, what, at, user):
        """Describes what is special about an access, for `known`."""
        return ""

    def known(self, what, theirs, ours):
        return None


def marks(end):
    """Splits a result into the outcome and what the processor wrote to the table."""
    parts = end.split(" written ")
    table = [p for p in parts[1:] if p[0] in "cdef"]
    return [p for p in parts if p not in table], set(", ".join(table).split(", ")) - {""}


class Hash(Form):
    """Block registers, segment registers and a hashed table in memory."""
    table = (0xC0000, 0x20000)
    code = True

    def blocks(self, R):
        out, self.closed = [], []
        for n in range(528, 544, 2):
            if R.random() < 0.3:
                at, size, who, rights = R.getrandbits(32) & 0xFFFC0000, R.choice([0, 0, 1]), R.choice([1, 2, 3, 3]), R.randrange(4)
                self.put(n, at | size << 2 | who)
                self.put(n + 1, R.randrange(RAM >> 17) << 17 & ~(size << 17) | rights)
                out.append(at)
                self.closed.append((n < 536, who, at, size + 1 << 17, rights))
        return out

    def odd(self, what, at, user):
        run, store = what == "run", what in ("write", "store")
        if any(code == run and who >> (not user) & 1 and 0 <= at - start < size and (not rights or store and rights & 1)
               for code, who, start, size, rights in self.closed):
            return " closed"
        seg = self.seg[at >> 28]
        lo = self.found.get((seg & 0xFFFFFF, at & 0xFFFF000), 3)
        return " guarded" if lo & 8 else " without rights" if run and not lo & 3 and seg >> (29 if user else 30) & 1 else ""

    def known(self, what, theirs, ours):
        if "closed" in what and ours in ("exception [2]", "exception [3]"):
            return "a block without access rights denies the access, Unicorn looks for a page or runs the code"
        if "guarded" in what and ours == "exception [3]" and theirs.startswith("ok"):
            return "code in guarded memory does not run, which a bit in SRR1 reports"
        if marks(theirs)[0] == marks(ours)[0] and marks(theirs)[1] < marks(ours)[1]:
            return "the referenced bit is missing for guarded memory, or was set when code ran without the right to"
        if "without rights" in what and ours == "exception [3]" and theirs.startswith("ok"):
            return "a page that is not readable is not executable either"
        return None

    def segments(self, R):
        """Fills the segment registers. Some segments are reachable at two addresses."""
        ids = [R.getrandbits(24) for _ in range(6)]
        self.seg = [R.choice(ids) | R.randrange(4) << 29 | (R.random() < 0.1 and self.code) << 28 for _ in range(16)]
        if R.random() < 0.3:
            self.seg[R.randrange(16)] = 0x87F00000
        for i, v in enumerate(self.seg):
            self.kernel([x(210, 3, i), ISYNC], {3: v})

    def pages(self, R, seen):
        """Yields addresses, the two words of their page table entries and their primary hashes."""
        self.found, self.first = {}, {}
        for _ in range(24):
            at = R.choice(seen) ^ 1 << R.randrange(12, 32) if seen and R.random() < 0.6 else R.getrandbits(32)
            at &= 0xFFFFF000
            seg = self.seg[at >> 28]
            if seg >> 31 or (seg & 0xFFFFFF, at & 0xFFFF000) in self.found:
                continue
            seen.append(at)
            lo = R.randrange(1, 0xC0) << 12 | R.randrange(4) << 7 | R.choice([0, 0, 0, 0x10, 0x20, 0x40, 8 * self.code]) | R.randrange(4)
            self.found[seg & 0xFFFFFF, at & 0xFFFF000] = lo
            self.first[seg & 0xFFFFFF, at & 0xFFFF000] = at >> 28
            yield at, 1 << 31 | (seg & 0xFFFFFF) << 7 | at >> 22 & 63, lo, seg & 0x7FFFF ^ at >> 12 & 0xFFFF

    def fill(self, R):
        uc, mask = self.uc, R.randrange(2)
        uc.mem_write(self.table[0], bytes(self.table[1]))
        seen = self.blocks(R)
        self.segments(R)
        self.put(25, self.table[0] | mask)
        for at, hi, lo, hash in self.pages(R, seen):
            second = R.random() < 0.3
            hash ^= -1 if second else 0
            group = self.table[0] | (hash >> 10 & mask) << 16 | (hash & 0x3FF) << 6
            free = [e for e in range(group, group + 64, 8) if not uc.mem_read(e, 1)[0]]
            if free:
                uc.mem_write(R.choice(free), struct.pack(">II", hi | second << 6, lo))
        return seen


class Old(Hash):
    """The 601, whose block registers have another format."""
    code = False

    def blocks(self, R):
        out, self.closed = [], []
        for n in range(528, 536, 2):
            if R.random() < 0.5:
                at, size, rights = R.getrandbits(32) & 0xFFFC0000, R.choice([0, 0, 1]), R.randrange(16)
                swap = not hasattr(self.uc, "_m")
                self.put(n + swap, at | rights)
                self.put(n + (not swap), R.randrange(RAM >> 17) << 17 & ~(size << 17) | 0x40 | size)
                out.append(at)
                if not rights & 3:
                    self.closed.append((True, rights >> 2, at, size + 1 << 17, 0))
        return out


class Soft(Hash):
    """Processors whose TLB entries are loaded by software."""
    table = (0, 0)

    def fill(self, R):
        self.segments(R)
        seen = []
        for at, hi, lo, _ in self.pages(R, seen):
            self.enter(R, at, hi, lo)
        return seen + self.blocks(R)

    def enter(self, R, at, hi, lo):
        """Loads an entry with tlbld. SRR1 selects one of the two entries of a set.

        After an instruction miss Unicorn has a wrong address in its registers, so there are no
        entries for code.
        """
        if hasattr(self.uc, "_m"):
            self.put(977, hi)
        else:
            self.kernel([x(595, 7, at >> 28), 0x54E8023E, x(210, 8, at >> 28), ISYNC], {})
            self.uc.reg_write(P.UC_PPC_REG_MSR, DR)
            self.uc.reg_write(G[4], at)
            h = self.uc.hook_add(u.UC_HOOK_INTR, lambda uc, n, _: uc.emu_stop())
            self.uc.emu_start(CODE, 0xFFFFFFF0, count=1)
            self.uc.hook_del(h)
            self.kernel([x(210, 7, at >> 28), ISYNC], {7: self.uc.reg_read(G[7])})
        self.kernel([mtspr(982, 4), mtspr(27, 5), SYNC, x(978, 0, 0, 6), SYNC, ISYNC], {4: lo, 5: R.randrange(2) << 17, 6: at})

    def odd(self, what, at, user):
        text = super().odd(what, at, user)
        page = self.seg[at >> 28] & 0xFFFFFF, at & 0xFFFF000
        if self.first.get(page, at >> 28) != at >> 28:
            text += " by another segment"
        elif what in ("write", "store") and not self.found.get(page, 0x80) & 0x80:
            text += " unmarked"
        return text

    def known(self, what, theirs, ours):
        if "unmarked" in what and ours == "exception [80]" and theirs.startswith("ok"):
            return "the first store to a page raises an exception, so that software sets the changed bit"
        if "another segment" in what and theirs in ("exception [78]", "exception [79]", "exception [80]"):
            return "entries are matched by the number of the segment, Unicorn compares the upper bits of the address"
        return super().known(what, theirs, ours)


class Soft745x(Soft):
    def fill(self, R):
        self.used = set()
        self.kernel([mfspr(1008, 3), 0x64630400, mtspr(1008, 3), ISYNC], {})
        return super().fill(R)

    def enter(self, R, at, hi, lo):
        """Loads an entry for code and for data, which are not separate in Unicorn.

        The lowest bit of the address selects one of the two entries of a set. Unicorn ignores it,
        so each set gets only one page.
        """
        if at >> 12 & 63 in self.used:
            return
        self.used.add(at >> 12 & 63)
        for load in (978, 1010):
            self.kernel([mtspr(981, 3), mtspr(982, 4), SYNC, x(load, 0, 0, 6), SYNC, ISYNC], {3: hi, 4: lo, 6: at | R.randrange(2)})


class Zones(Form):
    """The 405: entries loaded by software, and zones that deny or grant access to them."""
    sizes = (1, 1, 1, 2, 3, 4)
    space = 0

    def fill(self, R):
        seen, self.used = [], [None] * 64
        self.pid, other = R.sample(range(1, 256), 2)
        self.pids = [self.pid, self.pid, 0, other]
        for i in R.sample(range(1, 64), 30):
            near = seen and R.random() < 0.5
            at, size = R.choice(seen) ^ 1 << R.randrange(12, 32) if near else R.getrandbits(32), R.choice(self.sizes)
            inside = (1024 << 2 * size) - 1
            at &= ~inside
            pid, space = R.choice(self.pids), R.randrange(2) * self.space
            if at < RAM or any(e and (e[0] ^ at) & ~(e[1] | inside) == 0 for e in self.used):
                continue
            seen.append(at)
            self.used[i] = at, inside, pid, space
            self.enter(R, i, at, size, pid, space, R.randrange(RAM >> 12) << 12 & ~inside)
        self.last(R)
        return seen

    def last(self, R):
        self.put(944, R.getrandbits(32))
        self.put(945, self.pid)

    def enter(self, R, i, at, size, pid, space, real):
        self.put(945, pid)
        self.kernel([x(978, 5, 4, 1), x(978, 3, 4, 0), ISYNC], {3: at | size << 7 | 0x40, 4: i, 5: real | R.randrange(4) << 8 | R.randrange(16) << 4 | R.randrange(16)})


class Always(Zones):
    """The 440: translation is always on, IR and DR select one of two address spaces."""
    sizes, space = (1, 1, 1, 2, 3, 4, 5), 1

    def start(self):
        uc = self.uc = super().start()
        uc.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
        self.first()
        uc.ctl_set_tlb_mode(u.UC_TLB_CPU)
        return uc

    def first(self):
        """Maps everything that the comparison itself needs."""
        self.kernel(self.words(), {3: 0x250, 4: 0, 5: 0, 6: 0x3F})

    def words(self):
        return [x(978, 3, 4, 0), x(978, 5, 4, 1), x(978, 6, 4, 2), ISYNC]

    def last(self, R):
        self.put(48, self.pid)

    def enter(self, R, i, at, size, pid, space, real):
        self.put(946, pid)
        self.kernel(self.words(), {3: at | space << 8 | size << 4 | 0x200, 4: i, 5: real, 6: R.randrange(8) << 13 | R.randrange(64) | R.choice([0, 63])})

    def ask(self, R, at):
        """Looks up the entry of an address with tlbsx. and reads it with tlbre."""
        space = R.randrange(2)
        self.put(946, space << 16 | self.pid)
        self.kernel([x(914, 7, 0, 4, 1), mfcr(8)], {4: at, 7: 0})
        n, cr = (self.uc.reg_read(G[r]) for r in (7, 8))
        what = f"find {at:#x} space {space}"
        if not cr >> 29 & 1:
            return what, "nothing"
        self.kernel([x(946, 7 + w, 4, w) for w in range(3)] + [mfspr(946, 10)], {4: n})
        return what, " ".join(hex(self.uc.reg_read(G[r])) for r in (4, 7, 8, 9, 10))

    def known(self, what, theirs, ours):
        if what.startswith("find") and ours == "nothing" and int(theirs.split()[1], 16) >> 8 & 1 != int(what[-1]):
            return "tlbsx searches the address space named by MMUCR, Unicorn searches both"
        return None

    def mode(self, R, run):
        user, space = R.random() < 0.5, R.random() < 0.5
        return space * (IR if run else DR) | (PR if user else 0), f"{'user' if user else 'kernel'} space {space:d}"


class E500(Always):
    """The e500: entries are written through the MAS registers.

    There are sets of small pages, and a few entries for large ones.
    """
    big = 16

    def write(self, *mas):
        self.kernel([mtspr(624, 3), mtspr(625, 4), mtspr(626, 5), mtspr(627, 6), x(978), ISYNC], dict(zip((3, 4, 5, 6), mas)))

    def first(self):
        self.write(1 << 28, 0xC0000500, 0, 0x3F)

    def enter(self, R, i, at, size, pid, space, real):
        small = size == 1 and i >= self.big
        if small:
            i = R.randrange(2)
        elif i >= self.big:
            return
        self.write((not small) << 28 | i << 16, 1 << 31 | pid << 16 | space << 12 | size << 8, at | R.randrange(4) << 3, real | R.randrange(64) | R.choice([0, 63]))

    def last(self, R):
        super().last(R)
        self.put(633, 0)
        self.put(634, 0)
        for _ in range(3):
            at, inside, _, _ = R.choice([e for e in self.used if e])
            self.kernel([x(786, 0, 0, 3), ISYNC], {3: at | R.randrange(inside + 1) & ~0xFFF | R.randrange(2) << 3})

    def ask(self, R, at):
        """Looks up the entry of an address with tlbsx, which puts it into the MAS registers."""
        space = R.randrange(2)
        self.put(630, self.pid << 16 | space)
        self.kernel([x(914, 0, 0, 4)] + [mfspr(624 + i, 7 + i) for i in range(4)], {4: at})
        now = [self.uc.reg_read(G[r]) for r in (7, 8, 9, 10)]
        now[0] &= ~0xFFF
        return f"find {at:#x} space {space}", " ".join(map(hex, now)) if now[1] >> 31 else "nothing"


class Wide(Form):
    """The POWER10 in hypervisor mode, the default 64-bit model of Unicorn.

    No register of Unicorn can set the hypervisor bit of MSR, so MSR is written to the saved
    context, where it has a fixed offset.
    """
    bits, sort, msr = 64, u.UC_MODE_PPC64, 1 << 63 | 1 << 60
    partition = 0xBF000
    table = (0xBF000, 0x41000)

    def become(self, msr):
        if hasattr(self.uc, "_m"):
            return super().become(msr)
        c = self.uc.context_save()
        ctypes.memmove(ctypes.cast(c.context, ctypes.c_void_p).value + 680, struct.pack("<Q", msr), 8)
        self.uc.context_restore(c)

    def mode(self, R, run):
        how, text = super().mode(R, run)
        return how | self.msr, text

    def words(self, at, *v):
        self.uc.mem_write(at, struct.pack(f">{len(v)}Q", *v))

    def fill(self, R):
        self.words(self.table[0], *[0] * (self.table[1] // 8))
        seen = self.pages(R)
        self.put(464, self.partition)
        return seen


class Tree(Wide):
    """Radix trees for the process and for the kernel.

    Kernel addresses have the two highest bits set.
    """

    def pages(self, R):
        self.free, self.pid, seen = 0xC0000, R.randrange(1, 256), []
        self.put(48, self.pid)
        self.put(318, 0x50000C)
        processes = self.take(0x1000)
        self.words(self.partition, 1 << 63, processes)
        trees = self.trees = []
        for pid in (self.pid, 0):
            root = R.choice([13, 13, 13, 5, 9])
            at, size = self.take(8 << root), 39 + root
            self.words(processes + 16 * pid, (size - 31 >> 3) << 61 | at | (size - 31 & 7) << 5 | root)
            trees.append((at, root, size))
        for _ in range(24):
            kernel = R.random() < 0.4
            node, bits, left = trees[kernel]
            at = R.choice(seen) ^ 1 << R.randrange(12, left) if seen and R.random() < 0.6 else R.getrandbits(left)
            at &= (1 << left) - 0x1000
            while node:
                left -= bits
                place = node + (at >> left & (1 << bits) - 1) * 8
                e, = struct.unpack(">Q", self.uc.mem_read(place, 8))
                if left <= 16 or left == 21 and R.random() < 0.1:
                    if not e:
                        real = R.randrange(1, 0xBF) << 12 & -1 << left
                        self.words(place, 3 << 62 | real | R.randrange(4) << 7 | R.choice([0, 0, 0, 0, 1, 2, 3]) << 4 | R.choice([7, R.randrange(16)]))
                        seen.append(at | (kernel and 3 << 62))
                    break
                if not e and self.free + 0x1000 <= RAM:
                    bits = 5 if left == 21 and R.random() < 0.3 else 9
                    e = 1 << 63 | self.take(0x1000) | bits
                    self.words(place, e)
                node, bits = 0 if e >> 62 == 3 else e & 0xFFFFF00, e & 31
        return seen

    def odd(self, what, at, user):
        inner = at & (1 << 62) - 1
        return " outside" if inner >> self.trees[at >> 63][2] else ""

    def known(self, what, theirs, ours):
        if "outside" in what and ours in ("exception [65]", "exception [66]"):
            return "an address beyond the end of the tree: Unicorn ignores its upper bits"
        if marks(theirs)[0] == marks(ours)[0] and marks(theirs)[1] < marks(ours)[1]:
            return "the referenced bit was already set by an access beyond the end of the tree"
        return None

    def take(self, n):
        at = self.free + n - 1 & -n
        self.free = at + n
        return at


class Segments(Wide):
    """The segment lookaside buffer, and the hashed table named by partition 0."""

    def pages(self, R):
        self.put(318, 0xC)
        self.words(self.partition, 0xC0000, 0)
        self.segs, seen, there = [], [], set()
        ids = [R.getrandbits(40) for _ in range(4)]
        for n in R.sample(range(1, 32), 14) + [0]:
            tera = R.random() < 0.3
            bits = 40 if tera else 28
            at = (R.choice(self.segs)[0] ^ 1 << R.randrange(bits, 64) if self.segs and R.random() < 0.5 else R.getrandbits(64)) & -1 << bits
            if any((at ^ s[0]) >> max(bits, s[1]) == 0 for s in self.segs):
                continue
            base, how = R.choice([(12, 0), (12, 0), (16, 0x110), (24, 0x100)])
            id = R.choice(ids) & (-1 << 12 if tera else -1)
            low = tera << 62 | id << 12 | R.randrange(4) << 10 | (R.random() < 0.1) << 9 | how | R.randrange(2) << 7
            self.kernel([x(402, 5, 0, 4), ISYNC], {4: at | 1 << 27 | n, 5: low})
            self.segs.append((at, bits, base, id, tera))
            if len(self.segs) == 4:
                self.kernel([x(498, R.choice([0, 0, 1, 2, 3, 4, 6, 7])), ISYNC], {})
        for _ in range(40):
            at, bits, base, id, tera = R.choice(self.segs)
            inner = R.getrandbits(bits)
            page, how = R.choice({12: [(12, 0), (12, 0), (16, 7), (24, 0x38)], 16: [(16, 1), (16, 1), (24, 8)], 24: [(24, 0)]}[base])
            if page == 24:
                inner &= ~0xF00000
            seen.append(at | inner & ~0xFFF)
            long = id << 28 | inner
            if (long >> page, base) in there:
                continue
            there.add((long >> page, base))
            hash = (id >> 12 ^ id >> 12 << 25 if tera else id) ^ inner >> base
            second = R.random() < 0.3
            group = 0xC0000 | ((~hash if second else hash) & 0x7FF) << 7
            free = [e for e in range(group, group + 128, 16) if not self.uc.mem_read(e + 7, 1)[0]]
            if not free:
                continue
            real = R.randrange(1, 0xBF) << 12 & -1 << page
            pp = R.choice([0, 1, 2, 3, 1 << 63 | 2])
            self.words(R.choice(free), long >> 23 << 7 | (page > 12) << 2 | second << 1 | 1,
                       tera << 58 | real | how << 12 | R.randrange(4) << 7 | R.choice([0, 0, 0, 0, 4, 8, 0x10, 0x20]) | pp)
        for _ in range(2):
            at, bits, _, _, tera = R.choice(self.segs)
            if R.random() < 0.3:
                self.kernel([x(434, 0, 0, 4), ISYNC], {4: at | tera << 25})
        return seen

    def after(self, before):
        now = super().after(before)
        for p in range(0xC0000, RAM, 16):
            # Unicorn writes the accessed mark two bytes too far, into the next entry
            if now[p] != before[p]:
                self.uc.mem_write(p - 2, now[p:p + 1])
                self.uc.mem_write(p, bytes(before[p:p + 1]))
        return super().after(before)

    def ask(self, R, at):
        """Reads entries with slbmfee, slbmfev and slbfee."""
        self.kernel([x(915, 7, 0, 4), x(851, 8, 0, 4), x(979, 9, 0, 5, 1), mfcr(10)], {4: R.randrange(32), 5: at})
        *now, cr = (self.uc.reg_read(G[r]) for r in (7, 8, 9, 10))
        return f"find {at:#x}", " ".join(map(hex, now)) + f" {cr >> 28}"


FORMS = {
    "ppc-hash": Hash(P.UC_CPU_PPC32_750_V3_1),
    "ppc-601": Old(P.UC_CPU_PPC32_601_V2),
    "ppc-603": Soft(P.UC_CPU_PPC32_603E_V4),
    "ppc-745x": Soft745x(P.UC_CPU_PPC32_7457A_V1_2),
    "ppc-405": Zones(P.UC_CPU_PPC32_405GPD),
    "ppc-440": Always(P.UC_CPU_PPC32_440EPB),
    "ppc-e500": E500(P.UC_CPU_PPC32_E500_V20),
    "ppc-e500mc": E500(P.UC_CPU_PPC32_E500MC),
    "ppc64-radix": Tree(None),
    "ppc64-hash": Segments(None),
}
