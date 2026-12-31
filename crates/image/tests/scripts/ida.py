"""Has the documented functions of IDA 9 that the script needs, and prints what the script does."""

import sys
from types import ModuleType, SimpleNamespace

NAMES = ["rax", "rcx", "xmm6"]


def module(name, **what):
    sys.modules[name] = made = ModuleType(name)
    made.__dict__.update(what)
    return made


def says(name, result=True):
    def call(*args):
        print(name, *[hex(a) if isinstance(a, int) else a for a in args if isinstance(a, (int, str))])
        return result

    return call


class Tinfo:
    members = {0: "var_48", 0x100: "var_28"}

    def __init__(self, kind=None):
        pass

    def get_named_type(self, library, name):
        return name == "DWORD"

    def find_udm(self, member, how):
        return list(self.members).index(member.offset) if member.offset in self.members else -1

    def rename_udm(self, index, name):
        print("member", hex(list(self.members)[index] // 8), name)
        return 0


class Variable(SimpleNamespace):
    is_arg_var = False

    def is_stk_var(self):
        return self.register is None

    def is_reg_var(self):
        return self.register is not None

    def get_reg1(self):
        return self.register + 100

    def get_stkoff(self):
        return self.place


function = SimpleNamespace(start_ea=0x7FF600001000, end_ea=0x7FF600001040, frsize=0x38, frregs=0x10, fpd=0x20)
variables = [
    Variable(name="v1", register=0, width=4, defea=function.start_ea + 0xD),
    Variable(name="v2", register=2, width=8, defea=function.start_ea + 0x10),
    Variable(name="v3", register=None, place=0x28),
]
pseudocode = SimpleNamespace(get_lvars=lambda: variables, mba=SimpleNamespace(stkoff_ida2vd=lambda at: at + 8))

module("ida_auto", auto_wait=lambda: None)
module(
    "ida_bytes",
    DELIT_SIMPLE=0,
    get_flags=lambda ea: 0,
    is_code=lambda flags: False,
    del_items=lambda ea, how, size: True,
)
module("ida_frame", get_func_frame=lambda frame, found: True, add_frame_member=says("add_frame_member"))
module(
    "ida_funcs",
    get_func=lambda ea: function if function.start_ea <= ea < function.end_ea else None,
    add_func=says("add_func"),
    set_func_end=says("set_func_end"),
)
module("ida_name", SN_NOWARN=1, SN_NOCHECK=2, set_name=says("set_name"))
module(
    "ida_typeinf",
    BT_UNK_BYTE=1,
    STRMEM_OFFSET=1,
    get_idati=lambda: None,
    idc_parse_types=lambda text, flags: 0,
    tinfo_t=Tinfo,
    udm_t=SimpleNamespace,
)
module(
    "idaapi",
    BADADDR=(1 << 64) - 1,
    get_imagebase=lambda: 0x7FF600000000,
    # a register has the name of the part with this width
    get_reg_name=lambda number, width: NAMES[number] if width == (16 if number == 2 else 8) else "?",
)
module(
    "idc",
    create_insn=lambda ea: 1,
    SetType=says("SetType"),
    set_func_cmt=says("set_func_cmt"),
    set_cmt=says("set_cmt"),
    define_local_var=says("define_local_var"),
)
module(
    "ida_hexrays",
    init_hexrays_plugin=lambda: True,
    DecompilationFailure=RuntimeError,
    decompile=lambda ea: pseudocode,
    mreg2reg=lambda register, width: register - 100,
    rename_lvar=says("rename_lvar"),
)

with open(sys.argv[1], encoding="utf-8") as script:
    exec(compile(script.read(), sys.argv[1], "exec"), {"__name__": "__main__"})
