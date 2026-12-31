"""Has the documented functions of Binary Ninja that the script needs, and prints what the script does."""

import sys
from types import ModuleType, SimpleNamespace


class Kind(SimpleNamespace):
    def __str__(self):
        return self.text


def kind(text, width=0, alignment=1):
    return Kind(text=text, width=width, alignment=alignment)


class Type:
    void = staticmethod(lambda: kind("void"))
    bool = staticmethod(lambda: kind("bool", 1))
    char = staticmethod(lambda: kind("char", 1))
    int = staticmethod(lambda width, sign=True: kind(("i" if sign else "u") + str(width), width))
    float = staticmethod(lambda width: kind("f" + str(width), width))
    pointer = staticmethod(lambda arch, to: kind("*" + to.text, 8))
    array = staticmethod(lambda of, count: kind("%s[%d]" % (of, count), of.width * count))
    structure_type = staticmethod(lambda made: made.done())
    enumeration_type = staticmethod(lambda arch, made, width, sign: kind("enum%d %s" % (width, made), width))

    @staticmethod
    def function(result, params, convention, more):
        return kind("%s(%s)" % (result, ", ".join("%s %s" % (p.type, p.name) for p in params)))

    @staticmethod
    def named_type_reference(what, name, type_id=None, alignment=1, width=0):
        return kind("%s %s:%d" % (what, name, width), width, alignment)


class StructureBuilder:
    @staticmethod
    def create(type, width):
        made = StructureBuilder()
        made.type, made.width, made.fields = type, width, []
        return made

    def insert(self, offset, type, name="", overwrite_existing=True):
        self.fields.append("%d %s %s" % (offset, type, name))

    def done(self):
        return kind("%s%d {%s}" % (self.type, self.width, ", ".join(self.fields)), self.width)


class Variable(SimpleNamespace):
    type = None


class Function:
    start = 0x1000
    # the size of the register, not that of the value
    arch = SimpleNamespace(
        regs={
            "rax": SimpleNamespace(full_width_reg="rax"),
            "eax": SimpleNamespace(full_width_reg="rax"),
            "xmm6": SimpleNamespace(full_width_reg="zmm6"),
            "zmm6": SimpleNamespace(full_width_reg="zmm6"),
        },
        get_reg_name=lambda number: ["eax", "zmm6"][number],
        calling_conventions={},
    )
    stack_layout = [SimpleNamespace(name="__return_addr", storage=0)]
    parameter_vars = []
    vars = [
        Variable(name="v1", source_type="register", storage=0, at=0x100D),
        Variable(name="v2", source_type="register", storage=1, at=0x1010),
        Variable(name="v3", source_type="stack", storage=-0x28),
    ]
    mlil = SimpleNamespace(get_var_definitions=lambda variable: [SimpleNamespace(address=variable.at)])

    def __setattr__(self, name, value):
        assert name in ("name", "comment", "type", "can_return"), name
        print("function", name, value)

    def create_user_stack_var(self, offset, type, name):
        print("stack", offset, type, name)

    def create_user_var(self, variable, type, name):
        print("variable", variable.name, type, name)


class View:
    start = 0
    arch = Function.arch
    types = {}
    functions = {}

    def get_type_by_name(self, name):
        return self.types.get(name)

    def define_user_type(self, name, made):
        self.types[name] = made
        print("type", name, made)

    def get_function_at(self, at):
        return self.functions.get(at)

    def create_user_function(self, at):
        self.functions[at] = Function()

    def update_analysis_and_wait(self):
        pass

    def define_user_data_var(self, at, type):
        print("data", hex(at), type)

    def define_user_symbol(self, symbol):
        print("symbol", *symbol)

    def set_comment_at(self, at, text):
        print("comment", hex(at), text)


sys.modules["binaryninja"] = module = ModuleType("binaryninja")
module.Type = Type
module.StructureBuilder = StructureBuilder
module.EnumerationBuilder = SimpleNamespace(create=lambda members: members)
module.FunctionParameter = lambda type, name="": SimpleNamespace(type=type, name=name)
module.NamedTypeReferenceClass = SimpleNamespace(
    StructNamedTypeClass="struct", UnionNamedTypeClass="union", EnumNamedTypeClass="enum", TypedefNamedTypeClass="alias"
)
module.StructureVariant = SimpleNamespace(StructStructureType="struct", UnionStructureType="union")
module.Symbol = lambda what, at, name: (what, hex(at), name)
module.SymbolType = SimpleNamespace(DataSymbol="data")
module.VariableSourceType = SimpleNamespace(RegisterVariableSourceType="register")

with open(sys.argv[1], encoding="utf-8") as script:
    exec(compile(script.read(), sys.argv[1], "exec"), {"__name__": "__main__", "bv": View()})
