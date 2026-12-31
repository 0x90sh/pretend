"""Has the documented classes of Ghidra that the script needs, and prints what the script does."""

import sys
from types import ModuleType, SimpleNamespace


class DataType:
    def __init__(self, text, size):
        self.text, self.size = text, size

    def getLength(self):
        return self.size

    def __str__(self):
        return self.text


class Structure(DataType):
    def __init__(self, category, name, size, manager):
        super().__init__(name, size)

    def replaceAtOffset(self, offset, type, length, name, comment):
        assert offset + length <= self.size and length == type.getLength()
        print("field", self, offset, type, length, name)

    def insertBitFieldAt(self, offset, width, bit, type, bits, name, comment):
        print("bits", self, offset, width, bit, type, bits, name)


class Union(DataType):
    def __init__(self, category, name, manager):
        super().__init__(name, 1)

    def add(self, type, length, name, comment):
        self.size = max(self.size, length)
        print("part", self, type, length, name)


class Enum(DataType):
    def __init__(self, category, name, size, manager):
        super().__init__(name, size)

    def add(self, name, value):
        print("value", self, name, value)


class FunctionDefinition(DataType):
    def __init__(self, category, name, manager):
        super().__init__(name, -1)

    def setReturnType(self, type):
        self.result = type

    # an array until Ghidra 11, not single values
    def setArguments(self, all):
        print("definition", self, self.result, *all)

    def setVarArgs(self, more):
        pass


class Address:
    def __init__(self, at):
        self.at = at

    def add(self, by):
        return Address(self.at + by)

    def subtract(self, other):
        return self.at - other.at

    def __str__(self):
        return hex(self.at)


class Function:
    parameters = []

    def getEntryPoint(self):
        return Address(0x101000)

    def getParameters(self):
        return self.parameters

    def setName(self, name, source):
        print("name", name)

    def setComment(self, text):
        print("comment", text)

    def setReturnType(self, type, source):
        print("result", type)

    def replaceParameters(self, new, how, force, source):
        self.parameters = new
        print("parameters", *new)

    def setVarArgs(self, more):
        pass

    def addLocalVariable(self, variable, source):
        print("variable", variable)


class Parameter:
    def __init__(self, name, type, program):
        self.name, self.type = name, type

    def getName(self):
        return self.name

    def __str__(self):
        return "%s %s" % (self.type, self.name)


class ArrayList(list):
    add = list.append


def integer(letter):
    return staticmethod(lambda size, manager: DataType(letter + str(size), size))


def package(name, **what):
    sys.modules[name] = made = ModuleType(name)
    made.__dict__.update(what)


def one(name, size):
    return SimpleNamespace(dataType=DataType(name, size))


for name in ("ghidra", "ghidra.program", "ghidra.program.model", "java"):
    package(name)
package(
    "ghidra.program.model.data",
    AbstractFloatDataType=type("", (), {"getFloatDataType": integer("f")}),
    AbstractIntegerDataType=type("", (), {"getSignedDataType": integer("i"), "getUnsignedDataType": integer("u")}),
    ArrayDataType=lambda of, count, size, manager: DataType("%s[%d]" % (of, count), size * count),
    BooleanDataType=one("bool", 1),
    CategoryPath=str,
    CharDataType=one("char", 1),
    DataTypeConflictHandler=SimpleNamespace(REPLACE_HANDLER=None),
    EnumDataType=Enum,
    FunctionDefinitionDataType=FunctionDefinition,
    ParameterDefinition=None,
    ParameterDefinitionImpl=lambda name, type, comment: "%s %s" % (type, name),
    PointerDataType=lambda to, manager: DataType("*%s" % to, 8),
    StructureDataType=Structure,
    TypedefDataType=lambda category, name, base, manager: DataType(name, base.getLength()),
    Undefined=SimpleNamespace(getUndefinedDataType=lambda size: DataType("b%d" % size, size)),
    Undefined1DataType=one("b1", 1),
    UnionDataType=Union,
    VoidDataType=one("void", -1),
    WideChar16DataType=one("w2", 2),
    WideChar32DataType=one("w4", 4),
)
package(
    "ghidra.program.model.listing",
    Function=SimpleNamespace(FunctionUpdateType=SimpleNamespace(DYNAMIC_STORAGE_ALL_PARAMS=None)),
    LocalVariableImpl=lambda *all: " ".join(str(x) for x in all[:-1]),
    ParameterImpl=Parameter,
)
package(
    "ghidra.program.model.symbol",
    SourceType=SimpleNamespace(USER_DEFINED=None),
    SymbolUtilities=SimpleNamespace(replaceInvalidChars=lambda name, line: name.replace(" ", "_")),
)
package("java.lang", Exception=type("JavaException", (BaseException,), {}))
package("java.util", ArrayList=ArrayList)

# instructions of 3 bytes
before = lambda at: SimpleNamespace(getAddress=lambda: Address(at.at - 3))
manager = SimpleNamespace(addDataType=lambda made, handler: made)
known = {
    "currentProgram": SimpleNamespace(
        getImageBase=lambda: Address(0x100000),
        getDataTypeManager=lambda: manager,
        getRegister=lambda name: SimpleNamespace(getAddress=lambda: name),
    ),
    "getSourceFile": lambda: SimpleNamespace(getAbsolutePath=lambda: sys.argv[1]),
    "getFunctionAt": lambda at: None,
    "getInstructionAt": lambda at: None,
    "getInstructionBefore": before,
    "clearListing": lambda start, end: print("clear", start, end),
    "disassemble": lambda at: True,
    "createFunction": lambda at, name: Function(),
    "createData": lambda at, type: print("data", at, type),
    "createLabel": lambda at, name, primary: print("label", at, name),
    "setPlateComment": lambda at, text: print("plate", at, text),
    "setEOLComment": lambda at, text: print("line", at, text),
    "println": print,
}

with open(sys.argv[1], encoding="utf-8") as script:
    exec(compile(script.read(), sys.argv[1], "exec"), {"__name__": "__main__", **known})
