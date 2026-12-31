
import io
import json

from ghidra.program.model.data import AbstractFloatDataType, AbstractIntegerDataType, ArrayDataType
from ghidra.program.model.data import BooleanDataType, CategoryPath, CharDataType, DataTypeConflictHandler
from ghidra.program.model.data import EnumDataType, FunctionDefinitionDataType, ParameterDefinition
from ghidra.program.model.data import ParameterDefinitionImpl, PointerDataType, StructureDataType
from ghidra.program.model.data import TypedefDataType, Undefined, Undefined1DataType, UnionDataType
from ghidra.program.model.data import VoidDataType, WideChar16DataType, WideChar32DataType
from ghidra.program.model.listing import Function, LocalVariableImpl, ParameterImpl
from ghidra.program.model.symbol import SourceType, SymbolUtilities
from java.lang import Exception as JavaException
from java.util import ArrayList

# in Jython an exception of Java is none of Python
FAILURES = (Exception, JavaException)
CATEGORY = CategoryPath("/recovered")
bad = []


def read_tables():
    tables = {"TYPES": [], "FUNCTIONS": [], "DATA": [], "NOTES": []}
    with io.open("%s" % getSourceFile().getAbsolutePath(), encoding="utf-8") as text:
        for line in text:
            if line.startswith("#: "):
                name, row = line[3:].split(" ", 1)
                tables[name].append(json.loads(row))
    return tables


def parameters(values):
    """One array, as only the latest versions also take single values. PyGhidra makes it of the list."""
    try:
        from jarray import array
    except ImportError:
        return values
    return array(values, ParameterDefinition)


class Types(object):
    def __init__(self, rows, manager):
        self.rows = dict((row[1], row) for row in rows)
        self.manager = manager
        self.made = {}
        self.busy = set()
        self.filled = set()
        self.functions = {}

    def of(self, kind, whole=False):
        """The type of a row. Its size is only right with `whole`, a pointer does not need it."""
        what = kind[0]
        if what == "name":
            return self.named(kind[1], whole)
        if what == "pointer":
            return PointerDataType(self.of(kind[1]), self.manager)
        if what == "const":
            return self.of(kind[1], whole)
        if what == "array":
            element = self.of(kind[1], True)
            return ArrayDataType(element, kind[2], element.getLength(), self.manager)
        if what == "bytes":
            if kind[1] <= 8:
                return Undefined.getUndefinedDataType(kind[1])
            return ArrayDataType(Undefined1DataType.dataType, kind[1], 1, self.manager)
        if what == "int":
            if kind[2]:
                return AbstractIntegerDataType.getSignedDataType(kind[1], self.manager)
            return AbstractIntegerDataType.getUnsignedDataType(kind[1], self.manager)
        if what == "float":
            return AbstractFloatDataType.getFloatDataType(kind[1], self.manager)
        if what == "wide":
            return WideChar16DataType.dataType if kind[1] == 2 else WideChar32DataType.dataType
        if what == "function":
            return self.function(kind)
        return {"bool": BooleanDataType, "char": CharDataType}.get(what, VoidDataType).dataType

    def function(self, kind):
        key = json.dumps(kind)
        if key not in self.functions:
            _, convention, result, params, more, _ = kind
            made = FunctionDefinitionDataType(CATEGORY, "function_%d" % len(self.functions), self.manager)
            self.functions[key] = made
            made.setReturnType(self.of(result, True))
            if params:
                made.setArguments(
                    parameters([ParameterDefinitionImpl(name or None, self.of(t, True), None) for name, t in params])
                )
            made.setVarArgs(bool(more))
            if convention and hasattr(made, "setCallingConvention"):
                made.setCallingConvention("__" + convention)
        return self.functions[key]

    def named(self, name, whole):
        row = self.rows.get(name)
        if row is None or name in self.busy:
            return VoidDataType.dataType
        if name not in self.made:
            self.busy.add(name)
            self.made[name] = self.manager.addDataType(self.declared(row), DataTypeConflictHandler.REPLACE_HANDLER)
            self.busy.discard(name)
        if whole and name not in self.filled:
            self.filled.add(name)
            self.fill(row)
        return self.made[name]

    def declared(self, row):
        kind, name = row[0], row[1]
        if kind == "struct":
            return StructureDataType(CATEGORY, name, row[3], self.manager)
        if kind == "union":
            return UnionDataType(CATEGORY, name, self.manager)
        if kind == "alias":
            return TypedefDataType(CATEGORY, name, self.of(row[3]), self.manager)
        made = EnumDataType(CATEGORY, name, row[3], self.manager)
        for value_name, value in row[5]:
            made.add(value_name, value)
        return made

    def fill(self, row):
        if row[0] == "alias":
            self.of(row[3], True)
        if row[0] not in ("struct", "union"):
            return
        made = self.made[row[1]]
        for name, at, kind, first, bits in row[4]:
            try:
                t = self.of(kind, True)
                size = t.getLength()
                if size <= 0:
                    continue
                if row[0] == "union":
                    if bits:
                        made.addBitField(t, bits, name or None, None)
                    else:
                        made.add(t, size, name or None, None)
                elif bits:
                    made.insertBitFieldAt(at, size, first, t, bits, name or None, None)
                else:
                    made.replaceAtOffset(at, t, size, name or None, None)
            except FAILURES as e:
                bad.append("field %s of %s: %s" % (name, row[1], e))
        if row[0] == "union" and made.getLength() < row[3]:
            # Ghidra leaves out what only fills it up
            made.add(self.of(["bytes", row[3]]), row[3], None, None)


def plain_name(name):
    return SymbolUtilities.replaceInvalidChars(name, True)


def make_function(at, size):
    found = getFunctionAt(at)
    if found is None:
        if getInstructionAt(at) is None:
            clearListing(at, at.add(max(size, 1) - 1))
            disassemble(at)
        found = createFunction(at, None)
    return found


def set_prototype(function, kind, types):
    _, convention, result, params, more, returns = kind
    if convention:
        function.setCallingConvention("__" + convention)
    if convention == "thiscall":
        # Ghidra adds the first parameter itself
        params = params[1:]
    function.setReturnType(types.of(result, True), SourceType.USER_DEFINED)
    new = ArrayList()
    for name, t in params:
        new.add(ParameterImpl(name or None, types.of(t, True), currentProgram))
    how = Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS
    function.replaceParameters(new, how, True, SourceType.USER_DEFINED)
    function.setVarArgs(bool(more))
    if not returns:
        function.setNoReturn(True)


def set_variables(function, items, types):
    entry = function.getEntryPoint()
    taken = set("%s" % p.getName() for p in function.getParameters())
    for name, kind, start, end, place, is_param in items:
        if is_param:
            continue
        # a variable that moves needs a name for each place
        own = name if name not in taken else "%s_%x" % (name, start)
        try:
            t = types.of(kind, True)
            if isinstance(place, int):
                new = LocalVariableImpl(own, t, place, currentProgram)
            else:
                # a value is there from the instruction behind its definition on
                before = getInstructionBefore(entry.add(start)) if start else None
                first = int(before.getAddress().subtract(entry)) if before is not None else 0
                register = currentProgram.getRegister(place.upper())
                new = LocalVariableImpl(own, first, t, register.getAddress(), currentProgram)
            function.addLocalVariable(new, SourceType.USER_DEFINED)
            taken.add(own)
        except FAILURES:
            pass


def set_data(at, name, kind, note, types):
    if name:
        createLabel(at, plain_name(name), True)
    if note:
        setPlateComment(at, note)
    if kind:
        t = types.of(kind, True)
        if t.getLength() > 0:
            clearListing(at, at.add(t.getLength() - 1))
            createData(at, t)


def main():
    tables = read_tables()
    image = currentProgram.getImageBase()
    types = Types(tables["TYPES"], currentProgram.getDataTypeManager())
    for row in tables["TYPES"]:
        try:
            types.named(row[1], True)
        except FAILURES as e:
            bad.append("type %s: %s" % (row[1], e))
    for at, size, name, kind, note, items in tables["FUNCTIONS"]:
        try:
            function = make_function(image.add(at - BASE), size)
            if function is None:
                bad.append("function %s at %#x" % (name, at))
                continue
            if name:
                function.setName(plain_name(name), SourceType.USER_DEFINED)
            if note:
                function.setComment(note)
            if kind:
                set_prototype(function, kind, types)
            set_variables(function, items, types)
        except FAILURES as e:
            bad.append("function %s: %s" % (name, e))
    for at, name, kind, note in tables["DATA"]:
        try:
            set_data(image.add(at - BASE), name, kind, note, types)
        except FAILURES as e:
            bad.append("variable %s: %s" % (name, e))
    for at, note in tables["NOTES"]:
        setEOLComment(image.add(at - BASE), note)
    println("%d functions, %d variables, %d types" % tuple(len(tables[t]) for t in ("FUNCTIONS", "DATA", "TYPES")))
    for what in bad[:50]:
        println("not set: " + what)


main()
