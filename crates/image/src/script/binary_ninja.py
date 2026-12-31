
from binaryninja import EnumerationBuilder, FunctionParameter, NamedTypeReferenceClass, StructureBuilder
from binaryninja import StructureVariant, Symbol, SymbolType, Type, VariableSourceType

REFERENCES = {
    "struct": NamedTypeReferenceClass.StructNamedTypeClass,
    "union": NamedTypeReferenceClass.UnionNamedTypeClass,
    "enum": NamedTypeReferenceClass.EnumNamedTypeClass,
    "alias": NamedTypeReferenceClass.TypedefNamedTypeClass,
}
VARIANTS = {"struct": StructureVariant.StructStructureType, "union": StructureVariant.UnionStructureType}


class Types:
    def __init__(self, view, rows):
        self.view = view
        self.kinds = {row[1]: row[0] for row in rows}
        # what the libraries of the platform define stays as it is
        self.rows = [row for row in rows if row[2] or view.get_type_by_name(row[1]) is None]
        self.open = {row[1]: row for row in self.rows if row[0] not in VARIANTS}

    def of(self, kind):
        what = kind[0]
        if what == "name":
            return self.named(kind[1])
        if what == "pointer":
            return Type.pointer(self.view.arch, self.of(kind[1]))
        if what == "const":
            return self.of(kind[1])
        if what == "array":
            return Type.array(self.of(kind[1]), kind[2])
        if what == "bytes":
            if kind[1] in (1, 2, 4, 8, 16):
                return Type.int(kind[1], False)
            return Type.array(Type.int(1, False), kind[1])
        if what == "int":
            return Type.int(kind[1], bool(kind[2]))
        if what == "float":
            return Type.float(kind[1])
        if what == "wide":
            return Type.wide_char(kind[1])
        if what == "function":
            _, convention, result, params, more, _ = kind
            return Type.function(
                self.of(result),
                [FunctionParameter(self.of(t), name) for name, t in params],
                self.view.arch.calling_conventions.get(convention),
                bool(more),
            )
        return {"bool": Type.bool, "char": Type.char}.get(what, Type.void)()

    def named(self, name):
        if name not in self.kinds:
            return Type.void()
        self.define_small(name)
        known = self.view.get_type_by_name(name)
        size = (known.alignment, known.width) if known is not None else (1, 0)
        return Type.named_type_reference(REFERENCES[self.kinds[name]], name, None, *size)

    def define_small(self, name):
        row = self.open.pop(name, None)
        if row is None:
            return
        if row[0] == "enum":
            values = EnumerationBuilder.create([(name, value) for name, value in row[5]])
            made = Type.enumeration_type(self.view.arch, values, row[3], bool(row[4]))
        else:
            made = self.of(row[3])
        self.view.define_user_type(row[1], made)

    def define(self):
        # the sizes come first, a field may have a type from further down
        for row in self.rows:
            if row[0] in VARIANTS:
                self.view.define_user_type(row[1], self.structure(row, []))
        for row in self.rows:
            self.define_small(row[1])
        for row in self.rows:
            if row[0] in VARIANTS and row[4]:
                self.view.define_user_type(row[1], self.structure(row, row[4]))

    def structure(self, row, fields):
        made = StructureBuilder.create(type=VARIANTS[row[0]], width=row[3])
        units = []
        for name, at, kind, _, bits in fields:
            if bits and units and units[-1][3] and units[-1][1] == at:
                # bit fields of one unit become one field with all their names
                units[-1][0] += "_" + name
            else:
                units.append([name, at, kind, bits])
        for name, at, kind, _ in units:
            made.insert(at, self.of(kind), name or "part_%x" % at, False)
        return Type.structure_type(made)


def return_address(function):
    for variable in function.stack_layout:
        if variable.name == "__return_addr":
            return variable.storage
    return 0


def set_variables(function, items, types):
    registers = function.arch.regs
    taken = {name for name, _, _, _, _, is_param in items if is_param}
    behind = return_address(function)
    for name, kind, _, _, place, is_param in items:
        if isinstance(place, int) and name not in taken:
            function.create_user_stack_var(behind + place, types.of(kind), name)
            taken.add(name)
    code = function.mlil
    params = list(function.parameter_vars)
    for variable in list(function.vars) if code is not None else []:
        if variable.source_type != VariableSourceType.RegisterVariableSourceType or variable in params:
            continue
        register = function.arch.get_reg_name(variable.storage)
        if register not in registers:
            continue
        best = None
        for name, kind, start, end, place, _ in items:
            if name in taken or isinstance(place, int) or place not in registers:
                continue
            if registers[place].full_width_reg != registers[register].full_width_reg:
                continue
            for definition in code.get_var_definitions(variable):
                # a value is there from the instruction behind its definition on
                at = definition.address - function.start
                if start - 15 <= at < end and (best is None or abs(at - start) < best[0]):
                    best = (abs(at - start), name, kind)
        if best:
            function.create_user_var(variable, variable.type or types.of(best[2]), best[1])
            taken.add(best[1])


def describe(function, name, kind, note, types):
    if name:
        function.name = name
    if note:
        function.comment = note
    if kind:
        function.type = types.of(kind)
        if not kind[5]:
            function.can_return = False


def set_data(view, at, name, kind, note, types):
    if name:
        view.define_user_symbol(Symbol(SymbolType.DataSymbol, at, name))
    if note:
        view.set_comment_at(at, note)
    if kind and kind != ["void"]:
        view.define_user_data_var(at, types.of(kind))


def main(view):
    delta = view.start - BASE
    bad = []
    types = Types(view, TYPES)
    types.define()
    for at, *_ in FUNCTIONS:
        if view.get_function_at(at + delta) is None:
            view.create_user_function(at + delta)
    view.update_analysis_and_wait()
    for at, _, name, kind, note, _ in FUNCTIONS:
        function = view.get_function_at(at + delta)
        if function is None:
            bad.append("function %s at %#x" % (name, at + delta))
            continue
        try:
            describe(function, name, kind, note, types)
        except Exception as e:
            bad.append("function %s: %s" % (name, e))
    for at, name, kind, note in DATA:
        try:
            set_data(view, at + delta, name, kind, note, types)
        except Exception as e:
            bad.append("variable %s: %s" % (name, e))
    for at, note in NOTES:
        view.set_comment_at(at + delta, note)
    view.update_analysis_and_wait()
    for at, _, name, _, _, items in FUNCTIONS:
        function = view.get_function_at(at + delta)
        if items and function is not None:
            try:
                set_variables(function, items, types)
            except Exception as e:
                bad.append("variables of %s: %s" % (name, e))
    view.update_analysis_and_wait()
    print("%d functions, %d variables, %d types" % (len(FUNCTIONS), len(DATA), len(TYPES)))
    for what in bad[:50]:
        print("not set: " + what)


main(bv)
