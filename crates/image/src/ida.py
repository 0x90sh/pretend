
import ida_auto
import ida_bytes
import ida_frame
import ida_funcs
import ida_name
import ida_typeinf
import idaapi
import idc


def has_type(name):
    library = ida_typeinf.get_idati() if hasattr(ida_typeinf, "get_idati") else ida_typeinf.cvar.idati
    return ida_typeinf.tinfo_t().get_named_type(library, name)


def set_types():
    open_types = [(name, text) for name, text, known in TYPES if not (known and has_type(name))]
    if not open_types or ida_typeinf.idc_parse_types("".join(text for _, text in open_types), 0) == 0:
        return []
    return [name for name, text in open_types if ida_typeinf.idc_parse_types(text, 0) != 0 and not has_type(name)]


def set_name(ea, name):
    flags = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | getattr(ida_name, "SN_FORCE", 0x800)
    return not name or ida_name.set_name(ea, name, flags)


def make_function(ea, size):
    found = ida_funcs.get_func(ea)
    if found and found.start_ea == ea:
        return True
    if found:
        ida_funcs.set_func_end(found.start_ea, ea)
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, max(size, 1))
        idc.create_insn(ea)
    return ida_funcs.add_func(ea, ea + size if size else idaapi.BADADDR) or ida_funcs.add_func(ea)


def in_frame(found, place):
    # the return address is behind the variables and the saved registers
    return found.frsize + found.frregs + place


def name_on_stack(found, at, name):
    if hasattr(ida_frame, "add_frame_member"):
        frame = ida_typeinf.tinfo_t()
        member = ida_typeinf.udm_t()
        member.offset = at * 8
        if ida_frame.get_func_frame(frame, found):
            index = frame.find_udm(member, ida_typeinf.STRMEM_OFFSET)
            if index >= 0 and member.offset == at * 8:
                return frame.rename_udm(index, name)
        return ida_frame.add_frame_member(found, name, at, ida_typeinf.tinfo_t(ida_typeinf.BT_UNK_BYTE))
    import ida_struct
    frame = ida_frame.get_frame(found)
    member = ida_struct.get_member(frame, at)
    if member and member.soff == at:
        return ida_struct.set_member_name(frame, at, name)
    return ida_struct.add_struc_member(frame, name, at, ida_bytes.byte_flag(), None, 1)


def name_in_listing(ea, items):
    found = ida_funcs.get_func(ea)
    for name, start, end, place, _ in items:
        try:
            if isinstance(place, int):
                name_on_stack(found, in_frame(found, place), name)
            elif not place.startswith("xmm"):
                idc.define_local_var(ea + start, min(ea + end, found.end_ea), place, name)
        except Exception:
            pass


def rename_variable(hexrays, ea, variable, name):
    if hasattr(hexrays, "rename_lvar"):
        return hexrays.rename_lvar(ea, variable.name, name)
    info = hexrays.lvar_saved_info_t()
    info.ll = variable
    info.name = name
    return hexrays.modify_user_lvar_info(ea, hexrays.MLI_NAME, info)


def name_in_pseudocode(hexrays, ea, items):
    try:
        function = hexrays.decompile(ea)
    except hexrays.DecompilationFailure:
        return
    if not function:
        return
    found = ida_funcs.get_func(ea)
    # the decompiler has places of its own on the stack below the frame
    on_stack = getattr(getattr(function, "mba", None), "stkoff_ida2vd", lambda at: at)
    taken = set(name for name, _, _, _, is_param in items if is_param)
    for variable in list(function.get_lvars()):
        if variable.is_arg_var:
            continue
        best = None
        for name, start, end, place, is_param in items:
            if name in taken:
                continue
            if isinstance(place, int):
                fits = variable.is_stk_var() and variable.get_stkoff() == on_stack(in_frame(found, place))
                far = 0
            else:
                fits = variable.is_reg_var()
                if fits:
                    number = hexrays.mreg2reg(variable.get_reg1(), variable.width)
                    width = 16 if place.startswith("xmm") else POINTER
                    fits = (idaapi.get_reg_name(number, width) or "") == place
                # a value is there from the instruction behind its definition on
                at = variable.defea - ea
                fits = fits and start - 15 <= at < end
                far = abs(at - start)
            if fits and (best is None or far < best[0]):
                best = (far, name)
        if best and rename_variable(hexrays, ea, variable, best[1]):
            taken.add(best[1])


def main():
    ida_auto.auto_wait()
    delta = idaapi.get_imagebase() - BASE
    bad = ["type " + name for name in set_types()]
    try:
        import ida_hexrays
        hexrays = ida_hexrays if ida_hexrays.init_hexrays_plugin() else None
    except ImportError:
        hexrays = None
    for ea, size, name, prototype, note, _ in FUNCTIONS:
        ea += delta
        if not make_function(ea, size):
            bad.append("function %s at %#x" % (name, ea))
        if not set_name(ea, name):
            bad.append("name %s at %#x" % (name, ea))
        if prototype and not idc.SetType(ea, prototype + ";"):
            bad.append("prototype of %s" % name)
        if note:
            idc.set_func_cmt(ea, note, 1)
    for ea, name, kind, note in DATA:
        ea += delta
        if not set_name(ea, name):
            bad.append("name %s at %#x" % (name, ea))
        if kind and not idc.SetType(ea, kind + ";"):
            bad.append("type of %s" % name)
        if note:
            idc.set_cmt(ea, note, 1)
    for ea, note in NOTES:
        idc.set_cmt(ea + delta, note, 0)
    ida_auto.auto_wait()
    for ea, _, _, _, _, items in FUNCTIONS:
        if items and ida_funcs.get_func(ea + delta):
            name_in_listing(ea + delta, items)
            if hexrays:
                name_in_pseudocode(hexrays, ea + delta, items)
    print("%d functions, %d variables, %d types" % (len(FUNCTIONS), len(DATA), len(TYPES)))
    for what in bad[:50]:
        print("not set: " + what)


main()
