import angr
import cle

from angr_binexport.schema.binexport2_pb2 import BinExport2

Vertex = BinExport2.CallGraph.Vertex


def fill_call_graph_vertices(project: angr.Project, proto: BinExport2) -> None:
    assert not proto.HasField("call_graph"), "call_graph is already filled"

    functions = [f for f in project.kb.functions.values() if _is_real_function(project, f)]
    assert functions, "no functions found, run CFGFast first"

    vertices = proto.call_graph.vertex
    # Addresses are angr's as-is: ARM Thumb functions keep the low bit set, like the ELF symbols.
    # Flow graph instructions and call targets must use the same addresses, see BinDiff's reader.
    for function in sorted(functions, key=lambda f: f.addr):
        vertex = vertices.add(address=function.addr, type=_type(project, function))

        # Auto-generated names (sub_1234) are not real names, see BinExport2.CallGraph.Vertex.
        if not function.is_default_name:
            assert function.name
            # A PLT stub has the same name as its target. BinDiff only matches unique names, so use objdump's notation.
            vertex.mangled_name = f"{function.name}@plt" if vertex.type == Vertex.THUNK else function.name
        if function.demangled_name != function.name:
            # NOTE: This is likely only relevant for Karonte (C++)
            assert function.demangled_name
            vertex.demangled_name = function.demangled_name

    # BinDiff requires vertices sorted by address; duplicates would make them ambiguous.
    addresses = [v.address for v in vertices]
    assert addresses == sorted(set(addresses)), "vertex addresses must be sorted and unique"
    assert len(vertices) == len(functions)


# TODO: Define in the thesis what a real function is exactly.
def _is_real_function(project: angr.Project, function: angr.knowledge_plugins.Function) -> bool:
    # A function is real if its code is in the binary (minus angr's alignment padding), or if it
    # is a stub for a symbol the binary imports. This drops angr's other pseudo-functions:
    # syscalls and the placeholders for unresolved jumps/calls.
    main = project.loader.main_object
    if function.binary is main:
        return not function.is_alignment
    return function.is_simprocedure and function.name in main.imports


# NOTE: INVALID will never be returned. Functions >10,000 basic blocks get invalid and will be ignored by Google BinDiff.
# NOTE: LIBRARY will never be returned. Ghidra and Binary Ninja exports don't set LIBRARY either.
def _type(project: angr.Project, function: angr.knowledge_plugins.Function) -> int:
    obj = project.loader.find_object_containing(function.addr)

    if function.is_plt:
        assert obj is project.loader.main_object, f"PLT stub outside main object: {function}"
        return Vertex.THUNK

    # Imports are SimProcedure stubs in angr's extern object, they have no code in the binary.
    if function.is_simprocedure:
        assert isinstance(obj, cle.ExternObject), f"SimProcedure outside extern object: {function}"
        return Vertex.IMPORTED

    assert obj is project.loader.main_object, f"function outside main object: {function}"
    return Vertex.NORMAL
