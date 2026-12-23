import angr

from angr_binexport.schema.binexport2_pb2 import BinExport2
from .decode import decode

Vertex = BinExport2.CallGraph.Vertex


def fill_mnemonics(project: angr.Project, proto: BinExport2) -> None:
    assert proto.call_graph.vertex, "fill the call graph first, its functions define which code is exported"
    assert not proto.mnemonic, "mnemonics are already filled"

    names = set()
    for vertex in proto.call_graph.vertex:
        if vertex.type == Vertex.IMPORTED:  # Imports have no code in the binary.
            continue
        for angr_block in project.kb.functions[vertex.address].blocks:
            names.update(instruction.mnemonic for instruction in decode(project, angr_block))
    assert names, "exported functions contain no instructions"

    # The order does not matter to BinDiff (instructions refer to mnemonics by index, BinDiff only
    # uses the string). Sorted so that the output is independent of the order angr walks its angr blocks.
    for name in sorted(names):
        assert name and not any(c.isspace() for c in name), f"unexpected mnemonic: {name!r}"
        proto.mnemonic.add(name=name)
