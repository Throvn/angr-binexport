import angr

from angr_binexport.calls import call_targets
from angr_binexport.schema.binexport2_pb2 import BinExport2


def fill_call_graph_edges(project: angr.Project, proto: BinExport2) -> None:
    vertices = proto.call_graph.vertex
    edges = proto.call_graph.edge
    assert vertices, "fill the call graph vertices first"
    assert not edges, "call graph edges are already filled"

    index = {v.address: i for i, v in enumerate(vertices)}

    # NOTE: One edge per call site and callee, like the IDA and Binary Ninja exporters: 
    # becasue BinDiff keeps repeated edges and counts them in its call graph MD index. (Ghidra apparently never exports duplicate edges)
    # NOTE: Tail calls are seen as jumps, not calls, so they
    # get no edge (as in IDA). 
    # NOTE: Recursive calls give a self-edge (as in IDA).
    for source, vertex in enumerate(vertices):
        function = project.kb.functions[vertex.address]
        for call_site, targets in sorted(call_targets(function).items()):
            for target in targets:
                # Calls to angr pseudo-functions (e.g. unresolved indirect calls) have no vertex.
                # Only allow edges to existing vertices
                if target in index:
                    edges.add(source_vertex_index=source, target_vertex_index=index[target])

    # Cross-check against angr's call graph, which has one edge per (caller, callee) pair.
    # TODO: include the number of same edges (e.g. if a function calls another function twice).
    pairs = {(vertices[e.source_vertex_index].address, vertices[e.target_vertex_index].address) for e in edges}
    expected = {
        (s, t)
        for s, t, data in project.kb.functions.callgraph.edges(data=True)
        if data["type"] == "call" and s in index and t in index
    }
    assert pairs == expected, f"call edges differ from angr's call graph: {pairs ^ expected}"
