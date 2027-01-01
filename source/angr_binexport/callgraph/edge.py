import angr

from angr_binexport.calls import call_targets, jump_targets
from angr_binexport.schema.binexport2_pb2 import BinExport2


def fill_call_graph_edges(project: angr.Project, proto: BinExport2) -> None:
    vertices = proto.call_graph.vertex
    edges = proto.call_graph.edge
    assert vertices, "fill the call graph vertices first"
    assert not edges, "call graph edges are already filled"

    index = {v.address: i for i, v in enumerate(vertices)}

    # NOTE: One edge per call site and callee, like the IDA and Binary Ninja exporters: 
    # becasue BinDiff keeps repeated edges and counts them in its call graph MD index. (Ghidra apparently never exports duplicate edges)
    # NOTE: A tail call (a jump to another function) gets an edge too, like a far jump in IDA's exporter. angr keeps
    # a tail-called function as a function of its own, without the edge it would have no callers.
    # NOTE: Recursive calls give a self-edge (as in IDA).
    # NOTE: A PLT stub (THUNK) gets one edge to the function or import it jumps to, as in Ghidra's exporter.
    # Without it, a function the binary exports and calls through its own PLT has no callers, and BinDiff
    # can neither use the call graph for it nor tell it apart from its stub, which has the same name.
    jumps = set()  # (caller, callee) of the jump edges
    for source, vertex in enumerate(vertices):
        function = project.kb.functions[vertex.address]
        targets_by_call_site = call_targets(function)
        # Overlapping blocks can end in the same call, which would give it two edges.
        ends = [site + function.get_node(site).size for site in targets_by_call_site]
        assert len(ends) == len(set(ends)), f"{function.name}: two blocks end in the same call"
        for call_site, targets in sorted(targets_by_call_site.items()):
            for target in targets:
                # Calls to angr pseudo-functions (e.g. unresolved indirect calls) have no vertex.
                # Only allow edges to existing vertices
                if target in index:
                    edges.add(source_vertex_index=source, target_vertex_index=index[target])
        for target in sorted(set().union(*jump_targets(function).values())):
            if target in index:
                edges.add(source_vertex_index=source, target_vertex_index=index[target])
                jumps.add((vertex.address, target))

    # Cross-check against angr's call graph, which has one edge per (caller, callee) pair.
    # TODO: include the number of same edges (e.g. if a function calls another function twice).
    pairs = {(vertices[e.source_vertex_index].address, vertices[e.target_vertex_index].address) for e in edges}
    expected = {
        (s, t): data["type"]
        for s, t, data in project.kb.functions.callgraph.edges(data=True)
        if s in index and t in index and data["type"] in ("call", "transition")
    }
    calls = {pair for pair, kind in expected.items() if kind == "call"}
    assert pairs - jumps == calls - jumps, f"call edges differ from angr's call graph: {(pairs - jumps) ^ (calls - jumps)}"
    # NOTE: Only one way for jumps: angr's call graph keeps transition edges that are in no function's transition
    # graph any more (from before angr moved the function boundaries) and jumps to a function's own entry (loops).
    assert jumps <= expected.keys(), f"jump edges missing from angr's call graph: {jumps - expected.keys()}"
