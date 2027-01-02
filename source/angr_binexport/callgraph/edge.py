import angr

from angr_binexport.schema.binexport2_pb2 import BinExport2


def fill_call_graph_edges(project: angr.Project, proto: BinExport2) -> None:
    vertices = proto.call_graph.vertex
    edges = proto.call_graph.edge
    assert vertices, "fill the call graph vertices first"
    assert not edges, "call graph edges are already filled"

    index = {v.address: i for i, v in enumerate(vertices)}

    # NOTE: One edge per (caller, callee) pair, like Ghidra's exporter (IDA's has one per call site). BinDiff counts
    # repeated edges in its call graph MD index, which made matching across optimization levels worse.
    # NOTE: A tail call (a jump to another function) gets an edge too, like a far jump in IDA's exporter. angr keeps
    # a tail-called function as a function of its own, without the edge it would have no callers.
    # NOTE: Recursive calls give a self-edge (as in IDA).
    # NOTE: A PLT stub (THUNK) gets one edge to the function or import it jumps to, as in Ghidra's exporter.
    # Without it, a function the binary exports and calls through its own PLT has no callers, and BinDiff
    # can neither use the call graph for it nor tell it apart from its stub, which has the same name.
    # NOTE: Not from outgoing_function_targets(): it can return targets that no block of the function jumps to.
    functions = [project.kb.functions[vertex.address] for vertex in vertices]
    calls = {(f.addr, callee) for f in functions for _, callee in f.call_edge_addrs() if callee in index}
    jumps = {(f.addr, callee) for f in functions for _, callee, _ in f.jumpout_targets() if callee in index}
    pairs = calls | jumps
    for caller, callee in sorted(pairs):
        edges.add(source_vertex_index=index[caller], target_vertex_index=index[callee])

    # Cross-check against angr's call graph, which has one edge per (caller, callee) pair.
    angr_edges = [(s, t, kind) for s, t, kind in project.kb.functions.callgraph.edges(data="type") if s in index and t in index]
    angr_calls = {(s, t) for s, t, kind in angr_edges if kind == "call"}
    angr_jumps = {(s, t) for s, t, kind in angr_edges if kind == "transition"}
    assert pairs - jumps == angr_calls - jumps, f"call edges differ from angr's call graph: {(pairs - jumps) ^ (angr_calls - jumps)}"
    # NOTE: Only one way for jumps: angr's call graph keeps transition edges that are in no function's transition
    # graph any more (from before angr moved the function boundaries) and jumps to a function's own entry (loops).
    assert jumps <= angr_calls | angr_jumps, f"jump edges missing from angr's call graph: {jumps - angr_calls - angr_jumps}"
