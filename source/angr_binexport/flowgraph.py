from collections import defaultdict

import angr
import networkx

from angr_binexport.schema.binexport2_pb2 import BinExport2

from .basicblock import MergedBlock

Vertex = BinExport2.CallGraph.Vertex
Edge = BinExport2.FlowGraph.Edge


def fill_flow_graphs(project: angr.Project, proto: BinExport2, merged_blocks: list[MergedBlock]) -> None:
    """Writes one flow graph per exported function into proto.flow_graph.

    angr block: a node of angr's function graph.
    Merged block: one or more angr blocks merged across calls (basicblock.py), one entry of proto.basic_block.
    Flow graphs are made of merged blocks, and refer to them by their index in merged_blocks (= index in proto.basic_block).
    """
    vertices = proto.call_graph.vertex
    assert vertices, "fill the call graph first, there is one flow graph per function"
    assert proto.basic_block and len(proto.basic_block) == len(merged_blocks), "fill the basic blocks first, flow graphs refer to them by index"
    assert not proto.flow_graph, "flow graphs are already filled"

    merged_index_by_angr_address = _map_angr_blocks_to_merged_indices(merged_blocks)
    merged_block_starts = {merged_block.address for merged_block in merged_blocks}

    for vertex in vertices:
        if vertex.type == Vertex.IMPORTED:  # No code, BinDiff gives these an empty flow graph itself.
            continue
        angr_graph = project.kb.functions[vertex.address].graph  # Local control flow only: calls and tail jumps are not edges.

        merged_indices = _merged_blocks_of_function(angr_graph, merged_index_by_angr_address)
        entry_merged_index = _entry_merged_block(vertex.address, merged_index_by_angr_address, merged_blocks)
        merged_successors = _edges_between_merged_blocks(angr_graph, merged_index_by_angr_address, merged_block_starts)
        _write_flow_graph(proto, merged_indices, entry_merged_index, merged_successors, merged_blocks)


def _map_angr_blocks_to_merged_indices(merged_blocks: list[MergedBlock]) -> dict[int, int]:
    """Returns {angr block address: index of the merged block containing it}.

    E.g. merged block 7 = angr blocks [0x1000, 0x1006] gives {0x1000: 7, 0x1006: 7}.
    """
    merged_index_by_angr_address = {}
    for merged_index, merged_block in enumerate(merged_blocks):
        for angr_address in merged_block.angr_block_addresses:
            merged_index_by_angr_address[angr_address] = merged_index
    return merged_index_by_angr_address


def _merged_blocks_of_function(angr_graph: networkx.DiGraph, merged_index_by_angr_address: dict[int, int]) -> list[int]:
    """Returns the indices of the function's merged blocks, sorted, e.g. [7, 8, 9].

    Sorted indices are sorted by address (merged_blocks is), BinDiff rejects the flow graph otherwise.
    """
    return sorted({merged_index_by_angr_address[angr_block.addr] for angr_block in angr_graph.nodes})


def _entry_merged_block(function_address: int, merged_index_by_angr_address: dict[int, int], merged_blocks: list[MergedBlock]) -> int:
    """Returns the index of the merged block the function starts with, e.g. 7."""
    entry_merged_index = merged_index_by_angr_address[function_address]
    # BinDiff aborts the diff if the entry merged block does not start at the function address.
    assert merged_blocks[entry_merged_index].address == function_address, f"entry merged block does not start at the function {function_address:#x}"
    return entry_merged_index


def _edges_between_merged_blocks(angr_graph: networkx.DiGraph, merged_index_by_angr_address: dict[int, int], merged_block_starts: set[int]) -> dict[int, list[int]]:
    """Returns {merged block index: indices of its successor merged blocks}, e.g. {7: [8, 9], 8: [9]}.

    These are the function's angr edges, translated to merged blocks. The call -> return site edges
    inside a merged block are left out.
    """
    merged_successors = defaultdict(list)
    for angr_source, angr_target in angr_graph.edges:
        # A merged-away angr block has a single incoming edge, the one from its call block, which
        # lies inside the merged block. Every other edge enters a merged block at its start.
        if angr_target.addr not in merged_block_starts:
            continue
        source_merged_index = merged_index_by_angr_address[angr_source.addr]
        target_merged_index = merged_index_by_angr_address[angr_target.addr]
        merged_successors[source_merged_index].append(target_merged_index)
    return merged_successors


def _write_flow_graph(proto: BinExport2, merged_indices: list[int], entry_merged_index: int, merged_successors: dict[int, list[int]], merged_blocks: list[MergedBlock]) -> None:
    """Adds one flow graph (its merged blocks, entry and edges) to proto.flow_graph.

    Edges are written sorted, so every run produces the same file.
    """
    flow_graph = proto.flow_graph.add(basic_block_index=merged_indices, entry_basic_block_index=entry_merged_index)
    for source_merged_index in sorted(merged_successors):
        target_merged_indices = sorted(merged_successors[source_merged_index])
        for target_merged_index in target_merged_indices:
            flow_graph.edge.add(
                source_basic_block_index=source_merged_index,
                target_basic_block_index=target_merged_index,
                type=_edge_type(merged_blocks[source_merged_index], merged_blocks[target_merged_index], len(target_merged_indices)),
            )


def _edge_type(source: MergedBlock, target: MergedBlock, successor_count: int) -> int:
    """Returns the BinExport edge type of source -> target.

    One successor: UNCONDITIONAL. Two: the fall-through (target directly after source) is
    CONDITION_FALSE, the other CONDITION_TRUE. More: SWITCH. BinDiff's matching never reads the
    edge type, so the number of successors is enough.
    """
    if successor_count == 1:
        return Edge.UNCONDITIONAL
    if successor_count == 2:
        is_fall_through = target.address == source.address + source.size
        return Edge.CONDITION_FALSE if is_fall_through else Edge.CONDITION_TRUE
    return Edge.SWITCH
