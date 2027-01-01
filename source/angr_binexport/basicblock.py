from dataclasses import dataclass
from typing import NamedTuple

import angr

from angr_binexport.schema.binexport2_pb2 import BinExport2

Vertex = BinExport2.CallGraph.Vertex


class AngrBlock(NamedTuple):
    size: int
    is_merged_into_previous: bool  # Merged into the call block directly before it.


@dataclass(frozen=True)
class MergedBlock:
    """A BinExport basic block: an angr block, followed by the angr blocks merged into it."""

    angr_block_addresses: tuple[int, ...]  # In memory order, each directly after the previous one.
    size: int  # Sum of the angr block sizes.

    @property
    def address(self) -> int:
        return self.angr_block_addresses[0]


def fill_basic_blocks(project: angr.Project, proto: BinExport2) -> list[MergedBlock]:
    """Fills proto.basic_block. Returns the merged blocks; merged_blocks[i] is proto.basic_block[i]."""
    vertices = proto.call_graph.vertex
    assert vertices, "fill the call graph first, its functions define which code is exported"
    assert proto.instruction, "fill the instructions first, basic blocks are index ranges of them"
    assert not proto.basic_block, "basic blocks are already filled"

    angr_blocks = _collect_blocks(project, vertices)
    merged_blocks = _merge_blocks(angr_blocks)
    _write_blocks(proto, merged_blocks)
    return merged_blocks


def _collect_blocks(project: angr.Project, vertices) -> dict[int, AngrBlock]:
    """Every angr block of the exported functions, by address."""
    vertex_addresses = {vertex.address for vertex in vertices}
    angr_blocks = {}
    for vertex in vertices:
        if vertex.type == Vertex.IMPORTED:  # Imports have no code in the binary.
            continue
        function = project.kb.functions[vertex.address]
        graph = function.graph  # Local control flow: block -> block, a call block -> its return site.
        assert {block.addr for block in graph.nodes} == function.block_addrs_set, f"{function.name}: graph and blocks differ" # TODO: Can this check be ever false?
        merged = _return_sites_to_merge(function, graph, vertex_addresses)

        # A block shared by several functions is written once, so all of them must agree on its
        # size and on whether it is merged.
        for block in graph.nodes:
            assert block.size > 0, f"block {block.addr:#x} is empty"
            angr_block = AngrBlock(block.size, block.addr in merged)
            assert angr_blocks.setdefault(block.addr, angr_block) == angr_block, f"block {block.addr:#x} differs between functions"

    return angr_blocks


def _return_sites_to_merge(function: angr.knowledge_plugins.Function, graph, vertex_addresses: set[int]) -> set[int]:
    """Addresses of the blocks that are merged into the call block before them."""
    # angr ends a block at every call. Like Ghidra's and IDA's exporters, a call does not end a
    # BinExport block, so a block ending in a call is merged with the block it returns to. Same rule
    # as angr.analyses.bindiff.NormalizedFunction, but on the CFG block sizes (NormalizedBlock re-lifts
    # without a size, which makes blocks overlap).
    merged = set()
    # get_call_sites() only finds the blocks that end in a call. The return site is taken from
    # the graph: the return address in function.call_sites can be None although the graph has
    # the (confirmed) return edge.
    for call_block_address in function.get_call_sites():
        call_block = function.get_node(call_block_address)
        assert call_block is not None, f"call site {call_block_address:#x} is not a block of {function.name}"
        successors = list(graph.successors(call_block))
        # TODO: Make sure that this is really everything we need to merge blocks.
        # TODO: Also make sure that some obscure edge cases don't fuck up the logic.
        if (
            len(successors) == 1
            and successors[0].addr == call_block.addr + call_block.size  # Directly after the call.
            and graph.in_degree(successors[0]) == 1
            and successors[0].addr not in vertex_addresses  # A function entry always starts a block.
        ):
            merged.add(successors[0].addr)
    return merged


def _merge_blocks(angr_blocks: dict[int, AngrBlock]) -> list[MergedBlock]:
    """The BinExport blocks, sorted by address."""
    merged_blocks = []
    for address in sorted(angr_blocks):
        if angr_blocks[address].is_merged_into_previous:
            continue

        # Extend over the blocks merged into this one; they follow directly in memory.
        angr_block_addresses = [address]
        size = angr_blocks[address].size
        while (next_block := angr_blocks.get(address + size)) and next_block.is_merged_into_previous:
            angr_block_addresses.append(address + size)
            size += next_block.size
        merged_blocks.append(MergedBlock(tuple(angr_block_addresses), size))

    # Every angr block is in exactly one merged block.
    assert sum(len(block.angr_block_addresses) for block in merged_blocks) == len(angr_blocks)
    return merged_blocks


def _write_blocks(proto: BinExport2, merged_blocks: list[MergedBlock]) -> None:
    instructions = proto.instruction  # Sorted by address.
    index_by_address = {instruction.address: index for index, instruction in enumerate(instructions)}

    # Blocks can overlap, so each block follows its own instructions from its start.
    written = set()
    for block in merged_blocks:
        ranges = proto.basic_block.add().instruction_index
        address = block.address
        while address < block.address + block.size:
            index = index_by_address[address]
            written.add(index)
            if ranges and ranges[-1].end_index == index:
                ranges[-1].end_index = index + 1
            else:  # Another block's instruction lies in between (overlap within an instruction).
                ranges.add(begin_index=index, end_index=index + 1)
            address += len(instructions[index].raw_bytes)
        assert address == block.address + block.size, f"block {block.address:#x} ends inside an instruction"

    assert len(written) == len(instructions), "basic blocks do not cover all instructions"
