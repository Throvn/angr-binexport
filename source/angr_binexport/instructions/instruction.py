from collections import defaultdict

import angr

from angr_binexport.schema.binexport2_pb2 import BinExport2
from .decode import decode

Vertex = BinExport2.CallGraph.Vertex


def fill_instruction_list(project: angr.Project, proto: BinExport2) -> None:
    vertices = proto.call_graph.vertex
    assert vertices, "fill the call graph first, its functions define which code is exported"
    assert proto.mnemonic, "fill the mnemonics first, instructions refer to them by index"
    assert not proto.instruction, "instructions are already filled"

    vertex_addresses = {vertex.address for vertex in vertices}
    mnemonic_index_by_name = {mnemonic.name: i for i, mnemonic in enumerate(proto.mnemonic)}

    # Addresses are angr's as-is (ARM Thumb keeps the low bit), the same as the call graph vertices:
    # BinDiff links call targets, vertices and flow graphs by exact address.
    instruction_by_address = {}
    call_targets_by_address = defaultdict(set)
    block_size_by_address = {}
    cfg = project.kb.cfgs.get_most_accurate()
    for vertex in vertices:
        if vertex.type == Vertex.IMPORTED:  # Imports have no code in the binary.
            continue
        function = project.kb.functions[vertex.address]

        # function.blocks lifts each block with its CFG size. Blocks can overlap, normalize=True does not split all of them.
        for block in function.blocks:
            # A block shared by several functions is written once.
            if block.addr in block_size_by_address:
                assert block_size_by_address[block.addr] == block.size, f"block {block.addr:#x} differs between functions"
                continue
            block_size_by_address[block.addr] = block.size

            instructions = decode(project, block)  # angr's instructions, named by Capstone.
            assert sum(instruction.size for instruction in instructions) == block.size, f"block {block.addr:#x} is not fully decoded"
            for instruction in instructions:
                known = instruction_by_address.setdefault(instruction.address, instruction)
                assert (known.bytes, known.mnemonic) == (instruction.bytes, instruction.mnemonic), f"instruction {instruction.address:#x} is decoded differently in two blocks"

        # Like Ghidra's exporter, a jump to another function (tail call, PLT stub) gets it as call target too; a block
        # that falls through into the next function does not. Calls to angr pseudo-functions (no vertex) get no target.
        for block_address, callee in function.call_edge_addrs():
            if callee in vertex_addresses:
                call_instruction = cfg.get_any_node(block_address).instruction_addrs[-1]
                call_targets_by_address[call_instruction].add(callee)
        for block_address, callee, jump_address in function.jumpout_targets():
            if callee in vertex_addresses and callee != block_address + block_size_by_address[block_address]:
                assert jump_address in instruction_by_address, f"jump from block {block_address:#x} to {callee:#x} is not an exported instruction"
                call_targets_by_address[jump_address].add(callee)

    # Sorted by address, so a basic block is one range in this list unless blocks overlap within an instruction.
    for address in sorted(instruction_by_address):
        instruction = instruction_by_address[address]
        entry = proto.instruction.add(
            address=address,
            mnemonic_index=mnemonic_index_by_name[instruction.mnemonic],
            raw_bytes=bytes(instruction.bytes),
        )
        if address in call_targets_by_address:
            entry.call_target.extend(sorted(call_targets_by_address[address]))
