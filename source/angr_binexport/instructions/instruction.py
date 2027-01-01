import angr
import capstone

from angr_binexport.calls import call_targets, jump_targets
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
    call_target_by_address = {}
    block_size_by_address = {}
    for vertex in vertices:
        if vertex.type == Vertex.IMPORTED:  # Imports have no code in the binary.
            continue
        function = project.kb.functions[vertex.address]
        callees_by_call_site = call_targets(function)  # {block address: callee addresses}
        targets_by_jump_site = jump_targets(function)  # {block address: addresses jumped to outside the function}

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

            # angr ends a block at every call, so the call is the block's last instruction.
            # Calls to angr pseudo-functions (no vertex) get no target.
            callees = [address for address in callees_by_call_site.get(block.addr, []) if address in vertex_addresses]
            if callees:
                call_target_by_address[instructions[-1].address] = callees
            # A jump to another function (tail call, PLT stub) is the block's last instruction too. Like Ghidra's
            # exporter, it gets the function as call target; a block that falls through into the next function does not.
            jumped_to = [address for address in targets_by_jump_site.get(block.addr, []) if address in vertex_addresses]
            if jumped_to and instructions[-1].group(capstone.CS_GRP_JUMP):
                call_target_by_address.setdefault(instructions[-1].address, []).extend(jumped_to)
            else:
                assert not jumped_to or instructions[-1].mnemonic != ".byte", f"block {block.addr:#x} jumps to another function but its last instruction is not decoded"

    # Sorted by address, so a basic block is one range in this list unless blocks overlap within an instruction.
    for address in sorted(instruction_by_address):
        instruction = instruction_by_address[address]
        entry = proto.instruction.add(
            address=address,
            mnemonic_index=mnemonic_index_by_name[instruction.mnemonic],
            raw_bytes=bytes(instruction.bytes),
        )
        if address in call_target_by_address:
            targets = call_target_by_address[address]
            assert len(targets) == len(set(targets)), f"instruction {address:#x} has a call target twice"
            entry.call_target.extend(targets)
