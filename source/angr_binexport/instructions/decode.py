import logging
from types import SimpleNamespace

import angr

log = logging.getLogger(__name__)


def decode(project: angr.Project, block: angr.Block) -> list:
    """The instructions of block as angr's CFG recorded them, named by Capstone.

    One entry per instruction address of the block's CFG node: the Capstone instruction when Capstone decodes
    exactly that span, otherwise a ".byte" entry with the raw bytes (angr lifted bytes Capstone does not decode,
    or ended the block inside an instruction). So the entries always tile the block.
    """
    node = project.kb.cfgs.get_most_accurate().get_any_node(block.addr)
    assert node is not None, f"block {block.addr:#x} is not in the CFG"
    end = block.addr + block.size
    data = block.bytes
    assert len(data) == block.size, f"block {block.addr:#x}: {len(data)} bytes for size {block.size}"
    capstone_by_address = {instruction.address: instruction for instruction in block.capstone.insns}
    # The block starts the first span (a block VEX decoded nothing of, Ijk_NoDecode, has no instruction addresses);
    # the bytes after the last address, up to the CFG's block end, are the last span.
    boundaries = sorted({block.addr, *(a for a in node.instruction_addrs if a < end)}) + [end] if block.size else []
    # Capstone stops at the first bytes it cannot decode: resume at every instruction it did not get to.
    # Decode in bulk, not one instruction at a time: this keeps Thumb IT conditions (addeq instead of add).
    capstone = block.arch.capstone_thumb if block.thumb else block.arch.capstone
    for address in boundaries[:-1]:
        if address not in capstone_by_address:
            capstone_by_address.update((i.address, i) for i in capstone.disasm(data[address - block.addr :], address))
    instructions = []
    for address, next_address in zip(boundaries, boundaries[1:]):
        size = next_address - address
        instruction = capstone_by_address.get(address)
        if instruction is None or instruction.size != size:
            log.warning("block %#x: %d bytes at %#x lifted by angr, not decoded by Capstone", block.addr, size, address)
            raw = data[address - block.addr : next_address - block.addr]
            instruction = SimpleNamespace(address=address, size=size, bytes=raw, mnemonic=".byte", group=lambda _: False)
        assert len(instruction.bytes) == instruction.size, f"block {block.addr:#x}: instruction {address:#x} has {len(instruction.bytes)} bytes for size {instruction.size}"
        instructions.append(instruction)
    return instructions
