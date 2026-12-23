import logging
from types import SimpleNamespace

import angr
import pyvex

log = logging.getLogger(__name__)


def decode(block: angr.Block) -> list:
    """The instructions of block as angr lifted them, named by Capstone.

    One entry per instruction of angr's lift (the VEX IMarks): the Capstone instruction when Capstone decodes
    exactly that span, otherwise a ".byte" entry with the raw bytes (angr lifted bytes Capstone does not decode,
    or ended the block inside an instruction). So the entries always tile the block.
    """
    end = block.addr + block.size
    # Read before block.vex: it trims block.size and block.bytes to what VEX lifted, which is less when angr
    # ended the block inside an instruction (or VEX decoded nothing). The block is as long as angr's CFG says
    # (basicblock.py uses that size); the bytes VEX left are ".byte".
    data = block.bytes
    assert len(data) == block.size, f"block {block.addr:#x}: {len(data)} bytes for size {block.size}"
    capstone_by_address = {instruction.address: instruction for instruction in block.capstone.insns}
    # From the IMark statements rather than block.instruction_addrs, which drops the instructions after an empty
    # IMark (VEX emits those on nonsense bytes). angr has a few empty blocks (size 0); lifting one raises.
    imarks = {s.addr + s.delta for s in block.vex.statements if isinstance(s, pyvex.stmt.IMark) and s.len} if block.size else set()
    block.size = end - block.addr
    assert all(block.addr <= address < end for address in imarks), f"block {block.addr:#x}: angr instruction outside the block"
    # Bytes before angr's first instruction (VEX decoded nothing at all: Ijk_NoDecode) are ".byte" like those after
    # its last one.
    boundaries = sorted({block.addr, *imarks}) + [end] if block.size else []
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
