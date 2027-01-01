from typing import NamedTuple

import angr


class Call(NamedTuple):
    """A call, or a jump to another function (tail call, PLT stub)."""

    caller: int  # Function address.
    block: int  # Address of the block that ends in the call.
    callee: int  # Function address.
    instruction: int | None  # Address of the call instruction, None if the block just falls through into the callee.
    is_jump: bool


def calls_between(project: angr.Project, function_addresses: set[int]) -> list[Call]:
    """Returns the calls between the given functions, sorted. One per call site and callee.

    Read from angr's CFG, its edges are block -> block with the jumpkind and the instruction they come from.
    """
    # NOTE: Not from kb.functions.callgraph: it has no call sites and keeps edges that no longer exist.
    cfg = project.kb.cfgs.get_most_accurate()
    assert cfg is not None, "no CFG found, run CFGFast first"

    calls = []
    for source, target, data in cfg.graph.edges(data=True):
        if source.function_address not in function_addresses or target.addr not in function_addresses:
            continue
        is_jump = data["jumpkind"] == "Ijk_Boring"
        if is_jump and target.addr == source.function_address:  # A loop to the function's own entry.
            continue
        if not is_jump and data["jumpkind"] != "Ijk_Call":  # E.g. Ijk_FakeRet, the return site of a call.
            continue
        falls_through = is_jump and target.addr == source.addr + source.size
        instruction = None if falls_through else data["ins_addr"]
        assert falls_through or instruction is not None, f"block {source.addr:#x} calls {target.addr:#x} without an instruction"
        calls.append(Call(source.function_address, source.addr, target.addr, instruction, is_jump))
    return sorted(calls, key=lambda call: (call.caller, call.block, call.callee))
