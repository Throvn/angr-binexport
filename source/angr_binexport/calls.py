from collections import defaultdict

import angr

# NOTE: THIS IS A BUGFIX FOR ANGR

def call_targets(function: angr.knowledge_plugins.Function) -> dict[int, list[int]]:
    """Returns {call site block address: addresses of its callees, sorted}, e.g. {0x1000: [0x2000]}.

    Read from the function's transition graph, which has one call edge per (call site, callee).
    """
    # NOTE: Not from function.call_sites / get_call_target(): they keep one callee per call site,
    # the last one angr added. angr adds an indirect call as a call to UnresolvableCallTarget first
    # and its resolved callee later (e.g. libxml2's xmlFree(p) -> free), so call_sites can keep the
    # placeholder and lose the real callee.
    targets = defaultdict(set)
    for source, target, data in function.transition_graph.edges(data=True):
        if data.get("type") == "call":
            targets[source.addr].add(target.addr)
    return {call_site: sorted(callees) for call_site, callees in targets.items()}


def thunk_targets(function: angr.knowledge_plugins.Function) -> list[int]:
    """Returns the addresses a PLT stub jumps to, sorted, e.g. [0x500010] (an import) or [0x406791]
    (a function of the binary itself, which the binary exports and calls through its own PLT).

    Read from the function's transition graph: the stub's jump out of the function.
    """
    assert function.is_plt, f"{function.name} is not a PLT stub"
    return sorted({
        target.addr
        for _, target, data in function.transition_graph.edges(data=True)
        if data.get("type") == "transition" and data.get("outside")
    })
