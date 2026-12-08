import angr

from schema.binexport2_pb2 import BinExport2
from . import basicblock, callgraph, flowgraph, metadata, instructions


class BinExport:
    """Wrapper around the BinExport2 protobuf, filled step by step by the fill_* methods."""

    def __init__(self) -> None:
        self.proto = BinExport2()
        self._merged_blocks: list[basicblock.MergedBlock] = []  # Set by fill_basic_blocks.

    def fill_meta_information(self, project: angr.Project, cfg_options: dict) -> None:
        metadata.fill_meta_information(project, self.proto, cfg_options)

    def fill_call_graph(self, project: angr.Project) -> None:
        callgraph.fill_call_graph(project, self.proto)

    def fill_instructions(self, project: angr.Project) -> None:
        instructions.fill_instructions(project, self.proto)

    def fill_basic_blocks(self, project: angr.Project) -> None:
        self._merged_blocks = basicblock.fill_basic_blocks(project, self.proto)

    def fill_flow_graphs(self, project: angr.Project) -> None:
        assert self._merged_blocks, "run fill_basic_blocks first!"
        flowgraph.fill_flow_graphs(project, self.proto, self._merged_blocks)

    def serialize_to_string(self) -> bytes:
        assert self.proto.HasField("meta_information"), "meta_information is not filled"
        return self.proto.SerializeToString()
