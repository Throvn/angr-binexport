import angr

from schema.binexport2_pb2 import BinExport2
from . import callgraph, metadata, instructions


class BinExport:
    """Wrapper around the BinExport2 protobuf, filled step by step by the fill_* methods."""

    def __init__(self) -> None:
        self.proto = BinExport2()

    def fill_meta_information(self, project: angr.Project) -> None:
        metadata.fill_meta_information(project, self.proto)

    def fill_call_graph(self, project: angr.Project) -> None:
        callgraph.fill_call_graph(project, self.proto)

    def fill_instructions(self, project: angr.Project) -> None:
        instructions.fill_instructions(project, self.proto)

    def serialize_to_string(self) -> bytes:
        assert self.proto.HasField("meta_information"), "meta_information is not filled"
        return self.proto.SerializeToString()
