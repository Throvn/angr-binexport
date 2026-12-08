import angr

from angr_binexport.schema.binexport2_pb2 import BinExport2
from .edge import fill_call_graph_edges
from .vertex import fill_call_graph_vertices

def fill_call_graph(project: angr.Project, proto: BinExport2) -> None:
    assert not proto.HasField("call_graph"), "call_graph is already filled"

    fill_call_graph_vertices(project, proto)
    fill_call_graph_edges(project, proto)

