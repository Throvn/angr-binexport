"""Export examples/libpng16.so.16.38.0 with the library API, then read the file back."""

from pathlib import Path

from angr_binexport import export
from angr_binexport.schema.angr_export_pb2 import angr_export_info
from angr_binexport.schema.binexport2_pb2 import BinExport2

binary = Path(__file__).resolve().parent.parent / "examples" / "libpng16.so.16.38.0"
out_path = binary.with_name(binary.name + ".BinExport")

out_path.write_bytes(export(binary))
print(f"wrote {out_path}")

be = BinExport2.FromString(out_path.read_bytes())
info = be.Extensions[angr_export_info]
print(f"{be.meta_information.executable_name} ({be.meta_information.architecture_name}), angr {info.angr_version}")
print(f"{len(be.call_graph.vertex)} functions, {len(be.basic_block)} basic blocks, {len(be.instruction)} instructions")
