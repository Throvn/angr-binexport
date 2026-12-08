import argparse
import sys
from pathlib import Path

# Make the project root importable (for `schema`) when run as `python3 source/main.py`.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import angr
from binexport import BinExport

# Recorded in the export (angr_export_info), the exported functions and blocks depend on them.
CFG_OPTIONS = {"normalize": True}


def main():
    parser = argparse.ArgumentParser(description="Export a binary to BinExport using angr.")
    parser.add_argument("path", help="path to the binary")
    args = parser.parse_args()

    project = angr.Project(args.path, auto_load_libs=False)
    # Recovers functions into project.kb.functions. normalize=True splits overlapping blocks.
    project.analyses.CFGFast(**CFG_OPTIONS)

    binexport = BinExport()
    binexport.fill_meta_information(project, CFG_OPTIONS)
    binexport.fill_call_graph(project)
    binexport.fill_instructions(project)
    binexport.fill_basic_blocks(project)
    binexport.fill_flow_graphs(project)

    # Written next to the input, e.g. examples/libpng.so -> examples/libpng.so.BinExport
    out_path = f"{args.path}.BinExport"
    with open(out_path, "wb") as f:
        f.write(binexport.serialize_to_string())
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main()
