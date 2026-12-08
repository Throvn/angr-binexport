# angr-binexport

## Setup

Tested with Python 3.15 on macOS. All dependencies are pinned in `requirements.txt`.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m grpc_tools.protoc -Isource --python_out=source --pyi_out=source source/angr_binexport/schema/binexport2.proto source/angr_binexport/schema/angr_export.proto
```

The last command generates the Python bindings in `source/angr_binexport/schema/`. Rerun it after changing a `.proto` file.

`source/angr_binexport/schema/angr_export.proto` extends BinExport2 with how the file was produced (angr and capstone versions, CFG options, exporter commit). BinDiff and other readers skip it.

## Example

`python3 source/write_example.py` exports `examples/libpng16.so.16.38.0` through the library API to `examples/libpng16.so.16.38.0.BinExport` and prints a summary of it.

## Usage

`python3 source/main.py <binary>` writes `<binary>.BinExport` next to the binary.

## As a library

```sh
pip install git+<repo-url>      # or: pip install -e path/to/angr-binexport
```

```python
from angr_binexport import export

data = export("path/to/binary")  # also accepts an angr.Project, and cfg_options for CFGFast
with open("binary.BinExport", "wb") as f:
    f.write(data)
```
