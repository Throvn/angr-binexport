# angr-binexport

## Setup

Tested with Python 3.15 on macOS. All dependencies are pinned in `requirements.txt`.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m grpc_tools.protoc -I. --python_out=. --pyi_out=. schema/binexport2.proto schema/angr_export.proto
```

The last command generates the Python bindings in `schema/`. Rerun it after changing a `.proto` file.

`schema/angr_export.proto` extends BinExport2 with how the file was produced (angr and capstone versions, CFG options, exporter commit). BinDiff and other readers skip it.

## Example

`python -m source.write_example` writes a minimal one-function `test.BinExport` to the project root.

## Usage

`python3 source/main.py <binary>` writes `<binary>.BinExport` next to the binary.
