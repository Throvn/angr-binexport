# angr-binexport

## Setup

Tested with Python 3.15 on macOS. All dependencies are pinned in `requirements.txt`.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m grpc_tools.protoc -Ischema --python_out=schema --pyi_out=schema schema/binexport2.proto
```

The last command generates the Python bindings in `schema/`. Rerun it after changing the `.proto` file.

## Example

`python -m source.write_example` writes a minimal one-function `test.BinExport` to the project root.

## Usage

`python3 source/main.py <binary>` writes `<binary>.BinExport` next to the binary.
