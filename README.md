# angr-binexport

## Setup

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m grpc_tools.protoc -Ischema --python_out=schema --pyi_out=schema schema/binexport2.proto
```

The last command generates the Python bindings in `schema/`. Rerun it after changing the `.proto` file.

## Example

`python write_example.py` writes a minimal one-function `test.BinExport` to the project root.

## Usage

`python source/main.py <binary>` loads the binary as an angr project.
