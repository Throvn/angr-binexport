import argparse

from angr_binexport import export


def main():
    parser = argparse.ArgumentParser(description="Export a binary to BinExport using angr.")
    parser.add_argument("path", help="path to the binary")
    args = parser.parse_args()

    data = export(args.path)

    # Written next to the input, e.g. examples/libpng.so -> examples/libpng.so.BinExport
    out_path = f"{args.path}.BinExport"
    with open(out_path, "wb") as f:
        f.write(data)
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main()
