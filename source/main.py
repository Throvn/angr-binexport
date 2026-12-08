import argparse

import angr


def main():
    parser = argparse.ArgumentParser(description="Load a binary as an angr project.")
    parser.add_argument("path", help="path to the binary")
    args = parser.parse_args()

    project = angr.Project(args.path, auto_load_libs=False)
    print(project)


if __name__ == "__main__":
    main()
