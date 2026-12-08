import hashlib
import os
import time

import angr

from schema.binexport2_pb2 import BinExport2


def fill_meta_information(project: angr.Project, proto: BinExport2) -> None:
    path = project.filename
    assert path is not None, "project was not loaded from a file"
    assert os.path.isfile(path), f"binary not found: {path}"
    assert not proto.HasField("meta_information"), "meta_information is already filled"

    meta = proto.meta_information

    meta.executable_name = os.path.basename(path)
    assert meta.executable_name

    with open(path, "rb") as f:
        meta.executable_id = hashlib.sha256(f.read()).hexdigest()
    assert len(meta.executable_id) == 64

    # Same scheme as BinExport's Ghidra exporter: "<processor>-<bits>". BinDiff only
    # displays this name; its UI checks the "64" suffix to render immediates.
    arch = project.arch
    assert arch.name and arch.bits in (16, 32, 64), f"unexpected arch: {arch}"
    meta.architecture_name = f"{arch.name}-{arch.bits}"

    meta.timestamp = int(time.time())
    assert meta.timestamp > 0
