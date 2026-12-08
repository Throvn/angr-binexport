import hashlib
import importlib.metadata
import os
import platform
import subprocess
import time

import angr

from angr_binexport.schema.angr_export_pb2 import angr_export_info
from angr_binexport.schema.binexport2_pb2 import BinExport2


def fill_meta_information(project: angr.Project, proto: BinExport2, cfg_options: dict) -> None:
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

    _fill_angr_export_info(proto, cfg_options)


def _fill_angr_export_info(proto: BinExport2, cfg_options: dict) -> None:
    """Records how this file was produced, in the angr_export_info extension (angr_binexport/schema/angr_export.proto)."""
    assert not proto.HasExtension(angr_export_info), "angr_export_info is already filled"
    info = proto.Extensions[angr_export_info]

    # Package versions, so they match requirements.txt (capstone.__version__ is the C library's).
    info.angr_version = importlib.metadata.version("angr")
    info.capstone_version = importlib.metadata.version("capstone")
    info.python_version = platform.python_version()
    assert info.angr_version and info.capstone_version and info.python_version

    commit = _exporter_commit()
    if commit:  # Not set when the exporter does not run from a git checkout.
        info.exporter_commit = commit

    info.cfg_options = ", ".join(f"{name}={value!r}" for name, value in sorted(cfg_options.items()))


def _exporter_commit() -> str | None:
    """Returns `git describe --always --dirty` of this exporter, e.g. "bdd7016-dirty", or None."""
    package_dir = os.path.dirname(os.path.abspath(__file__))
    try:
        # Installed copies can sit inside another repository (e.g. a .venv in its checkout), whose
        # commit is not ours. Only trust git if it tracks this file.
        subprocess.run(
            ["git", "ls-files", "--error-unmatch", os.path.basename(__file__)],
            cwd=package_dir, capture_output=True, check=True,
        )
        result = subprocess.run(
            ["git", "describe", "--always", "--dirty"],
            cwd=package_dir, capture_output=True, text=True, check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return result.stdout.strip() or None
