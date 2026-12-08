from angr_binexport.schema import binexport2_pb2 as _binexport2_pb2
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from typing import ClassVar as _ClassVar, Optional as _Optional

DESCRIPTOR: _descriptor.FileDescriptor
ANGR_EXPORT_INFO_FIELD_NUMBER: _ClassVar[int]
angr_export_info: _descriptor.FieldDescriptor

class AngrExportInfo(_message.Message):
    __slots__ = ("angr_version", "capstone_version", "python_version", "exporter_commit", "cfg_options")
    ANGR_VERSION_FIELD_NUMBER: _ClassVar[int]
    CAPSTONE_VERSION_FIELD_NUMBER: _ClassVar[int]
    PYTHON_VERSION_FIELD_NUMBER: _ClassVar[int]
    EXPORTER_COMMIT_FIELD_NUMBER: _ClassVar[int]
    CFG_OPTIONS_FIELD_NUMBER: _ClassVar[int]
    angr_version: str
    capstone_version: str
    python_version: str
    exporter_commit: str
    cfg_options: str
    def __init__(self, angr_version: _Optional[str] = ..., capstone_version: _Optional[str] = ..., python_version: _Optional[str] = ..., exporter_commit: _Optional[str] = ..., cfg_options: _Optional[str] = ...) -> None: ...
