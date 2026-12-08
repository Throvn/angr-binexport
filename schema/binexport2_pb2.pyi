from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf.internal import python_message as _python_message
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class BinExport2(_message.Message):
    __slots__ = ("meta_information", "expression", "operand", "mnemonic", "instruction", "basic_block", "flow_graph", "call_graph", "string_table", "address_comment", "comment", "string_reference", "expression_substitution", "section", "library", "data_reference", "module", "md_index")
    Extensions: _python_message._ExtensionDict
    class Meta(_message.Message):
        __slots__ = ("executable_name", "executable_id", "architecture_name", "timestamp")
        EXECUTABLE_NAME_FIELD_NUMBER: _ClassVar[int]
        EXECUTABLE_ID_FIELD_NUMBER: _ClassVar[int]
        ARCHITECTURE_NAME_FIELD_NUMBER: _ClassVar[int]
        TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
        executable_name: str
        executable_id: str
        architecture_name: str
        timestamp: int
        def __init__(self, executable_name: _Optional[str] = ..., executable_id: _Optional[str] = ..., architecture_name: _Optional[str] = ..., timestamp: _Optional[int] = ...) -> None: ...
    class CallGraph(_message.Message):
        __slots__ = ("vertex", "edge")
        class Vertex(_message.Message):
            __slots__ = ("address", "type", "mangled_name", "demangled_name", "library_index", "module_index")
            class Type(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
                __slots__ = ()
                NORMAL: _ClassVar[BinExport2.CallGraph.Vertex.Type]
                LIBRARY: _ClassVar[BinExport2.CallGraph.Vertex.Type]
                IMPORTED: _ClassVar[BinExport2.CallGraph.Vertex.Type]
                THUNK: _ClassVar[BinExport2.CallGraph.Vertex.Type]
                INVALID: _ClassVar[BinExport2.CallGraph.Vertex.Type]
            NORMAL: BinExport2.CallGraph.Vertex.Type
            LIBRARY: BinExport2.CallGraph.Vertex.Type
            IMPORTED: BinExport2.CallGraph.Vertex.Type
            THUNK: BinExport2.CallGraph.Vertex.Type
            INVALID: BinExport2.CallGraph.Vertex.Type
            ADDRESS_FIELD_NUMBER: _ClassVar[int]
            TYPE_FIELD_NUMBER: _ClassVar[int]
            MANGLED_NAME_FIELD_NUMBER: _ClassVar[int]
            DEMANGLED_NAME_FIELD_NUMBER: _ClassVar[int]
            LIBRARY_INDEX_FIELD_NUMBER: _ClassVar[int]
            MODULE_INDEX_FIELD_NUMBER: _ClassVar[int]
            address: int
            type: BinExport2.CallGraph.Vertex.Type
            mangled_name: str
            demangled_name: str
            library_index: int
            module_index: int
            def __init__(self, address: _Optional[int] = ..., type: _Optional[_Union[BinExport2.CallGraph.Vertex.Type, str]] = ..., mangled_name: _Optional[str] = ..., demangled_name: _Optional[str] = ..., library_index: _Optional[int] = ..., module_index: _Optional[int] = ...) -> None: ...
        class Edge(_message.Message):
            __slots__ = ("source_vertex_index", "target_vertex_index")
            SOURCE_VERTEX_INDEX_FIELD_NUMBER: _ClassVar[int]
            TARGET_VERTEX_INDEX_FIELD_NUMBER: _ClassVar[int]
            source_vertex_index: int
            target_vertex_index: int
            def __init__(self, source_vertex_index: _Optional[int] = ..., target_vertex_index: _Optional[int] = ...) -> None: ...
        VERTEX_FIELD_NUMBER: _ClassVar[int]
        EDGE_FIELD_NUMBER: _ClassVar[int]
        vertex: _containers.RepeatedCompositeFieldContainer[BinExport2.CallGraph.Vertex]
        edge: _containers.RepeatedCompositeFieldContainer[BinExport2.CallGraph.Edge]
        def __init__(self, vertex: _Optional[_Iterable[_Union[BinExport2.CallGraph.Vertex, _Mapping]]] = ..., edge: _Optional[_Iterable[_Union[BinExport2.CallGraph.Edge, _Mapping]]] = ...) -> None: ...
    class Expression(_message.Message):
        __slots__ = ("type", "symbol", "immediate", "parent_index", "is_relocation")
        class Type(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
            __slots__ = ()
            SYMBOL: _ClassVar[BinExport2.Expression.Type]
            IMMEDIATE_INT: _ClassVar[BinExport2.Expression.Type]
            IMMEDIATE_FLOAT: _ClassVar[BinExport2.Expression.Type]
            OPERATOR: _ClassVar[BinExport2.Expression.Type]
            REGISTER: _ClassVar[BinExport2.Expression.Type]
            SIZE_PREFIX: _ClassVar[BinExport2.Expression.Type]
            DEREFERENCE: _ClassVar[BinExport2.Expression.Type]
        SYMBOL: BinExport2.Expression.Type
        IMMEDIATE_INT: BinExport2.Expression.Type
        IMMEDIATE_FLOAT: BinExport2.Expression.Type
        OPERATOR: BinExport2.Expression.Type
        REGISTER: BinExport2.Expression.Type
        SIZE_PREFIX: BinExport2.Expression.Type
        DEREFERENCE: BinExport2.Expression.Type
        TYPE_FIELD_NUMBER: _ClassVar[int]
        SYMBOL_FIELD_NUMBER: _ClassVar[int]
        IMMEDIATE_FIELD_NUMBER: _ClassVar[int]
        PARENT_INDEX_FIELD_NUMBER: _ClassVar[int]
        IS_RELOCATION_FIELD_NUMBER: _ClassVar[int]
        type: BinExport2.Expression.Type
        symbol: str
        immediate: int
        parent_index: int
        is_relocation: bool
        def __init__(self, type: _Optional[_Union[BinExport2.Expression.Type, str]] = ..., symbol: _Optional[str] = ..., immediate: _Optional[int] = ..., parent_index: _Optional[int] = ..., is_relocation: _Optional[bool] = ...) -> None: ...
    class Operand(_message.Message):
        __slots__ = ("expression_index",)
        EXPRESSION_INDEX_FIELD_NUMBER: _ClassVar[int]
        expression_index: _containers.RepeatedScalarFieldContainer[int]
        def __init__(self, expression_index: _Optional[_Iterable[int]] = ...) -> None: ...
    class Mnemonic(_message.Message):
        __slots__ = ("name",)
        NAME_FIELD_NUMBER: _ClassVar[int]
        name: str
        def __init__(self, name: _Optional[str] = ...) -> None: ...
    class Instruction(_message.Message):
        __slots__ = ("address", "call_target", "mnemonic_index", "operand_index", "raw_bytes", "comment_index")
        ADDRESS_FIELD_NUMBER: _ClassVar[int]
        CALL_TARGET_FIELD_NUMBER: _ClassVar[int]
        MNEMONIC_INDEX_FIELD_NUMBER: _ClassVar[int]
        OPERAND_INDEX_FIELD_NUMBER: _ClassVar[int]
        RAW_BYTES_FIELD_NUMBER: _ClassVar[int]
        COMMENT_INDEX_FIELD_NUMBER: _ClassVar[int]
        address: int
        call_target: _containers.RepeatedScalarFieldContainer[int]
        mnemonic_index: int
        operand_index: _containers.RepeatedScalarFieldContainer[int]
        raw_bytes: bytes
        comment_index: _containers.RepeatedScalarFieldContainer[int]
        def __init__(self, address: _Optional[int] = ..., call_target: _Optional[_Iterable[int]] = ..., mnemonic_index: _Optional[int] = ..., operand_index: _Optional[_Iterable[int]] = ..., raw_bytes: _Optional[bytes] = ..., comment_index: _Optional[_Iterable[int]] = ...) -> None: ...
    class BasicBlock(_message.Message):
        __slots__ = ("instruction_index",)
        class IndexRange(_message.Message):
            __slots__ = ("begin_index", "end_index")
            BEGIN_INDEX_FIELD_NUMBER: _ClassVar[int]
            END_INDEX_FIELD_NUMBER: _ClassVar[int]
            begin_index: int
            end_index: int
            def __init__(self, begin_index: _Optional[int] = ..., end_index: _Optional[int] = ...) -> None: ...
        INSTRUCTION_INDEX_FIELD_NUMBER: _ClassVar[int]
        instruction_index: _containers.RepeatedCompositeFieldContainer[BinExport2.BasicBlock.IndexRange]
        def __init__(self, instruction_index: _Optional[_Iterable[_Union[BinExport2.BasicBlock.IndexRange, _Mapping]]] = ...) -> None: ...
    class FlowGraph(_message.Message):
        __slots__ = ("basic_block_index", "entry_basic_block_index", "edge")
        class Edge(_message.Message):
            __slots__ = ("source_basic_block_index", "target_basic_block_index", "type", "is_back_edge")
            class Type(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
                __slots__ = ()
                CONDITION_TRUE: _ClassVar[BinExport2.FlowGraph.Edge.Type]
                CONDITION_FALSE: _ClassVar[BinExport2.FlowGraph.Edge.Type]
                UNCONDITIONAL: _ClassVar[BinExport2.FlowGraph.Edge.Type]
                SWITCH: _ClassVar[BinExport2.FlowGraph.Edge.Type]
            CONDITION_TRUE: BinExport2.FlowGraph.Edge.Type
            CONDITION_FALSE: BinExport2.FlowGraph.Edge.Type
            UNCONDITIONAL: BinExport2.FlowGraph.Edge.Type
            SWITCH: BinExport2.FlowGraph.Edge.Type
            SOURCE_BASIC_BLOCK_INDEX_FIELD_NUMBER: _ClassVar[int]
            TARGET_BASIC_BLOCK_INDEX_FIELD_NUMBER: _ClassVar[int]
            TYPE_FIELD_NUMBER: _ClassVar[int]
            IS_BACK_EDGE_FIELD_NUMBER: _ClassVar[int]
            source_basic_block_index: int
            target_basic_block_index: int
            type: BinExport2.FlowGraph.Edge.Type
            is_back_edge: bool
            def __init__(self, source_basic_block_index: _Optional[int] = ..., target_basic_block_index: _Optional[int] = ..., type: _Optional[_Union[BinExport2.FlowGraph.Edge.Type, str]] = ..., is_back_edge: _Optional[bool] = ...) -> None: ...
        BASIC_BLOCK_INDEX_FIELD_NUMBER: _ClassVar[int]
        ENTRY_BASIC_BLOCK_INDEX_FIELD_NUMBER: _ClassVar[int]
        EDGE_FIELD_NUMBER: _ClassVar[int]
        basic_block_index: _containers.RepeatedScalarFieldContainer[int]
        entry_basic_block_index: int
        edge: _containers.RepeatedCompositeFieldContainer[BinExport2.FlowGraph.Edge]
        def __init__(self, basic_block_index: _Optional[_Iterable[int]] = ..., entry_basic_block_index: _Optional[int] = ..., edge: _Optional[_Iterable[_Union[BinExport2.FlowGraph.Edge, _Mapping]]] = ...) -> None: ...
    class Reference(_message.Message):
        __slots__ = ("instruction_index", "instruction_operand_index", "operand_expression_index", "string_table_index")
        INSTRUCTION_INDEX_FIELD_NUMBER: _ClassVar[int]
        INSTRUCTION_OPERAND_INDEX_FIELD_NUMBER: _ClassVar[int]
        OPERAND_EXPRESSION_INDEX_FIELD_NUMBER: _ClassVar[int]
        STRING_TABLE_INDEX_FIELD_NUMBER: _ClassVar[int]
        instruction_index: int
        instruction_operand_index: int
        operand_expression_index: int
        string_table_index: int
        def __init__(self, instruction_index: _Optional[int] = ..., instruction_operand_index: _Optional[int] = ..., operand_expression_index: _Optional[int] = ..., string_table_index: _Optional[int] = ...) -> None: ...
    class DataReference(_message.Message):
        __slots__ = ("instruction_index", "address")
        INSTRUCTION_INDEX_FIELD_NUMBER: _ClassVar[int]
        ADDRESS_FIELD_NUMBER: _ClassVar[int]
        instruction_index: int
        address: int
        def __init__(self, instruction_index: _Optional[int] = ..., address: _Optional[int] = ...) -> None: ...
    class Comment(_message.Message):
        __slots__ = ("instruction_index", "instruction_operand_index", "operand_expression_index", "string_table_index", "repeatable", "type")
        class Type(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
            __slots__ = ()
            DEFAULT: _ClassVar[BinExport2.Comment.Type]
            ANTERIOR: _ClassVar[BinExport2.Comment.Type]
            POSTERIOR: _ClassVar[BinExport2.Comment.Type]
            FUNCTION: _ClassVar[BinExport2.Comment.Type]
            ENUM: _ClassVar[BinExport2.Comment.Type]
            LOCATION: _ClassVar[BinExport2.Comment.Type]
            GLOBAL_REFERENCE: _ClassVar[BinExport2.Comment.Type]
            LOCAL_REFERENCE: _ClassVar[BinExport2.Comment.Type]
        DEFAULT: BinExport2.Comment.Type
        ANTERIOR: BinExport2.Comment.Type
        POSTERIOR: BinExport2.Comment.Type
        FUNCTION: BinExport2.Comment.Type
        ENUM: BinExport2.Comment.Type
        LOCATION: BinExport2.Comment.Type
        GLOBAL_REFERENCE: BinExport2.Comment.Type
        LOCAL_REFERENCE: BinExport2.Comment.Type
        INSTRUCTION_INDEX_FIELD_NUMBER: _ClassVar[int]
        INSTRUCTION_OPERAND_INDEX_FIELD_NUMBER: _ClassVar[int]
        OPERAND_EXPRESSION_INDEX_FIELD_NUMBER: _ClassVar[int]
        STRING_TABLE_INDEX_FIELD_NUMBER: _ClassVar[int]
        REPEATABLE_FIELD_NUMBER: _ClassVar[int]
        TYPE_FIELD_NUMBER: _ClassVar[int]
        instruction_index: int
        instruction_operand_index: int
        operand_expression_index: int
        string_table_index: int
        repeatable: bool
        type: BinExport2.Comment.Type
        def __init__(self, instruction_index: _Optional[int] = ..., instruction_operand_index: _Optional[int] = ..., operand_expression_index: _Optional[int] = ..., string_table_index: _Optional[int] = ..., repeatable: _Optional[bool] = ..., type: _Optional[_Union[BinExport2.Comment.Type, str]] = ...) -> None: ...
    class Section(_message.Message):
        __slots__ = ("address", "size", "flag_r", "flag_w", "flag_x")
        ADDRESS_FIELD_NUMBER: _ClassVar[int]
        SIZE_FIELD_NUMBER: _ClassVar[int]
        FLAG_R_FIELD_NUMBER: _ClassVar[int]
        FLAG_W_FIELD_NUMBER: _ClassVar[int]
        FLAG_X_FIELD_NUMBER: _ClassVar[int]
        address: int
        size: int
        flag_r: bool
        flag_w: bool
        flag_x: bool
        def __init__(self, address: _Optional[int] = ..., size: _Optional[int] = ..., flag_r: _Optional[bool] = ..., flag_w: _Optional[bool] = ..., flag_x: _Optional[bool] = ...) -> None: ...
    class Library(_message.Message):
        __slots__ = ("is_static", "load_address", "name")
        IS_STATIC_FIELD_NUMBER: _ClassVar[int]
        LOAD_ADDRESS_FIELD_NUMBER: _ClassVar[int]
        NAME_FIELD_NUMBER: _ClassVar[int]
        is_static: bool
        load_address: int
        name: str
        def __init__(self, is_static: _Optional[bool] = ..., load_address: _Optional[int] = ..., name: _Optional[str] = ...) -> None: ...
    class Module(_message.Message):
        __slots__ = ("name",)
        NAME_FIELD_NUMBER: _ClassVar[int]
        name: str
        def __init__(self, name: _Optional[str] = ...) -> None: ...
    class MDIndex(_message.Message):
        __slots__ = ("address", "md_index")
        ADDRESS_FIELD_NUMBER: _ClassVar[int]
        MD_INDEX_FIELD_NUMBER: _ClassVar[int]
        address: int
        md_index: float
        def __init__(self, address: _Optional[int] = ..., md_index: _Optional[float] = ...) -> None: ...
    META_INFORMATION_FIELD_NUMBER: _ClassVar[int]
    EXPRESSION_FIELD_NUMBER: _ClassVar[int]
    OPERAND_FIELD_NUMBER: _ClassVar[int]
    MNEMONIC_FIELD_NUMBER: _ClassVar[int]
    INSTRUCTION_FIELD_NUMBER: _ClassVar[int]
    BASIC_BLOCK_FIELD_NUMBER: _ClassVar[int]
    FLOW_GRAPH_FIELD_NUMBER: _ClassVar[int]
    CALL_GRAPH_FIELD_NUMBER: _ClassVar[int]
    STRING_TABLE_FIELD_NUMBER: _ClassVar[int]
    ADDRESS_COMMENT_FIELD_NUMBER: _ClassVar[int]
    COMMENT_FIELD_NUMBER: _ClassVar[int]
    STRING_REFERENCE_FIELD_NUMBER: _ClassVar[int]
    EXPRESSION_SUBSTITUTION_FIELD_NUMBER: _ClassVar[int]
    SECTION_FIELD_NUMBER: _ClassVar[int]
    LIBRARY_FIELD_NUMBER: _ClassVar[int]
    DATA_REFERENCE_FIELD_NUMBER: _ClassVar[int]
    MODULE_FIELD_NUMBER: _ClassVar[int]
    MD_INDEX_FIELD_NUMBER: _ClassVar[int]
    meta_information: BinExport2.Meta
    expression: _containers.RepeatedCompositeFieldContainer[BinExport2.Expression]
    operand: _containers.RepeatedCompositeFieldContainer[BinExport2.Operand]
    mnemonic: _containers.RepeatedCompositeFieldContainer[BinExport2.Mnemonic]
    instruction: _containers.RepeatedCompositeFieldContainer[BinExport2.Instruction]
    basic_block: _containers.RepeatedCompositeFieldContainer[BinExport2.BasicBlock]
    flow_graph: _containers.RepeatedCompositeFieldContainer[BinExport2.FlowGraph]
    call_graph: BinExport2.CallGraph
    string_table: _containers.RepeatedScalarFieldContainer[str]
    address_comment: _containers.RepeatedCompositeFieldContainer[BinExport2.Reference]
    comment: _containers.RepeatedCompositeFieldContainer[BinExport2.Comment]
    string_reference: _containers.RepeatedCompositeFieldContainer[BinExport2.Reference]
    expression_substitution: _containers.RepeatedCompositeFieldContainer[BinExport2.Reference]
    section: _containers.RepeatedCompositeFieldContainer[BinExport2.Section]
    library: _containers.RepeatedCompositeFieldContainer[BinExport2.Library]
    data_reference: _containers.RepeatedCompositeFieldContainer[BinExport2.DataReference]
    module: _containers.RepeatedCompositeFieldContainer[BinExport2.Module]
    md_index: _containers.RepeatedCompositeFieldContainer[BinExport2.MDIndex]
    def __init__(self, meta_information: _Optional[_Union[BinExport2.Meta, _Mapping]] = ..., expression: _Optional[_Iterable[_Union[BinExport2.Expression, _Mapping]]] = ..., operand: _Optional[_Iterable[_Union[BinExport2.Operand, _Mapping]]] = ..., mnemonic: _Optional[_Iterable[_Union[BinExport2.Mnemonic, _Mapping]]] = ..., instruction: _Optional[_Iterable[_Union[BinExport2.Instruction, _Mapping]]] = ..., basic_block: _Optional[_Iterable[_Union[BinExport2.BasicBlock, _Mapping]]] = ..., flow_graph: _Optional[_Iterable[_Union[BinExport2.FlowGraph, _Mapping]]] = ..., call_graph: _Optional[_Union[BinExport2.CallGraph, _Mapping]] = ..., string_table: _Optional[_Iterable[str]] = ..., address_comment: _Optional[_Iterable[_Union[BinExport2.Reference, _Mapping]]] = ..., comment: _Optional[_Iterable[_Union[BinExport2.Comment, _Mapping]]] = ..., string_reference: _Optional[_Iterable[_Union[BinExport2.Reference, _Mapping]]] = ..., expression_substitution: _Optional[_Iterable[_Union[BinExport2.Reference, _Mapping]]] = ..., section: _Optional[_Iterable[_Union[BinExport2.Section, _Mapping]]] = ..., library: _Optional[_Iterable[_Union[BinExport2.Library, _Mapping]]] = ..., data_reference: _Optional[_Iterable[_Union[BinExport2.DataReference, _Mapping]]] = ..., module: _Optional[_Iterable[_Union[BinExport2.Module, _Mapping]]] = ..., md_index: _Optional[_Iterable[_Union[BinExport2.MDIndex, _Mapping]]] = ...) -> None: ...
