"""Write a minimal BinExport2 file describing one function:

    0x1000  mov eax, 0x2a
    0x1005  ret
"""

import time

from angr_binexport.schema.binexport2_pb2 import BinExport2

be = BinExport2()

meta = be.meta_information
meta.executable_name = "test"
meta.executable_id = "0" * 64
meta.architecture_name = "x86-64"
meta.timestamp = int(time.time())

# Operands are trees of expressions; here each operand is a single expression.
be.expression.add(type=BinExport2.Expression.REGISTER, symbol="eax")  # 0
be.expression.add(type=BinExport2.Expression.IMMEDIATE_INT, immediate=0x2A)  # 1
be.operand.add(expression_index=[0])  # 0: eax
be.operand.add(expression_index=[1])  # 1: 0x2a

be.mnemonic.add(name="mov")  # 0
be.mnemonic.add(name="ret")  # 1

be.instruction.add(
    address=0x1000, mnemonic_index=0, operand_index=[0, 1], raw_bytes=b"\xb8\x2a\x00\x00\x00"
)
be.instruction.add(address=0x1005, mnemonic_index=1, raw_bytes=b"\xc3")

# One basic block covering instructions [0, 2).
be.basic_block.add().instruction_index.add(begin_index=0, end_index=2)

be.flow_graph.add(basic_block_index=[0], entry_basic_block_index=0)

be.call_graph.vertex.add(address=0x1000, mangled_name="main")

be.section.add(address=0x1000, size=6, flag_r=True, flag_x=True)

with open("test.BinExport", "wb") as f:
    f.write(be.SerializeToString())
