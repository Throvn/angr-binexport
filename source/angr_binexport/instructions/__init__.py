import angr
from angr_binexport.schema.binexport2_pb2 import BinExport2
from .instruction import fill_instruction_list
from .mnemonic import fill_mnemonics

def fill_instructions(project: angr.Project, proto: BinExport2) -> None:
    # BinDiff does not operate on Expressions so we leave them out for now.

    # BinDiff does not operate on Operands so we leeave them out for now.
    
    fill_mnemonics(project, proto)
    fill_instruction_list(project, proto)