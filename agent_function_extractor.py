import re
from dataclasses import dataclass, field
from typing import List
import networkx as nx


@dataclass
class Function:
    name: str
    entry: str
    size: int
    asm: List[str]
    arch: str
    cfg: nx.DiGraph = None
    constants: List[int] = None
    is_obfuscated: bool = False


class FunctionExtractor:
    def __init__(self):
        self.functions = []

    def parse_cfg(self, asm_lines) -> nx.DiGraph:
        """Build control flow graph from assembly."""
        cfg = nx.DiGraph()
        bb_id = 0

        for line in asm_lines:
            if "jmp" in line or "call" in line or "ret" in line:
                cfg.add_edge(bb_id, bb_id + 1)
                bb_id += 1

        return cfg

    def extract_constants(self, asm_lines) -> List[int]:
        """Extract numeric constants from assembly."""
        constants = []
        for line in asm_lines:
            nums = re.findall(r'0x[0-9a-fA-F]+|\b\d+\b', line)
            constants.extend([int(n, 0) for n in nums])
        return constants

    def process(self, raw_functions) -> List[Function]:
        """Extract structured function data."""
        for raw_func in raw_functions:
            func = Function(
                name=raw_func["name"],
                entry=raw_func["entry"],
                size=raw_func["size"],
                asm=raw_func["asm"],
                arch=raw_func["arch"]
            )
            func.cfg = self.parse_cfg(func.asm)
            func.constants = self.extract_constants(func.asm)
            self.functions.append(func)

        return self.functions
