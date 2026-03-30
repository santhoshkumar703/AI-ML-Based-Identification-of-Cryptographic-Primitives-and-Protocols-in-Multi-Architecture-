import numpy as np
from collections import Counter
from enum import Enum
from typing import Dict, List


class Opcode(Enum):
    """Normalized opcode categories (ARM, MIPS, x86)."""
    MOV   = 1
    ADD   = 2
    XOR   = 3
    AND   = 4
    OR    = 5
    SHL   = 6
    SHR   = 7
    LOAD  = 8
    STORE = 9
    JMP   = 10
    CALL  = 11
    RET   = 12
    CMP   = 13
    LOOP  = 14


OPCODE_MAP = {
    # ARM
    "mov": Opcode.MOV,  "ldr": Opcode.LOAD,  "str": Opcode.STORE,
    "add": Opcode.ADD,  "eor": Opcode.XOR,   "and": Opcode.AND,
    "orr": Opcode.OR,   "lsl": Opcode.SHL,   "lsr": Opcode.SHR,
    "b":   Opcode.JMP,  "bl":  Opcode.CALL,  "bx":  Opcode.RET,
    # MIPS
    "lw":  Opcode.LOAD, "sw":  Opcode.STORE, "addu": Opcode.ADD,
    "xor": Opcode.XOR,  "or":  Opcode.OR,    "sll":  Opcode.SHL,
    "srl": Opcode.SHR,  "j":   Opcode.JMP,   "jal":  Opcode.CALL,
    "jr":  Opcode.RET,
    # x86
    "shl": Opcode.SHL,  "jmp": Opcode.JMP,   "call": Opcode.CALL,
    "ret": Opcode.RET,
}


class FeatureExtractor:
    def __init__(self):
        self.crypto_constants = {
            "AES":    [0x01020305, 0x67452301, 0x01020304],
            "RSA":    [0x10001, 65537],
            "SHA256": [0x6a09e667, 0xbb67ae85, 0x3c6ef372],
        }

    def normalize_opcode(self, mnemonic: str) -> int:
        """Map architecture-specific opcodes to normalized values."""
        base = mnemonic.split()[0].lower()
        opcode = OPCODE_MAP.get(base)
        return opcode.value if opcode else 0

    def extract_opcode_freq(self, asm_lines: List[str]) -> np.ndarray:
        """Opcode frequency histogram (normalized)."""
        opcodes = [self.normalize_opcode(line) for line in asm_lines]
        freq = np.zeros(len(Opcode))
        counter = Counter(opcodes)

        for opcode_val, count in counter.items():
            if opcode_val > 0:
                freq[opcode_val - 1] = count

        return freq / (len(opcodes) + 1)

    def extract_constant_patterns(self, constants: List[int]) -> Dict[str, int]:
        """Detect known crypto constants."""
        matches = {}
        for crypto_type, known_consts in self.crypto_constants.items():
            matches[crypto_type] = sum(1 for c in constants if c in known_consts)
        return matches

    def extract_loop_count(self, cfg) -> int:
        """Count back-edges indicating loops."""
        back_edges = 0
        for u, v in cfg.edges():
            if v <= u:
                back_edges += 1
        return back_edges

    def extract(self, func) -> np.ndarray:
        """
        Feature vector: [opcode_freq(14), constants_matches(3), loop_count(1)]
        Total: 18 features
        """
        opcode_freq = self.extract_opcode_freq(func.asm)
        constant_matches = list(self.extract_constant_patterns(func.constants).values())
        loop_count = self.extract_loop_count(func.cfg)

        features = np.concatenate([
            opcode_freq,
            constant_matches,
            [loop_count]
        ])

        return features
