from dataclasses import dataclass, field
from typing import List


@dataclass
class DetectionResult:
    crypto_type: str
    confidence: float
    matches: List[str] = field(default_factory=list)


class CryptoClassifier:
    def __init__(self):
        self.rules = self._build_rules()

    def _build_rules(self):
        """Rule-based detection patterns."""
        return {
            "AES": {
                "function_names": ["AES_", "aes_", "rijndael", "crypto_aes"],
                "constants": [0x01020305, 0x67452301],
                "opcodes": ["xor", "shl", "shr"],
                "loop_threshold": 10,
                "description": "S-box lookups, key expansion"
            },
            "RSA": {
                "function_names": ["RSA_", "rsa_", "modexp", "mod_exp", "bn_"],
                "constants": [65537, 0x10001],
                "opcodes": ["mul", "mod"],
                "loop_threshold": 5,
                "description": "Modular exponentiation"
            },
            "SHA256": {
                "function_names": ["SHA256", "sha256", "sha_", "digest"],
                "constants": [0x6a09e667, 0xbb67ae85, 0x3c6ef372],
                "opcodes": ["xor", "and", "or", "shr"],
                "loop_threshold": 64,
                "description": "Round compression, message schedule"
            }
        }

    def classify_by_name(self, func_name: str) -> List[str]:
        """Rule 1: Function name matching."""
        matches = []
        for crypto, rules in self.rules.items():
            for pattern in rules["function_names"]:
                if pattern.lower() in func_name.lower():
                    matches.append(crypto)
        return matches

    def classify_by_constants(self, constants: List[int]) -> List[str]:
        """Rule 2: Known crypto constants."""
        matches = []
        for crypto, rules in self.rules.items():
            found = sum(1 for c in constants if c in rules["constants"])
            if found > 0:
                matches.append(crypto)
        return matches

    def classify_by_patterns(self, asm_lines: List[str], loop_count: int) -> List[str]:
        """Rule 3: Opcode patterns + control flow."""
        matches = []
        for crypto, rules in self.rules.items():
            opcode_match = sum(
                1 for op in rules["opcodes"]
                if any(op in line for line in asm_lines)
            )
            loop_match = loop_count >= rules["loop_threshold"]

            if opcode_match >= 2 and loop_match:
                matches.append(crypto)

        return matches

    def classify(self, func) -> DetectionResult:
        """Multi-rule ensemble classification."""
        name_matches    = self.classify_by_name(func.name)
        const_matches   = self.classify_by_constants(func.constants or [])
        pattern_matches = self.classify_by_patterns(
            func.asm,
            len(list(func.cfg.edges()))
        )

        all_matches = set(name_matches + const_matches + pattern_matches)

        if name_matches:
            confidence = 1.0
        elif const_matches and pattern_matches:
            confidence = 0.8
        elif const_matches or pattern_matches:
            confidence = 0.6
        else:
            confidence = 0.0

        crypto_type = list(all_matches)[0] if all_matches else "UNKNOWN"

        return DetectionResult(
            crypto_type=crypto_type,
            confidence=confidence,
            matches=list(all_matches)
        )
