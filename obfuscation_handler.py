class ObfuscationDetector:

    @staticmethod
    def detect_junk(asm_lines) -> float:
        """Detect dead code / junk instructions."""
        dead_patterns = ["nop", "add x, x, 0", "xor x, x, x"]
        junk_count = sum(
            1 for line in asm_lines
            if any(p in line for p in dead_patterns)
        )
        return junk_count / max(len(asm_lines), 1)

    @staticmethod
    def detect_indirect_calls(asm_lines) -> bool:
        """Detect indirect jumps (obfuscation indicator)."""
        indirect = sum(
            1 for line in asm_lines
            if "jr" in line or "jmp [" in line
        )
        return indirect > 0

    @staticmethod
    def detect_flattening(cfg) -> bool:
        """Detect control flow flattening."""
        nodes = len(cfg.nodes())
        edges = len(cfg.edges())
        return nodes > 0 and edges > 2 * nodes

    @classmethod
    def get_obfuscation_score(cls, func) -> float:
        """Returns a score between 0.0 and 1.0 (higher = more obfuscated)."""
        junk_ratio    = cls.detect_junk(func.asm)
        indirect_flag = 0.3 if cls.detect_indirect_calls(func.asm) else 0.0
        flatten_flag  = 0.3 if cls.detect_flattening(func.cfg) else 0.0

        score = (junk_ratio + indirect_flag + flatten_flag) / 2.0
        return min(score, 1.0)
