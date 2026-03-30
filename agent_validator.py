from typing import List


class ExplainableValidator:
    def __init__(self, feature_names=None):
        self.feature_names = feature_names or [
            "MOV", "ADD", "XOR", "AND", "OR", "SHL", "SHR",
            "LOAD", "STORE", "JMP", "CALL", "RET", "CMP", "LOOP",
            "AES_const", "RSA_const", "SHA_const", "loop_count"
        ]

    def validate(self, func, detection_result, features) -> dict:
        """Validate detection and provide explanation."""

        explanation = {
            "function_name": func.name,
            "predicted_type": detection_result.crypto_type,
            "confidence": detection_result.confidence,
            "reasoning": [],
            "feature_contribution": {}
        }

        # Feature importance
        for i, feat_val in enumerate(features):
            if feat_val > 0.05:
                explanation["feature_contribution"][self.feature_names[i]] = float(feat_val)

        # Textual reasoning
        if "AES" in detection_result.matches:
            explanation["reasoning"].append(
                "High XOR frequency + S-box constants detected (AES signature)"
            )
        if "SHA256" in detection_result.matches:
            explanation["reasoning"].append(
                "Rotation/shift opcodes + SHA constants detected (SHA256 signature)"
            )
        if "RSA" in detection_result.matches:
            explanation["reasoning"].append(
                "Large modular exponentiation loop detected (RSA signature)"
            )
        if not detection_result.matches:
            explanation["reasoning"].append(
                "No known crypto pattern matched — classified as UNKNOWN"
            )

        return explanation
