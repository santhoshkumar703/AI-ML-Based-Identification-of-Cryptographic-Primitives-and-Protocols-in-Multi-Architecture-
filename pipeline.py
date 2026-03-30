import json
import pandas as pd

from extract_functions import extract_with_ghidra
from agent_function_extractor import FunctionExtractor
from agent_feature_extractor import FeatureExtractor
from agent_classifier import CryptoClassifier
from agent_validator import ExplainableValidator
from obfuscation_handler import ObfuscationDetector
from llm_analyzer import LLMAnalyzer


class CryptoLabelingPipeline:
    def __init__(self, binary_path: str):
        self.binary_path      = binary_path
        self.extractor        = FunctionExtractor()
        self.feature_extractor = FeatureExtractor()
        self.classifier       = CryptoClassifier()
        self.validator        = ExplainableValidator()
        self.dataset          = []

    def run(self, output_csv: str = "crypto_functions.csv") -> pd.DataFrame:
        """Execute full pipeline."""

        # Step 1: Extract functions using Ghidra
        print("[*] Extracting functions with Ghidra...")
        raw_functions = extract_with_ghidra(self.binary_path, "functions.json")
        functions     = self.extractor.process(raw_functions)
        print(f"[+] Extracted {len(functions)} functions")

        # Step 2–5: Feature extraction → Classification → Validation
        print("[*] Analyzing functions...")
        for i, func in enumerate(functions):

            # Feature extraction
            features = self.feature_extractor.extract(func)

            # Classification
            detection = self.classifier.classify(func)

            # Obfuscation check
            obf_score = ObfuscationDetector.get_obfuscation_score(func)
            if obf_score > 0.5:
                func.is_obfuscated    = True
                detection.confidence *= 0.7
                print(f"  [!] Obfuscation detected in: {func.name} (score={obf_score:.2f})")

            # LLM fallback for low confidence
            if detection.confidence < 0.5:
                print(f"  [~] Low confidence for {func.name}, using LLM...")
                llm_result = LLMAnalyzer.analyze_unknown(
                    "\n".join(func.asm), func.name
                )
                detection.crypto_type = llm_result.get("type", "UNKNOWN")
                detection.confidence  = llm_result.get("confidence", 0.0)

            # Validation & explanation
            explanation = self.validator.validate(func, detection, features)

            self.dataset.append({
                "function_name":  func.name,
                "entry_point":    func.entry,
                "size":           func.size,
                "architecture":   func.arch,
                "predicted_label": detection.crypto_type,
                "confidence":     round(detection.confidence, 4),
                "is_obfuscated":  func.is_obfuscated,
                "reasoning":      json.dumps(explanation["reasoning"]),
                "features":       ",".join(map(str, features)),
            })

            if i % 100 == 0:
                print(f"  [{i}/{len(functions)}] Processed...")

        # Step 6: Save dataset
        df = pd.DataFrame(self.dataset)
        df.to_csv(output_csv, index=False)
        print(f"\n[+] Dataset saved to '{output_csv}'")

        return df


if __name__ == "__main__":
    # -------------------------------------------------------
    # Change "firmware.bin" to your actual binary file path
    # -------------------------------------------------------
    pipeline = CryptoLabelingPipeline("firmware.bin")
    df       = pipeline.run(output_csv="crypto_functions.csv")

    print("\n[=] Summary:")
    print(df.groupby("predicted_label").size().to_string())
    print(f"\nAverage Confidence : {df['confidence'].mean():.2f}")
    print(f"Obfuscated Functions: {df['is_obfuscated'].sum()}")
