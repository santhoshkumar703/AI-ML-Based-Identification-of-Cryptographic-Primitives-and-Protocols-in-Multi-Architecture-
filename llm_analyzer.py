import json
import openai

# Set your OpenAI API key here
openai.api_key = "YOUR_OPENAI_API_KEY"  # <-- Replace with your key


class LLMAnalyzer:

    @staticmethod
    def analyze_unknown(asm_code: str, function_name: str) -> dict:
        """Use LLM for unknown crypto patterns (called when confidence < 0.5)."""
        prompt = f"""
Analyze this assembly function for cryptographic operations.

Function Name: {function_name}
Assembly Code:
{asm_code[:500]}

Determine if this is AES, RSA, SHA256, or other crypto.
Respond ONLY with a valid JSON object like:
{{
  "type": "AES",
  "confidence": 0.85,
  "reason": "XOR patterns and S-box constants found"
}}
"""
        try:
            response = openai.ChatCompletion.create(
                model="gpt-4",
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2
            )
            content = response.choices[0].message.content
            return json.loads(content)
        except Exception as e:
            print(f"[LLM Error] {e}")
            return {"type": "UNKNOWN", "confidence": 0.0, "reason": str(e)}
