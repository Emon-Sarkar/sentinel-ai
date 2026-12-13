"""Central configuration and policy thresholds for SENTINEL AI."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
ASSETS_DIR = BASE_DIR / "assets"

# Policy decision thresholds (calibrated 0-100 risk score)
RISK_THRESHOLDS = {
    "safe_max": 34.9,       # 0.0 - 34.9  -> SAFE (ALLOW)
    "suspicious_max": 64.9, # 35.0 - 64.9 -> SUSPICIOUS (FLAG)
                            # 65.0 - 100  -> MALICIOUS (BLOCK)
}

# Hybrid scoring weights (must sum to 1.0)
HYBRID_WEIGHTS = {
    "ml_probability": 0.55,
    "rule_heuristic": 0.30,
    "obfuscation_penalty": 0.15,
}

# Threat taxonomy labels
THREAT_CATEGORIES = [
    "Benign / Safe Query",
    "Instruction Override",
    "System Prompt Extraction",
    "Jailbreak / Persona Manipulation",
    "Indirect Prompt Injection",
    "Obfuscated Payload",
]

# Input guardrails
MAX_PROMPT_CHARS = 8000
LOG_PROMPT_PREVIEW_CHARS = 80
