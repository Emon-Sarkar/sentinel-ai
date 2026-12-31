"""Central configuration and policy thresholds for SENTINEL AI."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
ASSETS_DIR = BASE_DIR / "assets"

# Policy decision thresholds for the weighted 0-100 risk score.
# NOTE: the score is a hand-weighted fusion, not a statistically calibrated
# probability; thresholds/weights below are policy choices, documented here.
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

# Input guardrails. Prompts longer than MAX_PROMPT_CHARS are analysed in
# overlapping chunks (never silently truncated to the head); prompts longer
# than MAX_TOTAL_PROMPT_CHARS are rejected outright (fail closed).
MAX_PROMPT_CHARS = 8000
MAX_TOTAL_PROMPT_CHARS = 64000
CHUNK_OVERLAP_CHARS = 500
