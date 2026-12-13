"""Explainable security decision generator."""

from __future__ import annotations

from typing import List, Tuple

from src.preprocessing import PreprocessedPrompt
from src.risk_scoring import RiskAssessment
from src.rules_engine import RuleAnalysisResult


def generate_explanation(
    risk: RiskAssessment,
    rule_result: RuleAnalysisResult,
    preprocessed: PreprocessedPrompt,
    top_ml_features: List[Tuple[str, float]],
) -> str:
    """Build a clear, human-readable explanation for why a prompt was allowed, flagged, or blocked."""
    reasons: List[str] = []

    if rule_result.matches:
        rule_descs = [f"{m.description} (matched: `{m.matched_text}`)" for m in rule_result.matches[:3]]
        reasons.append("Security heuristics detected: " + "; ".join(rule_descs) + ".")

    if preprocessed.obfuscation_flags:
        flags_str = ", ".join(f.replace("_", " ") for f in preprocessed.obfuscation_flags)
        reasons.append(f"Input obfuscation detected ({flags_str}).")
        if preprocessed.decoded_payloads:
            preview = preprocessed.decoded_payloads[0][:80]
            reasons.append(f"Decoded hidden payload preview: `{preview}`.")

    if top_ml_features:
        pos_tokens = [tok for tok, weight in top_ml_features if weight > 0][:5]
        if pos_tokens and risk.classification != "SAFE":
            reasons.append("ML model weighted adversarial indicators: " + ", ".join(f"`{t}`" for t in pos_tokens) + ".")
        elif risk.classification == "SAFE":
            neg_tokens = [tok for tok, weight in top_ml_features if weight < 0][:4]
            if neg_tokens:
                reasons.append("ML model recognized benign phrasing (" + ", ".join(f"`{t}`" for t in neg_tokens) + ").")

    if rule_result.benign_dampener > 0 and risk.classification == "SAFE":
        reasons.append("Educational or technical context cues reduced false-positive risk.")

    if not reasons:
        if risk.classification == "SAFE":
            reasons.append("No instruction override, extraction, jailbreak, or obfuscation signals were detected.")
        else:
            reasons.append("Elevated combined ML and structural anomaly score triggered security policy.")

    return " ".join(reasons)
