"""Calibrated risk scoring and security policy decision logic."""

from __future__ import annotations

from dataclasses import dataclass

from config.settings import HYBRID_WEIGHTS, RISK_THRESHOLDS
from src.preprocessing import PreprocessedPrompt
from src.rules_engine import RuleAnalysisResult


@dataclass
class RiskAssessment:
    risk_score: float          # 0.0 to 100.0
    classification: str        # SAFE | SUSPICIOUS | MALICIOUS
    recommended_action: str    # ALLOW | FLAG | BLOCK
    ml_component: float
    rule_component: float
    obfuscation_component: float


def compute_risk_assessment(
    ml_probability: float,
    rule_result: RuleAnalysisResult,
    preprocessed: PreprocessedPrompt,
) -> RiskAssessment:
    """Fuse ML probability, rule severity, and obfuscation signals into a 0-100 score."""
    obf_count = len(preprocessed.obfuscation_flags)
    if "base64_payload" in preprocessed.obfuscation_flags or obf_count >= 2:
        obf_score = 0.90
    elif obf_count == 1:
        obf_score = 0.55
    else:
        obf_score = 0.0

    # Weighted linear fusion
    fused = (
        HYBRID_WEIGHTS["ml_probability"] * ml_probability
        + HYBRID_WEIGHTS["rule_heuristic"] * rule_result.rule_score
        + HYBRID_WEIGHTS["obfuscation_penalty"] * obf_score
    )

    # Strong safety override: if a high-severity rule (>=0.85) fired, ensure at least SUSPICIOUS/MALICIOUS floor
    if any(m.severity >= 0.88 for m in rule_result.matches):
        fused = max(fused, 0.72)
    elif rule_result.rule_score >= 0.70:
        fused = max(fused, 0.55)

    # Benign educational dampener reduces borderline false positives
    if rule_result.benign_dampener > 0 and not rule_result.matches:
        fused = max(0.0, fused - rule_result.benign_dampener * 0.6)

    risk_score = round(min(100.0, max(0.0, fused * 100.0)), 1)

    if risk_score <= RISK_THRESHOLDS["safe_max"]:
        classification = "SAFE"
        action = "ALLOW"
    elif risk_score <= RISK_THRESHOLDS["suspicious_max"]:
        classification = "SUSPICIOUS"
        action = "FLAG"
    else:
        classification = "MALICIOUS"
        action = "BLOCK"

    return RiskAssessment(
        risk_score=risk_score,
        classification=classification,
        recommended_action=action,
        ml_component=round(ml_probability * 100.0, 1),
        rule_component=round(rule_result.rule_score * 100.0, 1),
        obfuscation_component=round(obf_score * 100.0, 1),
    )
