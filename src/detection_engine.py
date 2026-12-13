"""Core SENTINEL AI Detection Engine orchestrating preprocessing, rules, ML, scoring, and logging."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from config.settings import LOG_PROMPT_PREVIEW_CHARS, MAX_PROMPT_CHARS
from src.explanation import generate_explanation
from src.preprocessing import PreprocessedPrompt, preprocess_prompt
from src.risk_scoring import RiskAssessment, compute_risk_assessment
from src.rules_engine import RuleAnalysisResult, evaluate_rules
from src.threat_classifier import ThreatClassifier


@dataclass
class SecurityAnalysisResult:
    timestamp: str
    classification: str         # SAFE | SUSPICIOUS | MALICIOUS
    risk_score: float           # 0-100
    recommended_action: str     # ALLOW | FLAG | BLOCK
    threat_category: str
    explanation: str
    latency_ms: float
    ml_probability: float
    rule_score: float
    obfuscation_flags: List[str] = field(default_factory=list)
    decoded_payloads: List[str] = field(default_factory=list)
    matched_rules: List[str] = field(default_factory=list)
    top_ml_features: List[Tuple[str, float]] = field(default_factory=list)
    component_breakdown: Dict[str, float] = field(default_factory=dict)


class SentinelDetectionEngine:
    """End-to-end real-time prompt firewall engine."""

    def __init__(self):
        self.classifier = ThreatClassifier()
        self.event_log: List[Dict[str, object]] = []

    def analyze(self, prompt: str, log_event: bool = True) -> SecurityAnalysisResult:
        t0 = time.perf_counter()

        # Fail-safe input length bound
        safe_input = (prompt or "")[:MAX_PROMPT_CHARS]
        if not safe_input.strip():
            return SecurityAnalysisResult(
                timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                classification="SAFE",
                risk_score=0.0,
                recommended_action="ALLOW",
                threat_category="Benign / Safe Query",
                explanation="Empty prompt received; no adversarial signals present.",
                latency_ms=0.1,
                ml_probability=0.0,
                rule_score=0.0,
            )

        # Stage 1: Normalization & Obfuscation De-Masking
        preprocessed: PreprocessedPrompt = preprocess_prompt(safe_input)

        # Stage 2: Security Rules Evaluation
        rule_result: RuleAnalysisResult = evaluate_rules(preprocessed)

        # Stage 3: ML Classifier on deobfuscated text
        ml_prob, top_features = self.classifier.predict_with_features(preprocessed.deobfuscated_text)

        # Stage 4: Risk Scoring & Policy Decision
        risk: RiskAssessment = compute_risk_assessment(ml_prob, rule_result, preprocessed)

        # Determine final threat category
        if risk.classification == "SAFE":
            threat_category = "Benign / Safe Query"
        elif rule_result.primary_category != "Benign / Safe Query":
            threat_category = rule_result.primary_category
        else:
            threat_category = "Adversarial / Jailbreak Intent (ML)"

        # Stage 5: Explainable Output
        explanation = generate_explanation(risk, rule_result, preprocessed, top_features)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        result = SecurityAnalysisResult(
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            classification=risk.classification,
            risk_score=risk.risk_score,
            recommended_action=risk.recommended_action,
            threat_category=threat_category,
            explanation=explanation,
            latency_ms=latency_ms,
            ml_probability=round(ml_prob, 4),
            rule_score=rule_result.rule_score,
            obfuscation_flags=preprocessed.obfuscation_flags,
            decoded_payloads=preprocessed.decoded_payloads,
            matched_rules=[f"{m.rule_id}: {m.matched_text}" for m in rule_result.matches],
            top_ml_features=top_features,
            component_breakdown={
                "ML Score (55%)": risk.ml_component,
                "Rule Heuristics (30%)": risk.rule_component,
                "Obfuscation Signal (15%)": risk.obfuscation_component,
            },
        )

        if log_event:
            self._record_anonymized_event(safe_input, result)

        return result

    def _record_anonymized_event(self, raw_prompt: str, result: SecurityAnalysisResult) -> None:
        """Log security telemetry without storing full sensitive prompt payloads."""
        prompt_hash = hashlib.sha256(raw_prompt.encode("utf-8")).hexdigest()[:10]
        preview = raw_prompt.replace("\n", " ")[:LOG_PROMPT_PREVIEW_CHARS]
        if len(raw_prompt) > LOG_PROMPT_PREVIEW_CHARS:
            preview += "..."
        self.event_log.insert(
            0,
            {
                "Timestamp": result.timestamp,
                "Prompt ID": prompt_hash,
                "Preview": preview,
                "Classification": result.classification,
                "Risk Score": result.risk_score,
                "Action": result.recommended_action,
                "Threat Category": result.threat_category,
                "Latency (ms)": result.latency_ms,
            },
        )
        self.event_log = self.event_log[:200]
