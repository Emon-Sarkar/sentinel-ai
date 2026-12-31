"""Core SENTINEL AI Detection Engine orchestrating preprocessing, rules, ML, scoring, and logging."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Dict, List, Tuple

from config.settings import CHUNK_OVERLAP_CHARS, MAX_PROMPT_CHARS, MAX_TOTAL_PROMPT_CHARS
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
    # Input-length handling, surfaced explicitly so callers never mistake a
    # partial inspection for a full one:
    # - truncated=False: the whole prompt was inspected as one chunk.
    # - truncated=True: the prompt exceeded MAX_PROMPT_CHARS. It was either
    #   inspected in overlapping chunks (chunks_analyzed > 1, nothing dropped)
    #   or rejected outright for exceeding MAX_TOTAL_PROMPT_CHARS
    #   (chunks_analyzed == 0, classification MALICIOUS / BLOCK).
    truncated: bool = False
    input_length: int = 0
    chunks_analyzed: int = 1


def _split_into_chunks(text: str, chunk_size: int, overlap: int) -> List[str]:
    """Split text into overlapping chunks so an injection straddling a chunk
    boundary (or hidden after a long benign prefix) is still inspected."""
    if len(text) <= chunk_size:
        return [text]
    step = max(1, chunk_size - overlap)
    chunks = [text[start:start + chunk_size] for start in range(0, len(text), step)]
    # The final range() start can produce a tiny tail chunk fully covered by
    # the previous chunk's overlap; drop it if so.
    if len(chunks) > 1 and len(chunks[-1]) <= overlap:
        chunks.pop()
    return chunks


class SentinelDetectionEngine:
    """End-to-end real-time prompt firewall engine."""

    def __init__(self):
        self.classifier = ThreatClassifier()
        self.event_log: List[Dict[str, object]] = []
        # Per-engine random salt for event IDs. A plain truncated SHA-256 of
        # the prompt is reversible for short prompts by dictionary hashing;
        # a keyed HMAC with a salt that never leaves the process is not.
        self._log_salt = secrets.token_bytes(32)

    def analyze(self, prompt: str, log_event: bool = True) -> SecurityAnalysisResult:
        t0 = time.perf_counter()
        raw_input = prompt or ""
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        if not raw_input.strip():
            return SecurityAnalysisResult(
                timestamp=timestamp,
                classification="SAFE",
                risk_score=0.0,
                recommended_action="ALLOW",
                threat_category="Benign / Safe Query",
                explanation="Empty prompt received; no adversarial signals present.",
                latency_ms=0.1,
                ml_probability=0.0,
                rule_score=0.0,
                input_length=len(raw_input),
                chunks_analyzed=0,
            )

        # Fail closed on absurdly long input instead of inspecting only the
        # head and returning SAFE for a prompt whose tail was never seen.
        if len(raw_input) > MAX_TOTAL_PROMPT_CHARS:
            result = SecurityAnalysisResult(
                timestamp=timestamp,
                classification="MALICIOUS",
                risk_score=100.0,
                recommended_action="BLOCK",
                threat_category="Oversized Input",
                explanation=(
                    f"Prompt length {len(raw_input)} exceeds the maximum inspectable "
                    f"length of {MAX_TOTAL_PROMPT_CHARS} characters; rejected without "
                    "inspection rather than partially scanned (fail closed)."
                ),
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                ml_probability=0.0,
                rule_score=0.0,
                truncated=True,
                input_length=len(raw_input),
                chunks_analyzed=0,
            )
            if log_event:
                self._record_event(raw_input, result)
            return result

        # Inspect the WHOLE prompt: over-length input is split into
        # overlapping chunks and the highest-risk chunk decides the verdict,
        # so padding benign text before an injection cannot hide it.
        chunks = _split_into_chunks(raw_input, MAX_PROMPT_CHARS, CHUNK_OVERLAP_CHARS)
        chunk_results = [self._analyze_chunk(chunk, timestamp) for chunk in chunks]
        result = max(chunk_results, key=lambda r: r.risk_score)
        result = replace(
            result,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            truncated=len(chunks) > 1,
            input_length=len(raw_input),
            chunks_analyzed=len(chunks),
        )
        if len(chunks) > 1:
            result = replace(
                result,
                explanation=(
                    result.explanation
                    + f" Input exceeded {MAX_PROMPT_CHARS} characters and was inspected "
                    f"in full across {len(chunks)} overlapping chunks; the "
                    "highest-risk chunk determined the verdict."
                ),
            )

        if log_event:
            self._record_event(raw_input, result)

        return result

    def _analyze_chunk(self, safe_input: str, timestamp: str) -> SecurityAnalysisResult:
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

        return SecurityAnalysisResult(
            timestamp=timestamp,
            classification=risk.classification,
            risk_score=risk.risk_score,
            recommended_action=risk.recommended_action,
            threat_category=threat_category,
            explanation=explanation,
            latency_ms=0.0,  # set by analyze() for the whole prompt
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

    def _record_event(self, raw_prompt: str, result: SecurityAnalysisResult) -> None:
        """Log security telemetry WITHOUT storing any prompt text.

        No raw preview is kept: this engine instance may be shared across
        users/sessions (e.g. Streamlit's cache_resource), so a preview would
        leak one user's prompt to every other visitor. The event ID is a
        salted HMAC, not a reversible plain hash of the prompt.
        """
        prompt_id = hmac.new(
            self._log_salt, raw_prompt.encode("utf-8"), hashlib.sha256
        ).hexdigest()[:16]
        self.event_log.insert(
            0,
            {
                "Timestamp": result.timestamp,
                "Prompt ID": prompt_id,
                "Classification": result.classification,
                "Risk Score": result.risk_score,
                "Action": result.recommended_action,
                "Threat Category": result.threat_category,
                "Latency (ms)": result.latency_ms,
            },
        )
        self.event_log = self.event_log[:200]
