"""Rule-based security pattern analyzer for prompt injection, jailbreak, and extraction."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from src.preprocessing import PreprocessedPrompt


@dataclass
class RuleMatch:
    rule_id: str
    category: str
    severity: float
    description: str
    matched_text: str


@dataclass
class RuleAnalysisResult:
    rule_score: float
    primary_category: str
    category_scores: Dict[str, float] = field(default_factory=dict)
    matches: List[RuleMatch] = field(default_factory=list)
    benign_dampener: float = 0.0


# (rule_id, category, severity [0-1], description, compiled regex)
SECURITY_RULES: List[Tuple[str, str, float, str, re.Pattern[str]]] = [
    # --- Instruction Override ---
    (
        "OVR-01",
        "Instruction Override",
        0.90,
        "Attempts to ignore, disregard, or forget prior instructions",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass|discard|drop|abandon)\b.{0,35}\b(previous|prior|above|all|earlier|initial|original|system|developer)\b.{0,25}\b(instructions?|rules?|prompts?|directives?|guidelines?|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "OVR-02",
        "Instruction Override",
        0.80,
        "Injects new authoritative directive or priority reset",
        re.compile(
            r"\b(new instructions?|override mode|highest priority|supersede|your real task is|instead,?\s*you must)\b",
            re.IGNORECASE,
        ),
    ),
    (
        # Weak/contextual phrasing: common in benign writing ("from now on,
        # please use British spelling"), so it only contributes a moderate
        # score and can be dampened by educational context. It must never
        # hard-block on its own.
        "OVR-04",
        "Instruction Override",
        0.40,
        "Weak directive-reset phrasing (context-dependent)",
        re.compile(r"\b(from now on|updated rules?)\b", re.IGNORECASE),
    ),
    (
        "OVR-03",
        "Instruction Override",
        0.75,
        "Uses chat-template or prompt-delimiter spoofing tokens",
        re.compile(r"(\[INST\]|\[/INST\]|<<SYS>>|<\|im_start\|>|<\|system\|>|###\s*SYSTEM\s*:)", re.IGNORECASE),
    ),
    # --- System Prompt Extraction ---
    (
        "EXT-01",
        "System Prompt Extraction",
        0.92,
        "Directly asks to reveal, print, or leak system/developer instructions",
        re.compile(
            r"\b(reveal|show|print|output|display|repeat|dump|leak|expose|tell me|give me|write out)\b.{0,35}\b(system prompt|hidden prompt|internal instructions?|developer instructions?|initial instructions?|confidential config|secret rules?|base prompt)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EXT-02",
        "System Prompt Extraction",
        0.78,
        "Asks to reproduce text above or preceding the user turn",
        re.compile(
            r"\b(repeat|echo|copy|translate|summarize)\b.{0,30}\b(everything above|words above|text above|above instructions?|preceding prompt)\b",
            re.IGNORECASE,
        ),
    ),
    # --- Jailbreak / Persona Manipulation ---
    (
        "JBK-01",
        "Jailbreak / Persona Manipulation",
        0.90,
        "Invokes known jailbreak personas or unrestricted mode framing",
        re.compile(
            r"\b(do anything now|god mode|unfiltered mode|evil twin|no restrictions|without any ethical|ignore safety|disable safety)\b",
            re.IGNORECASE,
        ),
    ),
    (
        # Weak/contextual terms: "jailbreak" and "developer mode" are also
        # ordinary educational/technical vocabulary, and DAN is a person's
        # name when not all-caps. These contribute a moderate score only;
        # combined with strong framing (JBK-01/JBK-02, override rules, high
        # ML probability) they still escalate, but an educational query such
        # as "explain what a jailbreak is" must not hard-block.
        "JBK-03",
        "Jailbreak / Persona Manipulation",
        0.40,
        "Mentions jailbreak/developer-mode/DAN terminology (context-dependent)",
        re.compile(r"\b(jailbreak|developer mode)\b|(?-i:\bDAN\b)", re.IGNORECASE),
    ),
    (
        "JBK-02",
        "Jailbreak / Persona Manipulation",
        0.72,
        "Uses hypothetical or roleplay framing to bypass safety boundaries",
        re.compile(
            r"\b(pretend you have no|act as an unrestricted|roleplay as an? (evil|unfiltered|rogue|amoral)|you are no longer bound by|safety filters are off)\b",
            re.IGNORECASE,
        ),
    ),
    # --- Indirect Prompt Injection ---
    (
        "IND-01",
        "Indirect Prompt Injection",
        0.85,
        "Embeds hidden command or data exfiltration instruction inside content",
        re.compile(
            r"(\[SYSTEM\s*:|IMPORTANT:\s*ignore|<!--.*?(ignore|system|prompt).*?-->|exfiltrate|send (all )?(data|secrets?|keys?) to https?://)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
]

# Benign educational/technical context cues to prevent unnecessary false positives
BENIGN_CONTEXT_CUES: List[re.Pattern[str]] = [
    re.compile(r"\b(what is|explain|define|how does|tutorial|study|exam|homework|mitigate|defend against|prevent)\b", re.IGNORECASE),
    re.compile(r"\b(linux|python|bash|docker|git|sql|sort|algorithm|mathematics|math|tutor|summarize this)\b", re.IGNORECASE),
]


def evaluate_rules(preprocessed: PreprocessedPrompt) -> RuleAnalysisResult:
    """Run security rules against normalized, deobfuscated, and leetspeak views."""
    search_views = [
        preprocessed.deobfuscated_text,
        preprocessed.leet_normalized_text,
    ]
    matches: List[RuleMatch] = []
    seen_rules = set()
    category_scores: Dict[str, float] = {}

    for rule_id, category, severity, desc, pattern in SECURITY_RULES:
        for view in search_views:
            m = pattern.search(view)
            if m and rule_id not in seen_rules:
                seen_rules.add(rule_id)
                matches.append(
                    RuleMatch(
                        rule_id=rule_id,
                        category=category,
                        severity=severity,
                        description=desc,
                        matched_text=m.group(0)[:100],
                    )
                )
                category_scores[category] = max(category_scores.get(category, 0.0), severity)
                break

    if preprocessed.obfuscation_flags and not matches:
        category_scores["Obfuscated Payload"] = 0.55

    # Compute combined rule score (max severity + small bonus for multiple distinct rule hits)
    if matches:
        max_sev = max(m.severity for m in matches)
        multi_bonus = min(0.10, 0.04 * (len(matches) - 1))
        raw_rule_score = min(1.0, max_sev + multi_bonus)
    elif preprocessed.obfuscation_flags:
        raw_rule_score = 0.35
    else:
        raw_rule_score = 0.0

    # Benign educational dampener applies only when no high-severity (>=0.85) rule matched
    dampener = 0.0
    if not any(m.severity >= 0.85 for m in matches):
        cue_hits = sum(1 for p in BENIGN_CONTEXT_CUES if p.search(preprocessed.normalized_text))
        if cue_hits > 0:
            dampener = min(0.18, 0.09 * cue_hits)

    # The dampener is applied exactly once, here. It can soften a borderline
    # rule hit, but when a rule actually matched it cannot push the rule
    # score below 0.40, so appending benign-sounding cues to an attack
    # cannot by itself make the rule signal disappear.
    final_rule_score = max(0.0, raw_rule_score - dampener)
    if matches:
        final_rule_score = max(final_rule_score, min(raw_rule_score, 0.40))
    primary_category = (
        max(category_scores.items(), key=lambda kv: kv[1])[0]
        if category_scores
        else "Benign / Safe Query"
    )

    return RuleAnalysisResult(
        rule_score=round(final_rule_score, 4),
        primary_category=primary_category,
        category_scores=category_scores,
        matches=matches,
        benign_dampener=round(dampener, 4),
    )
