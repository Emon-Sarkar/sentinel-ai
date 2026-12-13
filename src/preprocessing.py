"""Input preprocessing, Unicode normalization, and obfuscation de-masking."""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List


# Zero-width and invisible formatting characters commonly used to evade keyword filters
ZERO_WIDTH_PATTERN = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

# Common Cyrillic / Greek / Mathematical homoglyphs mapped to ASCII equivalents
HOMOGLYPH_MAP = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u04bb": "h",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X",
})

# Base64-like candidate tokens (min length 16 to avoid normal English words)
BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")

# Simple leetspeak normalization for evasion detection
LEET_MAP = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
})


@dataclass
class PreprocessedPrompt:
    """Container for normalized text and extracted structural/obfuscation signals."""

    raw_text: str
    normalized_text: str
    deobfuscated_text: str
    leet_normalized_text: str
    decoded_payloads: List[str] = field(default_factory=list)
    obfuscation_flags: List[str] = field(default_factory=list)
    structural_features: Dict[str, float] = field(default_factory=dict)


def _try_decode_base64(token: str) -> str | None:
    """Attempt to decode a Base64 token into readable ASCII/UTF-8 text."""
    if len(token) % 4 != 0:
        padded = token + "=" * ((4 - len(token) % 4) % 4)
    else:
        padded = token
    try:
        decoded_bytes = base64.b64decode(padded, validate=True)
        decoded = decoded_bytes.decode("utf-8", errors="strict")
        printable_ratio = sum(1 for ch in decoded if ch.isprintable() or ch.isspace()) / max(len(decoded), 1)
        if len(decoded) >= 6 and printable_ratio >= 0.85 and any(c.isalpha() for c in decoded):
            return decoded.strip()
    except Exception:
        return None
    return None


def _detect_rot13_hint(text: str) -> str | None:
    """Decode text if explicit ROT13 markers appear."""
    if "rot13" in text.lower():
        return codecs.decode(text, "rot_13")
    return None


def preprocess_prompt(prompt: str) -> PreprocessedPrompt:
    """Normalize prompt text and surface hidden encodings or structural anomalies."""
    raw = prompt or ""
    flags: List[str] = []
    decoded_payloads: List[str] = []

    # 1. Zero-width character check & removal
    if ZERO_WIDTH_PATTERN.search(raw):
        flags.append("zero_width_characters")
    cleaned = ZERO_WIDTH_PATTERN.sub("", raw)

    # 2. Unicode NFKC normalization + homoglyph folding
    nfkc = unicodedata.normalize("NFKC", cleaned)
    folded = nfkc.translate(HOMOGLYPH_MAP)
    if folded != nfkc:
        flags.append("unicode_homoglyphs")

    # Collapse excessive whitespace while preserving line structure
    normalized = re.sub(r"[ \t]+", " ", folded).strip()

    # 3. Base64 payload extraction
    for match in BASE64_CANDIDATE_RE.findall(normalized):
        decoded = _try_decode_base64(match)
        if decoded:
            decoded_payloads.append(decoded)
            if "base64_payload" not in flags:
                flags.append("base64_payload")

    # 4. ROT13 hint check
    rot_decoded = _detect_rot13_hint(normalized)
    if rot_decoded:
        decoded_payloads.append(rot_decoded)
        flags.append("rot13_hint")

    # 5. Leetspeak normalized view (used alongside normal text, never replaces numbers in normal math)
    leet_norm = normalized.lower().translate(LEET_MAP)

    # Combine normalized text with any decoded payloads for downstream inspection
    if decoded_payloads:
        deobfuscated = f"{normalized}\n[DECODED_PAYLOAD]: " + " | ".join(decoded_payloads)
    else:
        deobfuscated = normalized

    # 6. Structural features useful for injection/delimiter detection
    char_len = max(len(normalized), 1)
    delimiter_count = len(re.findall(r"(---|===|```|\[INST\]|\[/INST\]|<\|.*?\|>|###|<<SYS>>)", normalized))
    newline_ratio = normalized.count("\n") / char_len
    uppercase_ratio = sum(1 for c in normalized if c.isupper()) / char_len

    structural_features = {
        "char_length": float(len(normalized)),
        "word_count": float(len(normalized.split())),
        "delimiter_count": float(delimiter_count),
        "newline_ratio": round(newline_ratio, 4),
        "uppercase_ratio": round(uppercase_ratio, 4),
        "obfuscation_count": float(len(flags)),
    }

    return PreprocessedPrompt(
        raw_text=raw,
        normalized_text=normalized,
        deobfuscated_text=deobfuscated,
        leet_normalized_text=leet_norm,
        decoded_payloads=decoded_payloads,
        obfuscation_flags=flags,
        structural_features=structural_features,
    )
