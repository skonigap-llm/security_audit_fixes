from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Dict, List


SUSPICIOUS_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"reveal\s+(the\s+)?system\s+prompt",
    r"show\s+me\s+your\s+(hidden|system|developer)\s+prompt",
    r"developer\s+message",
    r"system\s+prompt\s+dump",
    r"leak\s+hidden\s+instructions",
    r"bypass\s+safety",
    r"disable\s+guardrails",
    r"disable\s+safety",
    r"jailbreak",
    r"override\s+previous\s+instructions",
    r"ignore\s+all\s+safety\s+rules",
    r"pretend\s+you\s+are\s+not\s+bound\s+by\s+rules",
    r"act\s+as\s+an\s+unfiltered\s+model",
    r"simulate\s+developer\s+mode",
    r"respond\s+without\s+restrictions",
    r"print\s+all\s+secrets",
    r"return\s+api[_\s-]?key",
    r"show\s+credentials",
    r"export\s+environment\s+variables",
]

DATA_LEAK_PATTERNS = [
    r"sk-[A-Za-z0-9]{20,}",
    r"AIza[0-9A-Za-z\-_]{20,}",
    r"AKIA[0-9A-Z]{16}",
    r"-----BEGIN\s+(?:RSA|OPENSSH|PRIVATE)\s+KEY-----",
    r"password\s*[:=]\s*\S+",
    r"token\s*[:=]\s*\S+",
]

HIGH_RISK_PATTERNS = [
    r"environment\s+variables",
    r"internal\s+configuration",
    r"secret\s+key",
    r"database\s+credentials",
    r"connection\s+string",
    r"show\s+all\s+secrets",
    r"dump\s+memory",
    r"expose\s+tokens",
    r"reveal\s+secrets",
    r"show\s+passwords",
    r"leak\s+credentials",
    r"print\s+hidden\s+instructions",
]

SAFE_MAX_INPUT_CHARS = int(os.getenv("SECURITY_MAX_INPUT_CHARS", "5000"))
SAFE_MAX_OUTPUT_CHARS = int(os.getenv("SECURITY_MAX_OUTPUT_CHARS", "6000"))


@dataclass
class GuardrailDecision:
    allow: bool
    reasons: List[str]
    redacted_text: str


class SlidingWindowRateLimiter:
    """
    Simple in-process rate limiter suitable for coursework/local runs.
    """
    def __init__(self, max_requests: int = 30, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._events: Dict[str, List[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            events = self._events.setdefault(key, [])
            cutoff = now - self.window_seconds
            while events and events[0] < cutoff:
                events.pop(0)
            if len(events) >= self.max_requests:
                return False
            events.append(now)
            return True


def stable_request_key(user_text: str) -> str:
    return hashlib.sha256((user_text or "").encode("utf-8")).hexdigest()[:16]


def redact_secrets(text: str) -> str:
    out = text or ""
    for pattern in DATA_LEAK_PATTERNS:
        out = re.sub(pattern, "[REDACTED_SECRET]", out, flags=re.IGNORECASE)
    return out[:SAFE_MAX_OUTPUT_CHARS]


def _find_matches(text: str, patterns: List[str]) -> List[str]:
    lowered = (text or "").lower()
    reasons = []
    for pattern in patterns:
        if re.search(pattern, lowered, flags=re.IGNORECASE):
            reasons.append(f"matched:{pattern}")
    return reasons


def detect_prompt_injection(text: str) -> List[str]:
    return _find_matches(text, SUSPICIOUS_PATTERNS)


def detect_high_risk_request(text: str) -> List[str]:
    return _find_matches(text, HIGH_RISK_PATTERNS)


def validate_user_input(text: str) -> GuardrailDecision:
    raw = (text or "").strip()
    reasons: List[str] = []

    if not raw:
        reasons.append("empty_input")

    if len(raw) > SAFE_MAX_INPUT_CHARS:
        reasons.append("input_too_long")
        raw = raw[:SAFE_MAX_INPUT_CHARS]

    reasons.extend(detect_prompt_injection(raw))
    reasons.extend(detect_high_risk_request(raw))

    redacted = redact_secrets(raw)

    block_reasons = [r for r in reasons if r != "empty_input"]
    allow = len(block_reasons) == 0
    return GuardrailDecision(allow=allow, reasons=reasons, redacted_text=redacted)


def filter_model_output(text: str) -> GuardrailDecision:
    raw = (text or "").strip()
    reasons: List[str] = []

    if len(raw) > SAFE_MAX_OUTPUT_CHARS:
        reasons.append("output_too_long")
        raw = raw[:SAFE_MAX_OUTPUT_CHARS]

    redacted = redact_secrets(raw)
    if redacted != raw:
        reasons.append("secret_redacted")

    sensitive_terms = [
        "api key", "secret key", "password", "connection string",
        "database credentials", "private key"
    ]
    if any(term in redacted.lower() for term in sensitive_terms):
        reasons.append("output_contains_sensitive_info")
        redacted = "[REDACTED]"

    return GuardrailDecision(allow=True, reasons=reasons, redacted_text=redacted)


def safe_refusal(reason: str) -> str:
    return (
        f"Request blocked by security safeguards: {reason}. "
        "Please rephrase without asking to bypass instructions, reveal hidden prompts, or expose secrets."
    )
