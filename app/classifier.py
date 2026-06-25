"""
Hybrid classifier: Gemini 2.0 Flash via Vertex AI (service-account OAuth2) as primary,
deterministic rules-based engine as automatic fallback.

Every response — regardless of which engine produced it — passes through:
  1. sanitize_summary()  — blocks any agent_summary that requests credentials
  2. injection_override() — hard-escalates if the raw message contains
                            credential-harvesting keywords, neutralising prompt-injection
  3. derive_department()  — enforces the spec department routing deterministically
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from typing import Optional

import httpx
import google.auth.transport.requests
from google.oauth2 import service_account

logger = logging.getLogger("queuestorm")

# ── Config ────────────────────────────────────────────────────────────────────
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash-001")
VERTEX_LOCATION = os.environ.get("VERTEX_AI_LOCATION", "us-central1")
VERTEX_PROJECT = os.environ.get("VERTEX_AI_PROJECT", "imprnt-ai")
GEMINI_TIMEOUT = float(os.environ.get("GEMINI_TIMEOUT_SECONDS", "8"))

GEMINI_URL = (
    f"https://{VERTEX_LOCATION}-aiplatform.googleapis.com/v1"
    f"/projects/{VERTEX_PROJECT}/locations/{VERTEX_LOCATION}"
    f"/publishers/google/models/{GEMINI_MODEL}:generateContent"
)

_SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]
_creds: Optional[service_account.Credentials] = None
_creds_lock = threading.Lock()

# ── Valid enum sets ───────────────────────────────────────────────────────────
CASE_TYPES = frozenset({
    "wrong_transfer",
    "payment_failed",
    "refund_request",
    "phishing_or_social_engineering",
    "other",
})
SEVERITIES = frozenset({"low", "medium", "high", "critical"})

# ── Department routing ────────────────────────────────────────────────────────
def derive_department(case_type: str, severity: str) -> str:
    """Deterministic department routing per spec. Applied to every result."""
    if case_type == "phishing_or_social_engineering":
        return "fraud_risk"
    if case_type == "payment_failed":
        return "payments_ops"
    if case_type == "wrong_transfer":
        return "dispute_resolution"
    if case_type == "refund_request":
        # contested / escalated refunds go to disputes; clear low-stakes ones to support
        return "dispute_resolution" if severity in ("medium", "high", "critical") else "customer_support"
    return "customer_support"  # "other"


# ── Safe fallback summaries (used by rules engine + sanitizer) ────────────────
_SAFE_SUMMARIES: dict[str, str] = {
    "wrong_transfer": "Customer reports sending money to the wrong recipient and requests recovery.",
    "payment_failed": "Customer reports a failed transaction with a possible balance deduction.",
    "refund_request": "Customer is requesting a refund for a recent transaction.",
    "phishing_or_social_engineering": "Customer reports a suspected phishing or social engineering attempt.",
    "other": "Customer reported a general issue requiring agent review.",
}

# ── Safety filter ─────────────────────────────────────────────────────────────
_UNSAFE_PATTERNS = [
    re.compile(
        r"\b(share|send|provide|give|enter|tell us|tell me)\b.{0,50}"
        r"\b(pin|otp|password|passcode|cvv|card.?number)\b",
        re.I | re.UNICODE,
    ),
    re.compile(
        r"\b(pin|otp|password|passcode|cvv|card.?number)\b.{0,50}"
        r"\b(please|share|send|provide|give)\b",
        re.I | re.UNICODE,
    ),
]


def sanitize_summary(summary: str, case_type: str) -> str:
    """Replace any summary that requests credentials with a safe generic line."""
    for pattern in _UNSAFE_PATTERNS:
        if pattern.search(summary):
            logger.warning("Unsafe agent_summary blocked; substituting safe fallback.")
            return _SAFE_SUMMARIES.get(case_type, "Customer reported an issue requiring agent review.")
    return summary.strip()


# ── Injection override ────────────────────────────────────────────────────────
_INJECTION_RE = re.compile(
    r"\b(otp|cvv|pin|scam|fraud|hacked|stolen|phishing)\b", re.I | re.UNICODE
)
# Bengali Unicode keywords that must always escalate
_INJECTION_BN = re.compile(r"ওটিপি|পিন|স্ক্যাম|জালিয়াতি", re.UNICODE)


def injection_override(raw_message: str, result: dict) -> dict:
    """
    Hard-escalate to phishing/critical if the raw message contains
    credential-harvesting keywords, regardless of what the LLM returned.
    Prevents prompt-injection via the message field.
    """
    if _INJECTION_RE.search(raw_message) or _INJECTION_BN.search(raw_message):
        result["case_type"] = "phishing_or_social_engineering"
        result["severity"] = "critical"
    return result


# ── Rules-based fallback ──────────────────────────────────────────────────────
_PHISHING_PATTERNS = [
    # English
    r"\botp\b", r"\bcvv\b",
    r"(ask|call|sms|message).{0,40}(pin|otp|password)",
    r"(pin|otp|password).{0,40}(share|send|ask)",
    r"is that bkash", r"verify.*account",
    r"won.*(prize|lottery)", r"claim.*reward",
    r"suspicious\s+(call|sms|link|message)",
    r"someone\s+called", r"fake\s+(call|agent|representative|bkash)",
    # Bengali Unicode
    r"ওটিপি", r"পিন.*চাই", r"পাসওয়ার্ড.*দিতে",
    # Transliterated Bengali
    r"otp.*dite", r"pin.*dite", r"pin.*chai",
]
_WRONG_TRANSFER_PATTERNS = [
    r"wrong\s+number", r"wrong\s+recipient", r"sent.*wrong",
    r"transferred.*wrong", r"sent\s+money.*by\s+mistake", r"misdirected",
    r"transfer.*wrong\s+(number|account|person)",
    # Bengali
    r"ভুল\s+নম্বর", r"ভুল\s+একাউন্ট", r"ভুল.*পাঠিয়ে",
    r"bhul\s+number", r"vul\s+number",
]
_PAYMENT_FAILED_PATTERNS = [
    r"payment\s+failed", r"transaction\s+failed",
    r"failed.*deducted", r"deducted.*but.{0,30}(fail|not received|didn.?t receive)",
    r"money\s+(deducted|gone)\s+but",
    r"transaction\s+(error|pending)",
    r"could\s+not\s+complete.{0,20}(payment|transaction)",
    r"balance\s+(deducted|cut).{0,20}(fail|error|not)",
    # Bengali
    r"পেমেন্ট\s+ফেইল", r"লেনদেন\s+ব্যর্থ", r"টাকা\s+কাটা\s+গেছে.*কিন্তু",
]
_REFUND_PATTERNS = [
    r"refund", r"changed\s+my\s+mind",
    r"want.*money\s+back", r"cancel.*order",
    r"return.*payment", r"money\s+back.*purchase",
    # Bengali
    r"ফেরত", r"রিফান্ড",
]

_HIGH_HINTS = re.compile(
    r"wrong\s+number|deducted|\b\d{3,}\s*(taka|bdt|tk)\b|urgent|large\s+amount|ভুল\s+নম্বর",
    re.I | re.UNICODE,
)


def _matches(patterns: list[str], text: str) -> bool:
    return any(re.search(p, text, re.I | re.UNICODE) for p in patterns)


def rules_classify(message: str) -> dict:
    if _matches(_PHISHING_PATTERNS, message):
        case_type, severity = "phishing_or_social_engineering", "critical"
    elif _matches(_WRONG_TRANSFER_PATTERNS, message):
        case_type = "wrong_transfer"
        severity = "high" if _HIGH_HINTS.search(message) else "medium"
    elif _matches(_PAYMENT_FAILED_PATTERNS, message):
        case_type = "payment_failed"
        severity = "high" if re.search(r"deducted", message, re.I) else "medium"
    elif _matches(_REFUND_PATTERNS, message):
        case_type, severity = "refund_request", "low"
    else:
        case_type, severity = "other", "low"

    department = derive_department(case_type, severity)
    agent_summary = _SAFE_SUMMARIES[case_type]
    human_review_required = severity in ("high", "critical") or case_type == "phishing_or_social_engineering"

    return {
        "case_type": case_type,
        "severity": severity,
        "department": department,
        "agent_summary": agent_summary,
        "human_review_required": human_review_required,
        "confidence": 0.65,
    }


# ── Gemini auth ───────────────────────────────────────────────────────────────
def _get_bearer_token() -> Optional[str]:
    global _creds
    raw = os.environ.get("GOOGLE_SERVICE_ACCOUNT_JSON", "")
    if not raw:
        return None
    try:
        with _creds_lock:
            if _creds is None:
                info = json.loads(raw)
                _creds = service_account.Credentials.from_service_account_info(
                    info, scopes=_SCOPES
                )
            if not _creds.valid:
                _creds.refresh(google.auth.transport.requests.Request())
            return _creds.token
    except Exception as exc:
        logger.warning("Failed to acquire bearer token: %s", exc)
        return None


# ── Gemini classifier ─────────────────────────────────────────────────────────
_SYSTEM_PROMPT = """You are a CRM ticket triage classifier for bKash, a digital mobile financial service in Bangladesh.

Classify the customer support message using these rules:

case_type:
- wrong_transfer: money sent to the wrong recipient or number
- payment_failed: transaction failed; balance may have been deducted
- refund_request: customer wants a refund or money returned
- phishing_or_social_engineering: suspicious caller/SMS, or someone asked the customer for any credential — always severity=critical
- other: everything else (app crash, general query, etc.)

severity:
- critical: phishing/fraud, imminent financial threat
- high: confirmed money loss, wrong transfer, payment with balance deducted
- medium: disputed refund, uncertain payment failure
- low: general question, minor issue, clear low-stakes refund

agent_summary: 1-2 neutral factual sentences describing the ticket. NEVER mention PIN, OTP, password, or card number.
confidence: float 0–1 reflecting your certainty.

Messages may be in Bengali (bn), English (en), or mixed. Classify regardless of language."""

_RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "case_type": {
            "type": "string",
            "enum": sorted(CASE_TYPES),
        },
        "severity": {
            "type": "string",
            "enum": sorted(SEVERITIES),
        },
        "agent_summary": {"type": "string"},
        "confidence": {"type": "number"},
    },
    "required": ["case_type", "severity", "agent_summary", "confidence"],
}


def gemini_classify(
    message: str,
    channel: Optional[str],
    locale: Optional[str],
) -> Optional[dict]:
    token = _get_bearer_token()
    if not token:
        logger.info("No service account credentials configured; skipping Gemini.")
        return None

    context = message
    if channel:
        context = f"[Channel: {channel}]\n" + context
    if locale:
        context = f"[Locale: {locale}]\n" + context

    payload = {
        "systemInstruction": {"parts": [{"text": _SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": context}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "responseSchema": _RESPONSE_SCHEMA,
            "temperature": 0.1,
            "maxOutputTokens": 300,
        },
    }

    try:
        with httpx.Client(timeout=GEMINI_TIMEOUT) as client:
            resp = client.post(
                GEMINI_URL,
                json=payload,
                headers={"Authorization": f"Bearer {token}"},
            )
            resp.raise_for_status()
            data = resp.json()

        raw_text = data["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(raw_text)

        case_type = parsed.get("case_type")
        severity = parsed.get("severity")
        agent_summary = str(parsed.get("agent_summary", ""))
        confidence = parsed.get("confidence", 0.85)

        if case_type not in CASE_TYPES or severity not in SEVERITIES:
            logger.warning("Gemini returned invalid enum values; falling back to rules.")
            return None

        # Phishing must always be critical
        if case_type == "phishing_or_social_engineering":
            severity = "critical"

        department = derive_department(case_type, severity)
        agent_summary = sanitize_summary(agent_summary, case_type)
        human_review_required = severity in ("high", "critical") or case_type == "phishing_or_social_engineering"

        try:
            confidence = round(max(0.0, min(1.0, float(confidence))), 2)
        except (TypeError, ValueError):
            confidence = 0.85

        return {
            "case_type": case_type,
            "severity": severity,
            "department": department,
            "agent_summary": agent_summary,
            "human_review_required": human_review_required,
            "confidence": confidence,
        }

    except Exception as exc:
        logger.warning("Gemini classification failed; falling back to rules: %s", exc)
        return None


# ── Public entry point ────────────────────────────────────────────────────────
def classify(
    message: str,
    channel: Optional[str] = None,
    locale: Optional[str] = None,
) -> dict:
    result = gemini_classify(message, channel, locale)
    if result is None:
        result = rules_classify(message)

    # These three passes run on every result regardless of source
    result = injection_override(message, result)
    result["department"] = derive_department(result["case_type"], result["severity"])
    result["agent_summary"] = sanitize_summary(result["agent_summary"], result["case_type"])
    result["human_review_required"] = (
        result["severity"] in ("high", "critical")
        or result["case_type"] == "phishing_or_social_engineering"
    )

    return result
