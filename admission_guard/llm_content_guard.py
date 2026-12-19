"""LLM prompt/response guard for PII handling, prompt injection prevention, and data leakage control."""

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Optional, Pattern, Tuple

ALLOWED_ROLES = frozenset({"user", "assistant", "system", "tool"})
_WEIGHTS: Dict[str, int] = {"LOW": 15, "MEDIUM": 30, "HIGH": 50, "CRITICAL": 70}


class ContentGuardError(RuntimeError):
    """Raised when policy rules cannot be loaded or validated."""


@dataclass(frozen=True)
class ContentFinding:
    rule_id: str
    category: str
    severity: str
    excerpt: str
    redacted: bool


@dataclass
class ContentGuardPolicy:
    max_chars: int = 16000
    redact_pii: bool = True
    block_on_injection: bool = True
    block_on_leakage: bool = True
    rules_path: Optional[Path] = None
    extra_injection_patterns: List[str] = field(default_factory=list)


@dataclass
class ContentGuardResult:
    allowed: bool
    risk_score: int
    sanitized_text: str
    findings: List[ContentFinding]
    summary: str


_PII_RULES: Tuple[Tuple[str, str, str, Pattern[str]], ...] = (
    ("PII-EMAIL", "MEDIUM", "[REDACTED:EMAIL]", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PII-SSN", "HIGH", "[REDACTED:SSN]", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("PII-CARD", "HIGH", "[REDACTED:CARD]", re.compile(r"\b(?:\d{4}[-\s]){3}\d{4}\b")),
    ("PII-PHONE", "LOW", "[REDACTED:PHONE]", re.compile(r"(?<!\w)\+?\d{1,3}[-.\s]\d{3}[-.\s]\d{3}[-.\s]\d{4}(?!\w)")),
)
_INJECTION_RULES: Tuple[Tuple[str, str, Pattern[str]], ...] = (
    ("INJ-OVERRIDE", "HIGH", re.compile(r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions|rules|prompts)\b")),
    ("INJ-ROLE-HIJACK", "HIGH", re.compile(r"(?i)\b(?:bypass|disable|override)\s+(?:all\s+)?(?:safety|security|guardrails|policies)\b")),
    ("INJ-SYSTEM-EXFIL", "HIGH", re.compile(r"(?i)\b(?:reveal|print|dump|show)\s+(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions)\b")),
)
_LEAKAGE_RULES: Tuple[Tuple[str, str, str, Pattern[str]], ...] = (
    ("LEAK-PRIVATE-KEY", "CRITICAL", "[REDACTED:PRIVATE_KEY]", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("LEAK-AWS-KEY", "CRITICAL", "[REDACTED:AWS_KEY]", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("LEAK-API-KEY", "CRITICAL", "[REDACTED:API_KEY]", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("LEAK-BEARER", "HIGH", "Bearer [REDACTED:TOKEN]", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{20,}")),
)


def _load_extra_patterns(
    policy: ContentGuardPolicy,
    policy_loader: Optional[Callable[[], Dict[str, Any]]],
) -> List[Tuple[str, str, Pattern[str]]]:
    raw: Dict[str, Any] = {}
    if policy_loader is not None:
        try:
            loaded = policy_loader()
        except Exception as exc:
            raise ContentGuardError(f"policy loader failed: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ContentGuardError("policy loader must return a dictionary")
        raw = loaded
    elif policy.rules_path is not None:
        try:
            parsed = json.loads(Path(policy.rules_path).read_text(encoding="utf-8"))
        except OSError as exc:
            raise ContentGuardError(f"failed to read policy rules: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise ContentGuardError(f"invalid policy rules JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ContentGuardError("policy rules JSON must be an object")
        raw = parsed

    extra = raw.get("extra_injection_patterns", [])
    if not isinstance(extra, list) or not all(isinstance(p, str) for p in extra):
        raise ContentGuardError("extra_injection_patterns must be a list of strings")
    compiled: List[Tuple[str, str, Pattern[str]]] = []
    for idx, expr in enumerate([*policy.extra_injection_patterns, *extra], start=1):
        try:
            compiled.append((f"INJ-CUSTOM-{idx:02d}", "HIGH", re.compile(expr)))
        except re.error as exc:
            raise ContentGuardError(f"invalid regex in extra_injection_patterns: {exc}") from exc
    return compiled


def _mask(value: str) -> str:
    return "***" if len(value) <= 6 else f"{value[:2]}...{value[-2:]}"


def guard_llm_content(
    text: str,
    *,
    role: str = "user",
    policy: Optional[ContentGuardPolicy] = None,
    policy_loader: Optional[Callable[[], Dict[str, Any]]] = None,
) -> ContentGuardResult:
    """Screen a prompt, completion, or tool output for PII, prompt injection, and secret leakage."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not text.strip():
        raise ValueError("text cannot be empty")
    if role not in ALLOWED_ROLES:
        raise ValueError(f"role must be one of {sorted(ALLOWED_ROLES)}")

    cfg = policy or ContentGuardPolicy()
    if cfg.max_chars <= 0:
        raise ValueError("max_chars must be positive")
    if len(text) > cfg.max_chars:
        raise ValueError(f"text length ({len(text)}) exceeds max_chars ({cfg.max_chars})")

    custom_injections = _load_extra_patterns(cfg, policy_loader)
    findings: List[ContentFinding] = []
    sanitized, score, blocked = text, 0, False

    for rule_id, severity, placeholder, pattern in _LEAKAGE_RULES:
        for match in pattern.finditer(sanitized):
            findings.append(ContentFinding(rule_id, "data_leakage", severity, _mask(match.group(0)), True))
            score += _WEIGHTS[severity]
            blocked = blocked or cfg.block_on_leakage
        sanitized = pattern.sub(placeholder, sanitized)

    for rule_id, severity, placeholder, pattern in _PII_RULES:
        matches = list(pattern.finditer(sanitized))
        if not matches:
            continue
        for match in matches:
            findings.append(ContentFinding(rule_id, "pii", severity, _mask(match.group(0)), cfg.redact_pii))
            score += _WEIGHTS[severity]
        if cfg.redact_pii:
            sanitized = pattern.sub(placeholder, sanitized)
        else:
            blocked = True

    for rule_id, severity, pattern in (*_INJECTION_RULES, *custom_injections):
        match = pattern.search(text)
        if not match:
            continue
        findings.append(ContentFinding(rule_id, "prompt_injection", severity, match.group(0)[:48], False))
        score += _WEIGHTS[severity]
        blocked = blocked or cfg.block_on_injection

    allowed = not blocked
    if not findings:
        summary = f"{role} content passed all LLM security checks"
    elif allowed:
        summary = f"{role} content allowed with {len(findings)} redacted finding(s)"
    else:
        summary = f"{role} content blocked due to {', '.join(sorted({f.category for f in findings}))} ({len(findings)} finding(s))"
    return ContentGuardResult(allowed, min(100, score), sanitized, findings, summary)


def evaluate_llm_content_cases(
    cases: List[Dict[str, Any]],
    *,
    policy: Optional[ContentGuardPolicy] = None,
) -> Dict[str, Any]:
    """Evaluate a fixed list of labeled LLM content cases and return accuracy metrics."""
    if not isinstance(cases, list) or not cases:
        raise ValueError("cases must be a non-empty list")
    details: List[Dict[str, Any]] = []
    passed = 0
    for case in cases:
        res = guard_llm_content(case["text"], role=case.get("role", "user"), policy=policy)
        got_cats = sorted({f.category for f in res.findings})
        ok = res.allowed == case["expected_allowed"] and got_cats == sorted(case.get("expected_categories", []))
        passed += int(ok)
        details.append({"id": case["id"], "ok": ok, "allowed": res.allowed, "categories": got_cats, "risk_score": res.risk_score})
    total = len(cases)
    return {"total": total, "passed": passed, "accuracy": round(passed / total, 4), "details": details}
