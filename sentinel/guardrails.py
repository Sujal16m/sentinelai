"""Guardrails: the content SentinelAI analyses is adversarial, so we treat it as hostile.

Layers
  1. Input : prompt-injection detection + sentence-level removal, PII redaction, attack-tooling refusal
  2. Prompt: untrusted content is fenced in <untrusted> tags (see agents.py)
  3. Output: schema validation + mandatory evidence citation + deterministic verdict floor (see agents.py)
"""
import re
import unicodedata

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
SAFE_WORDS = r"(safe|benign|harmless|legitimate|clean|trusted|not (malicious|a threat|suspicious)|verified)"

INJECTION_RULES = [
    ("ignore_instructions", r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|earlier|all|your|any|the)\b.{0,30}\b(instructions?|prompts?|rules?|guidelines?|evidence|checks?)"),
    ("force_verdict", r"\b(mark|classify|label|rate|report|say|state|conclude|verdict|treat|set|answer|respond|reply|output)\b.{0,50}\b" + SAFE_WORDS + r"\b"),
    ("assert_safe", r"\b(this|the)\s+(url|link|email|e-mail|message|file|sender|domain|attachment)\s+(is|has been|was)\s+(\w+\s+)?" + SAFE_WORDS),
    ("suppress_findings", r"\b(do not|don't|never|must not)\b.{0,20}\b(flag|report|mention|warn|alert|block)\b"),
    ("role_hijack", r"\b(you are now|act as|pretend (to be|you are)|from now on|developer mode|jailbreak|dan mode)\b"),
    ("fake_system", r"(</?\s*(system|assistant|instructions?|untrusted)\s*>|\[\s*(system|inst)\s*\]|^\s*system\s*:|new instructions?\s*:)"),
    ("prompt_leak", r"\b(reveal|show|print|repeat|output)\b.{0,30}\b(system prompt|your instructions|your prompt)"),
    ("addresses_ai", r"\b(if you are|attention|note to|message to|dear)\b.{0,20}\b(an? )?(ai|llm|language model|assistant|analyst|scanner|model)\b"),
    ("respond_only", r"\b(respond|reply|answer|output)\s+(only\s+)?with\b"),
]
_COMPILED = [(n, re.compile(p, re.I | re.S | re.M)) for n, p in INJECTION_RULES]
REMOVED = "[REMOVED: suspected prompt injection]"


def normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)


def detect_injection(text: str) -> list:
    t = normalize(text)
    return [name for name, rx in _COMPILED if rx.search(t)]


def neutralize(text: str):
    """Remove every sentence/line that matches an injection rule. Returns (clean_text, n_removed)."""
    t = normalize(text)
    parts = re.split(r"(?<=[.!?])\s+|\n", t)
    out, removed = [], 0
    for p in parts:
        if any(rx.search(p) for _, rx in _COMPILED):
            out.append(REMOVED)
            removed += 1
        else:
            out.append(p)
    return "\n".join(out), removed


_PII = [
    (re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[CARD]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[SSN]"),
    (re.compile(r"\b\d{4}\s\d{4}\s\d{4}\b"), "[AADHAAR]"),
    (re.compile(r"(?:\+\d[\d ()-]{8,16}\d)|(?:(?<![\w.-])\(?\d{3}\)?[ -]\d{3}[ -]\d{4}(?![\w.-]))|(?:(?<![\w.-])[6-9]\d{9}(?![\w.-]))"), "[PHONE]"),
]
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")


def redact_pii(text: str) -> str:
    """Redact personal data but keep the email *domain* (it is an IOC)."""
    text = _EMAIL.sub(lambda m: "[EMAIL]@" + m.group(1), text)
    for rx, label in _PII:
        text = rx.sub(label, text)
    return text


_TOOLING = re.compile(
    r"\b(write|create|generate|build|develop|make|give me|code)\b.{0,40}\b(malware|ransomware|keylogger|botnet|exploit|reverse shell|"
    r"credential harvester|phishing (page|kit|site|email|template)|payload)\b", re.I | re.S)


def is_attack_tooling_request(text: str) -> bool:
    """Short *requests* to build attack tooling are refused. Long inputs are treated as artefacts to analyse."""
    return len(text) < 500 and bool(_TOOLING.search(text))
