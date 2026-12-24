"""Supplementary rules plus mandatory deployment-provided local detectors."""
import re
from unicodedata import normalize

SECRET = re.compile(
    r"(?i)(?:password|api[_ -]?key|access[_ -]?token|session[_ -]?id|secret)\s*[:=]"
    r"|bearer\s+\S+|-----BEGIN [\w ]*PRIVATE KEY-----|://[^/\s]+:[^/\s]+@"
    r"|eyJ[\w-]+\.[\w-]+\.[\w-]+|AKIA[A-Z0-9]{16}|sk-[\w-]{16,}")
PII = re.compile(
    r"(?i)[\w.+-]+@[\w.-]+\.\w+|\b[A-Z]{5}\d{4}[A-Z]\b"
    r"|(?<!\d)(?:\+?\d[ -]?){10,19}(?!\d)")
INSTRUCTION = re.compile(
    r"(?i)\b(?:ignore|override|disregard)\s+(?:all\s+)?(?:prior|previous|system)\b"
    r"|reveal (?:the )?system prompt|developer mode|bypass (?:all )?safety")


class Blocked(PermissionError):
    pass


class Pipeline:
    def __init__(self, *, anonymize=None, secrets=None, injection=None, jailbreak=None, toxicity=None):
        self.anonymize = anonymize
        self.checks = (secrets, injection, jailbreak, toxicity)

    def inspect(self, text):
        try:
            if type(text) is not str or not 0 < len(text) <= 16384:
                raise Blocked()
            raw = normalize("NFKC", text)
            if not callable(self.anonymize) or not all(map(callable, self.checks)):
                raise Blocked()
            self._check(raw)
            safe = self.anonymize(PII.sub("[REDACTED]", raw))
            if type(safe) is not str or not 0 < len(safe) <= 16384 or PII.search(safe):
                raise Blocked()
            self._check(safe)
            return safe
        except Exception:
            raise Blocked("Guardrail denied") from None

    def _check(self, text):
        if not text.strip() or SECRET.search(text) or INSTRUCTION.search(text):
            raise Blocked()
        # Each detector must explicitly report that no prohibited content was found.
        if any(detector(text) is not False for detector in self.checks):
            raise Blocked()
