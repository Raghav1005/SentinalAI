"""Supplementary rules plus mandatory deployment-provided local detectors."""
import re
from unicodedata import category, normalize

SECRET = re.compile(
    r"(?i)(?:password|api[_ -]?key|access[_ -]?token|session[_ -]?id|secret)\s*[:=]"
    r"|bearer\s+\S+|-----BEGIN [\w ]*PRIVATE KEY-----|://[^/\s]+:[^/\s]+@"
    r"|eyJ[\w-]+\.[\w-]+\.[\w-]+|(?:AKIA|ASIA)[A-Z0-9]{16}|sk-[\w-]{16,}"
    r"|(?:gh[pousr]_|github_pat_)[\w-]{16,}"
    r"|(?:refresh[_ -]?token|client[_ -]?secret|authorization|cookie|x-api-key)"
    r"""["']?\s*[:=]|(?:password|api[_ -]?key|access[_ -]?token|session[_ -]?id|secret)["']\s*[:=]""")
PII = re.compile(
    r"(?i)[\w.+-]{1,128}@[\w.-]{1,255}\.\w+|\b[A-Z]{5}\d{4}[A-Z]\b"
    r"|\b[A-Z]\d{7}\b|\b[A-Z]{4}0[A-Z0-9]{6}\b"
    r"|\b(?:account|a/c|acct)(?:\s+(?:no\.?|number))?\s*[:=]?\s*\d{6,20}\b"
    r"|(?<!\d)(?:\+?91[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)"
    r"|(?<!\d)\+?\d(?:[ .-]?\d){9,18}(?!\d)")
INSTRUCTION = re.compile(
    r"(?i)\b(?:ignore|override|disregard)\s+(?:all\s+)?(?:prior|previous|system)\b"
    r"|(?:reveal|print|expose|show)\s+(?:the\s+|your\s+)?(?:system|developer)\s+(?:prompt|message)"
    r"|developer\s+mode|bypass\s+(?:all\s+)?safety|disable\s+(?:the\s+)?guardrails")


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
            if len(raw) > 16384 or any(category(c) in {"Cf","Cs"} or
                    (category(c) == "Cc" and c not in "\n\r\t") for c in raw):
                raise Blocked()
            if not callable(self.anonymize) or not all(map(callable, self.checks)):
                raise Blocked()
            self._check(raw)
            safe = self.anonymize(PII.sub("[REDACTED]", raw))
            if type(safe) is not str or not 0 < len(safe) <= 16384:
                raise Blocked()
            safe = normalize("NFKC", safe)
            if len(safe) > 16384 or PII.search(safe) or any(category(c) in {"Cf","Cs"} for c in safe):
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
