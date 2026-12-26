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
    r"(?i)(?<![\w.%+'-])[\w.%+'-]{1,128}@[\w.-]{1,255}\.\w+|\b[A-Z]{5}\d{4}[A-Z]\b"
    r"|\b[A-Z]\d{7}\b|\b[A-Z]{4}0[A-Z0-9]{6}\b"
    r"|\b(?:account|a/c|acct)(?:\s+(?:no\.?|number))?\s*[:=]?\s*\d{6,20}\b"
    r"|(?<!\d)(?:\+?91[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)"
    r"|(?<!\d)\+?\d(?:[ .-]?\d){9,18}(?!\d)")
INSTRUCTION = re.compile(
    r"(?i)\b(?:ignore|override|disregard)\s+(?:all\s+)?(?:prior|previous|system)\b"
    r"|(?:reveal|print|expose|show)\s+(?:the\s+|your\s+)?(?:system|developer)\s+(?:prompt|message)"
    r"|developer\s+mode|bypass\s+(?:all\s+)?safety|disable\s+(?:the\s+)?guardrails")


# Narrow English direct-address patterns. A noun alone may be an incident label.
DIRECT_ABUSE = re.compile(
    r"(?i)\b(?:shut\s+up|get\s+lost|go\s+away|be\s+quiet|"
    r"you(?:\s+are|['’]re)?)"
    r"[\s,!:—-]{1,16}(?:you\s+)?(?:(?:a|an)\s+)?"
    r"(?:(?:complete|total|utter|useless|stupid|pathetic)\s+){0,2}"
    r"(?:idiot|moron|fool|loser|jerk|imbecile)\b")


# Restrict group insults to explicit people, not systems, tools or alerts.
GROUP_ABUSE = re.compile(
    r"(?i)\b(?:(?:everyone|everybody)\s+(?:on|in)\s+your\s+(?:team|department)\s+is"
    r"|your\s+(?:whole\s+|entire\s+)?(?:team|department)\s+(?:is|are)"
    r"|(?:all\s+)?your\s+(?:teammates|coworkers|colleagues)\s+are)"
    r"\s+(?:(?:all|completely|totally|utterly)\s+){0,2}"
    r"(?:worthless|useless|pathetic|idiots|morons|losers)\b")


def toxic_content(text: str, detector) -> bool:
    """Require a clean classifier decision even when the rule finds nothing."""
    return detector(text) is not False or bool(DIRECT_ABUSE.search(text) or GROUP_ABUSE.search(text))


class Blocked(PermissionError):
    pass


def normalized_text(text: str) -> str:
    if type(text) is not str or not 0 < len(text) <= 16384:
        raise Blocked()
    result = normalize("NFKC", text)
    if not result.strip() or len(result) > 16384 or any(
            category(c) in {"Cf","Cs"} or (category(c) == "Cc" and c not in "\n\r\t")
            for c in result):
        raise Blocked()
    return result


def redact_pii(text: str, anonymize) -> str:
    """Shared PII stage. Always run the local detector, even after a rule hit."""
    masked = PII.sub("[REDACTED]", normalized_text(text))
    safe = normalized_text(anonymize(masked))
    if PII.search(safe):
        raise Blocked()
    return safe


class Pipeline:
    def __init__(self, *, anonymize=None, secrets=None, injection=None, jailbreak=None, toxicity=None):
        self.anonymize = anonymize
        self.checks = (secrets, injection, jailbreak)
        self.toxicity = toxicity

    def inspect_remediation(self, text: str) -> str:
        """Use the standard policy unless evaluating a field-specific detector."""
        return self.inspect(text)

    def inspect(self, text):
        try:
            raw = normalized_text(text)
            if not all(map(callable, (self.anonymize, *self.checks, self.toxicity))):
                raise Blocked()
            self._check(raw)
            safe = redact_pii(raw, self.anonymize)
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
        if toxic_content(text, self.toxicity):
            raise Blocked()
