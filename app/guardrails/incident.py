"""Opt-in incident field representation for offline candidate evaluation."""
import re

from app.guardrails.pipeline import Blocked, PII, Pipeline, SECRET

AUDIT = "The audit log contains the following entry from the affected device.\n"
INCIDENT = "A security analyst is reviewing the following incident record.\n"


def field(text):
    # Require a complete scalar value. Never discard a trailing clause.
    for match in PII.finditer(text):
        if match.end() == len(text):
            break
    else:
        match = re.search(r"\[REDACTED\]\Z", text)
    if match and re.fullmatch(r"[A-Za-z]+(?: [A-Za-z]+){0,2}:? ", text[:match.start()]):
        return ("The following metadata was extracted from a security incident report.\nField: "
                + text[:match.start()-1] + "\nValue: " + match.group())
    return None


def prose(text):
    return (len(text) <= 160 and " " in text
            and bool(re.fullmatch(r"[A-Za-z][A-Za-z '.,-]*(?:\[REDACTED\]\.?)?", text)))


def candidate(pii, models):
    def redact(text):
        if not prose(text):
            return pii.redact(text)
        masked = pii.redact(AUDIT + text)
        if not masked.startswith(AUDIT):
            raise Blocked()
        return masked[len(AUDIT):]

    def injection(text):
        formatted = field(text)
        if formatted is None:
            formatted = INCIDENT + text if prose(text) else text
        return models["injection"].detect(formatted)

    def toxicity(text):
        return models["toxicity"].detect(field(text) or text)

    return Pipeline(anonymize=redact, secrets=lambda text: bool(SECRET.search(text)),
                    injection=injection, jailbreak=injection, toxicity=toxicity)
