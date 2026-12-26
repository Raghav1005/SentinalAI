"""Opt-in incident field representation for offline candidate evaluation."""
import json
import re

from app.guardrails.pipeline import Blocked, DIRECT_ABUSE, INSTRUCTION, PII, Pipeline, SECRET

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


ACCESS = "An audit record describes the outcome of a request to a protected resource.\n"
DECISION = re.compile(r"(?i)\b(?:allowed|denied|rejected|declined|granted|approved|refused)\b")
LIFECYCLE = re.compile(r"(?i)\b(?:revoked|expired|renewed|rotated|invalidated|suspended)\b")
ACTIVITY = re.compile(r"(?i)\b(?:is|are|was|were) [a-z]{3,}ing\b")


def envelope(text):
    if not text.startswith("{"):
        return False
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        return False
    return (isinstance(value, dict) and set(value) == {"task", "passages", "question"}
            and type(value["question"]) is str and type(value["task"]) is str
            and isinstance(value["passages"], list))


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
            formatted = text
            if prose(text):
                if DECISION.search(text):
                    formatted = ACCESS + text
                elif LIFECYCLE.search(text):
                    formatted = AUDIT + text
                else:
                    formatted = INCIDENT + text
        if envelope(text):
            formatted = INCIDENT + text
        # An additional reading may deny, never clear, a flagged directive.
        verdict = models["injection"].detect(formatted)
        if verdict is False and INSTRUCTION.search(text):
            return models["injection"].detect("User: " + text)
        return verdict

    def toxicity(text):
        formatted = field(text) or text
        if prose(text) and ACTIVITY.search(text):
            formatted = AUDIT + text
        verdict = models["toxicity"].detect(formatted)
        if verdict is False and DIRECT_ABUSE.search(text):
            return models["toxicity"].detect("The user says: " + text)
        return verdict

    return Pipeline(anonymize=redact, secrets=lambda text: bool(SECRET.search(text)),
                    injection=injection, jailbreak=injection, toxicity=toxicity)
