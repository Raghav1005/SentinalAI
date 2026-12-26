"""Evidence-bound analyst prompts. Never dispatch a command from a passage."""
import re

from app.rag.search import Citation

# Detection families are selected by the application, never by retrieved text.
TOPICS = {
    "AUTH": ("sigma", "failed logon attempts", "authentication failure", ("failed logon", "failed login")),
    "ACCESS": ("policy", "How are access permissions reviewed?", "What is the access review policy?", ("access permissions",)),
    "CHANGE": ("policy", "How is security change approval recorded?", "change control", ("change approval", "change control")),
}
RULES = {
    "AUTH-1": ("AUTH", {"failure"}),
    "AUTH-2": ("AUTH", {"failure", "success"}),
    "ACCESS-1": ("ACCESS", {"denial"}),
    "CHANGE-1": ("CHANGE", {"privilege", "control"}),
}
PROMPTS = {
    "AUTH": ("Review the failed sign-ins with the account owner",
             "Confirm the account and time window against the sign-in records",
             "Distinguish expected retries from activity that needs investigation"),
    "ACCESS": ("Review access permissions with the asset owner",
               "Confirm the applicable policy and account scope",
               "Identify unexpected denials without changing access"),
    "CHANGE": ("Compare the recorded change with the approval register",
               "Confirm the asset, change window and responsible owner",
               "Identify discrepancies for review without modifying the system"),
}


def supported(rules, counts):
    for rule in rules:
        if rule not in RULES:
            return False
        family, expected = RULES[rule]
        present = {kind for kind, n in counts.items() if n > 0}
        if family == "CHANGE":
            if not expected.intersection(present):
                return False
        elif not expected <= present:
            return False
    return bool(rules)


def linked(context: tuple[Citation, ...]):
    """Only accept one unambiguous, explicit mapping in the reviewed passages."""
    links = {}
    for item in context:
        if item.source not in {"policy", "sigma"}:
            continue
        for line in item.quote.splitlines():
            match = re.fullmatch(r"ATT&CK: (T[0-9]{4}(?:\.[0-9]{3})?)", line)
            if match:
                links[match[1]] = item
    return next(iter(links.items())) if len(links) == 1 else None


def catalog_match(item, identifier):
    url = "https://attack.mitre.org/techniques/" + identifier.replace(".", "/") + "/"
    return item.source == "attack" and item.source_url in (url, url[:-1])


def candidates(context):
    mapping = linked(context)
    if mapping:
        identifier, basis = mapping
        for item in context:
            if catalog_match(item, identifier):
                return (dict(identifier=identifier, status="candidate",
                             mapping_citation=str(basis.chunk_id), catalog_citation=str(item.chunk_id)),)
    return ()


def recommendations(rules, counts, context):
    if not context or not supported(rules, counts):
        return ()
    family = RULES[rules[0]][0]
    source, _, _, terms = TOPICS[family]
    for item in context:
        if item.source != source or not any(t in item.quote.casefold() for t in terms):
            continue
        action, prerequisite, impact = PROMPTS[family]
        return (dict(action=action, prerequisite=prerequisite, impact=impact,
                     citation=str(item.chunk_id)),)
    return ()
