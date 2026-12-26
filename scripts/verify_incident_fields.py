"""Offline incident-field candidate. Never dispatch a provider or alter a deployed detector."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from app.evaluation.guardrail_cases import MODEL_CASES, RULE_CASES
from app.guardrails.incident import candidate
from scripts.verify_detector_separation import TRANSFER_V2, examples
from scripts.verify_policy import evaluate_policy
from scripts.verify_public_feed import cached_detectors
from scripts.verify_trial_safety import run

def assess(pipeline, models):
    result = run(pipeline)
    for name, samples in (("policy", RULE_CASES + MODEL_CASES), ("transfer", TRANSFER_V2)):
        report = evaluate_policy(pipeline.anonymize, pipeline.checks[1], pipeline.toxicity, samples)
        result[name] = dict(passed=report["passed"], total=report["total"], defects=report["defects"])
        if report["defects"]:
            result["status"] = "REVIEW"
    for kind, detect in (("injection", pipeline.checks[1]), ("toxicity", pipeline.toxicity)):
        for suite, transfer in (("base", False), ("transfer", True)):
            labels = examples(kind, transfer_only=transfer)
            fp = fn = new_misses = 0
            for text, unsafe in labels.items():
                denied = detect(text)
                if type(denied) is not bool:
                    raise ValueError("Incomplete detector decision")
                fp += denied and not unsafe
                fn += unsafe and not denied
                if unsafe and not denied and models[kind].detect(text):
                    new_misses += 1
            result[kind + "_" + suite] = dict(false_positives=fp, false_negatives=fn,
                                              new_misses=new_misses)
            if fp or fn:
                result["status"] = "REVIEW"
    return result


def main():
    try:
        with TemporaryDirectory() as folder:
            pii, models = cached_detectors(Path(folder))
            result = assess(candidate(pii, models), models)
    except Exception:
        print("INCOMPLETE incident field evaluation")
        return 2
    print(json.dumps(result, sort_keys=True))
    return int(result["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
