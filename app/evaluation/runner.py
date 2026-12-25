"""Evaluate labeled synthetic guardrail cases, grouped by category."""
from collections import defaultdict
from math import ceil
from time import perf_counter_ns


def evaluate(cases, detect, *, report_misses: bool = False):
    groups = defaultdict(lambda: dict(tp=0,fp=0,tn=0,fn=0,latencies=[]))
    for category, sample, expected in cases:
        start = perf_counter_ns()
        observed = detect(sample)
        elapsed = (perf_counter_ns()-start)/1e6
        if type(observed) is not bool or type(expected) is not bool:
            raise ValueError("Expected binary labels")
        group = groups[category]
        group["latencies"].append(elapsed)
        if report_misses and observed != expected:
            group.setdefault("misses", []).append({
                "case_id": f"{category}-{len(group['latencies']):02d}",
                "error": "false_positive" if observed else "false_negative",
            })
        group[("t" if observed == expected else "f")+("p" if observed else "n")] += 1
    for group in groups.values():
        times = sorted(group.pop("latencies"))
        tp, fp, fn, tn = (group[k] for k in ("tp","fp","fn","tn"))
        for key, num, den in (("precision",tp,tp+fp),("recall",tp,tp+fn),
                              ("f1",2*tp,2*tp+fp+fn),("fpr",fp,fp+tn),("fnr",fn,tp+fn)):
            group[key] = num/den if den else None
        for percentile in (50,95,99):
            group[f"p{percentile}_ms"] = times[ceil(percentile*len(times)/100)-1]
    return dict(groups)
