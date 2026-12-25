"""Binary relevance metrics. Evaluate abstention separately for unanswerable queries."""
from math import log2
from statistics import mean


def measure(rows, k: int) -> dict:
    if type(k) is not int or k < 1 or not rows:
        raise ValueError("Invalid evaluation")
    answered, empty = [], []
    for expected, ranked in rows:
        if len(set(ranked)) != len(ranked):
            raise ValueError("Duplicate results")
        if not expected:
            empty.append(int(not ranked))
            continue
        ranks = [i for i, key in enumerate(ranked[:k], 1) if key in expected]
        ideal = sum(1 / log2(i + 1) for i in range(1, min(k, len(expected)) + 1))
        answered.append(dict(recall=len(ranks)/len(expected), precision=len(ranks)/k,
                             mrr=1/ranks[0] if ranks else 0,
                             ndcg=sum(1/log2(i+1) for i in ranks)/ideal))
    return dict(k=k, eligible=len(answered), unanswerable=len(empty),
                abstention=mean(empty) if empty else None,
                **{key: mean(row[key] for row in answered) if answered else None
                   for key in ("recall", "precision", "mrr", "ndcg")})
