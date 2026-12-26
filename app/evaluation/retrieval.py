"""Binary sets or chunk-to-grade mappings (1 to 3). Evaluate abstention separately for unanswerable queries."""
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
        grades = expected if isinstance(expected, dict) else dict.fromkeys(expected, 1)
        if any(type(g) is not int or not 1 <= g <= 3 for g in grades.values()):
            raise ValueError("Invalid relevance grade")
        ideal = sum((2**g - 1) / log2(i + 1)
                    for i, g in enumerate(sorted(grades.values(), reverse=True)[:k], 1))
        gain = sum((2**grades[ranked[i-1]] - 1) / log2(i + 1) for i in ranks)
        answered.append(dict(recall=len(ranks)/len(expected), precision=len(ranks)/k,
                             mrr=1/ranks[0] if ranks else 0,
                             ndcg=gain/ideal))
    return dict(k=k, eligible=len(answered), unanswerable=len(empty),
                abstention=mean(empty) if empty else None,
                **{key: mean(row[key] for row in answered) if answered else None
                   for key in ("recall", "precision", "mrr", "ndcg")})
