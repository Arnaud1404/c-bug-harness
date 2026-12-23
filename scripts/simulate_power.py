"""How often the 108 held-out sanitizer-observable programs would show a given
precision gap, with 1 or 3 passes of each condition.

  python scripts/simulate_power.py

A result counts when the 95% bootstrap interval of harness/stats.py excludes 0.
Each program has its own chance of detection and its own false-positive rate,
common to both conditions. Two extremes bound the truth, which one pilot
program per CWE cannot settle: programs of a CWE are independent, or they all
share the same two values.
"""

from __future__ import annotations

import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harness.stats import bootstrap_precision_gap  # noqa: E402

CWES = 12
VULNERABLE = 65
CLEAN = 43
RECALL = 0.75
BASE_PRECISION = 0.65
# Share of the detection variance that comes from the program and not from the
# run: three passes of Gemma alone at the default sampling, 14 vulnerable programs.
SAME_PROGRAM = 0.46
GAPS = (0.0, 0.05, 0.10, 0.15, 0.20, 0.25)
SIMULATIONS = 300
RESAMPLES = 400


def false_positives(precision: float) -> float:
    """Mean per program that gives this precision at the assumed recall."""
    return RECALL * VULNERABLE * (1 - precision) / precision / (VULNERABLE + CLEAN)


def poisson(rng: random.Random, mean: float) -> int:
    limit = math.exp(-mean)
    count = 0
    product = rng.random()
    while product > limit:
        count += 1
        product *= rng.random()
    return count


def detected(rng: random.Random, gap: float, passes: int, shared: bool) -> bool:
    strength = (1 - SAME_PROGRAM) / SAME_PROGRAM
    chances = {}
    base = {}
    other = {}
    cluster = {}
    for i in range(VULNERABLE + CLEAN):
        pid = str(i)
        cwe = i % CWES
        cluster[pid] = cwe
        key = cwe if shared else i
        if key not in chances:
            chances[key] = (rng.betavariate(RECALL * strength, (1 - RECALL) * strength), rng.expovariate(1.0))
        chance, noise = chances[key]
        for counts, precision in ((base, BASE_PRECISION), (other, BASE_PRECISION + gap)):
            tp = 0
            fp = 0
            for _ in range(passes):
                if i < VULNERABLE and rng.random() < chance:
                    tp += 1
                fp += poisson(rng, noise * false_positives(precision))
            counts[pid] = (tp, fp)
    result = bootstrap_precision_gap(base, other, cluster, resamples=RESAMPLES, seed=rng.randrange(2**32))
    return result is not None and (result[1] > 0 or result[2] < 0)


def main() -> int:
    print("| true gap | 1 pass, independent | 1 pass, shared | 3 passes, independent | 3 passes, shared |")
    print("|---|---|---|---|---|")
    for gap in GAPS:
        cells = []
        for passes in (1, 3):
            for shared in (False, True):
                rng = random.Random(f"{gap}-{passes}-{shared}")
                hits = 0
                for _ in range(SIMULATIONS):
                    if detected(rng, gap, passes, shared):
                        hits += 1
                cells.append(f"{100 * hits / SIMULATIONS:.0f}%")
        print(f"| {gap:.2f} | {' | '.join(cells)} |", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
