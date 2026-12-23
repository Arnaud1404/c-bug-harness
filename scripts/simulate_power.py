"""How often the 108 held-out sanitizer-observable programs would show a given
precision gap, with 1 or 3 passes of each condition.

  python scripts/simulate_power.py

A result counts when the 95% bootstrap interval of harness/stats.py excludes 0.
Each program has a chance of detection and a false-positive rate. One pilot
program per CWE cannot tell how these vary, so three cases are simulated:

- independent: every program has its own values, common to both conditions;
- same in a CWE: the programs of a CWE share them, both conditions too;
- own per condition: as above, but the harness and the model alone fail on
  different CWEs.

Both conditions have the same mean recall. Passes are pooled.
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
# run. From three passes of Gemma alone on 14 vulnerable programs, so rough: its
# 95% interval is about 0.1 to 0.8.
SAME_PROGRAM = 0.46
CASES = ("independent", "same in a CWE", "own per condition")
GAPS = (0.0, 0.05, 0.10, 0.15, 0.20, 0.25)
SIMULATIONS = 500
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


def detected(rng: random.Random, gap: float, passes: int, case: str) -> bool:
    strength = (1 - SAME_PROGRAM) / SAME_PROGRAM
    chances = {}
    base = {}
    other = {}
    cluster = {}
    for i in range(VULNERABLE + CLEAN):
        pid = str(i)
        cwe = i % CWES
        cluster[pid] = cwe
        for counts, precision in ((base, BASE_PRECISION), (other, BASE_PRECISION + gap)):
            key = (i if case == "independent" else cwe, counts is other and case == "own per condition")
            if key not in chances:
                chances[key] = (rng.betavariate(RECALL * strength, (1 - RECALL) * strength), rng.expovariate(1.0))
            chance, noise = chances[key]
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
    print(f"| true gap | 1 pass: {' | '.join(CASES)} | 3 passes: {' | '.join(CASES)} |")
    print("|---" * 7 + "|")
    for gap in GAPS:
        cells = []
        for passes in (1, 3):
            for case in CASES:
                rng = random.Random(f"{gap}-{passes}-{case}")
                hits = 0
                for _ in range(SIMULATIONS):
                    if detected(rng, gap, passes, case):
                        hits += 1
                cells.append(f"{100 * hits / SIMULATIONS:.0f}%")
        print(f"| {gap:.2f} | {' | '.join(cells)} |", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
