"""How often the test of docs/no-checker-plan.md would show a given F1 gap.

  python scripts/simulate_checker_power.py

N is the harness without its checker, C the full harness, E the vote. Simulated
programs are drawn from the paired results of the three on the 225 held-out
CASTLE programs, read from the published records. Two cases:

- same in a CWE: each simulated CWE copies the results of one CASTLE CWE;
- independent: its programs come from any CWE.

A share of the answers of N is corrected to widen its gaps. For the case without
a true gap, N trades places with the other condition in half of the CWEs. A
result counts when the 95% bootstrap interval over the CWEs excludes 0.
"""

from __future__ import annotations

import random
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from heldout_details import GEMMA, heldout  # noqa: E402

from harness import castle, controls, stats  # noqa: E402

VOTE = "gemma4-e4b-v4-heldout"
CWES = 26
SHARE_VULNERABLE = 0.6
CASES = ("same in a CWE", "independent")
CORRECTED = (0, 0.08, 0.18)
SIMULATIONS = 600
RESAMPLES = 400
TRUE_GAP_CWES = 8000
WORKERS = 6

# CWE, vulnerable, then TP and FP of N, E and C.
Row = tuple[int, int, int, int, int, int, int, int]


def paired_results() -> list[Row]:
    castle.require_pinned()
    dataset = castle.load()
    groups = castle.accepted_cwes(dataset)
    tests = heldout(dataset)
    full = stats.load("harness", GEMMA, tests)
    without = {}
    for pid, record in full.items():
        without[pid] = {"findings": controls.no_checker(record)[0]["kept"]}
    n = stats.counts(without, tests, groups)
    e = stats.counts(stats.load("vote", VOTE, tests), tests, groups)
    c = stats.counts(full, tests, groups)
    rows = []
    for pid, test in tests.items():
        rows.append((test["cwe"], int(test["vulnerable"]), *n[pid], *e[pid], *c[pid]))
    return rows


class Simulator:
    def __init__(self, rows: list[Row], case: str, per_cwe: int) -> None:
        self.case = case
        self.per_cwe = per_cwe
        self.vulnerable = round(SHARE_VULNERABLE * per_cwe)
        self.by_cwe: dict[tuple[int, int], list[Row]] = {}
        self.by_label: dict[int, list[Row]] = {0: [], 1: []}
        cwes = set()
        for row in rows:
            self.by_cwe.setdefault((row[0], row[1]), []).append(row)
            self.by_label[row[1]].append(row)
            cwes.add(row[0])
        self.cwes = sorted(cwes)

    def cwe(self, rng: random.Random, corrected: float, trade: int | None) -> list[int]:
        """Summed TP and FP of N, E and C on one simulated CWE. trade is the
        column of the condition that N trades places with, for a null gap."""
        cwe = rng.choice(self.cwes)
        total = [0] * 6
        for index in range(self.per_cwe):
            label = int(index < self.vulnerable)
            pool = self.by_cwe[(cwe, label)] if self.case == CASES[0] else self.by_label[label]
            result = list(rng.choice(pool)[2:])
            if rng.random() < corrected:
                result[0], result[1] = label, 0
            for column, value in enumerate(result):
                total[column] += value
        if trade is not None and rng.random() < 0.5:
            total[0], total[1], total[trade], total[trade + 1] = total[trade], total[trade + 1], total[0], total[1]
        return total

    def gaps(self, drawn: list[list[int]]) -> tuple[float, float]:
        """F1 of N minus C, and of N minus E."""
        total = [0] * 6
        for one in drawn:
            for column, value in enumerate(one):
                total[column] += value
        scores = []
        for column in (0, 2, 4):
            scores.append(stats.f1(total[column], total[column + 1], len(drawn) * self.vulnerable) or 0.0)
        return scores[0] - scores[2], scores[0] - scores[1]


def interval(values: list[float]) -> tuple[float, float]:
    values = sorted(values)
    return values[int(0.025 * len(values))], values[int(0.975 * len(values))]


def simulate(job: tuple[list[Row], str, float, int | None, int]) -> dict[str, float]:
    rows, case, corrected, trade, per_cwe = job
    model = Simulator(rows, case, per_cwe)
    rng = random.Random(f"{case}-{corrected}-{trade}-{per_cwe}")
    many = []
    for _ in range(TRUE_GAP_CWES):
        many.append(model.cwe(rng, corrected, trade))
    true_c, true_e = model.gaps(many)
    out = {"true C": true_c, "true E": true_e, "above C": 0, "above E": 0, "both": 0, "not 0 C": 0, "not 0 E": 0}
    for _ in range(SIMULATIONS):
        drawn = []
        for _ in range(CWES):
            drawn.append(model.cwe(rng, corrected, trade))
        with_c = []
        with_e = []
        for _ in range(RESAMPLES):
            gap_c, gap_e = model.gaps(rng.choices(drawn, k=CWES))
            with_c.append(gap_c)
            with_e.append(gap_e)
        low_c, high_c = interval(with_c)
        low_e, high_e = interval(with_e)
        out["above C"] += low_c > 0
        out["above E"] += low_e > 0
        out["both"] += low_c > 0 and low_e > 0
        out["not 0 C"] += low_c > 0 or high_c < 0
        out["not 0 E"] += low_e > 0 or high_e < 0
    for key in ("above C", "above E", "both", "not 0 C", "not 0 E"):
        out[key] = 100 * out[key] / SIMULATIONS
    return out


def main() -> int:
    rows = paired_results()
    jobs = []
    for per_cwe in (10, 20):
        for corrected in CORRECTED:
            for case in CASES:
                jobs.append((rows, case, corrected, None, per_cwe))
    for trade in (4, 2):
        for case in CASES:
            jobs.append((rows, case, 0, trade, 10))
    with ProcessPoolExecutor(WORKERS) as pool:
        results = list(pool.map(simulate, jobs))
    print("| programs | case | true gap with C | with E | step 1 shown | N minus E shown alone | both steps shown |")
    print("|---|---|---|---|---|---|---|")
    for (_, case, _, trade, per_cwe), out in zip(jobs, results, strict=True):
        if trade is None:
            print(f"| {CWES * per_cwe} | {case} | {out['true C']:+.2f} | {out['true E']:+.2f} "
                  f"| {out['above C']:.0f}% | {out['above E']:.0f}% | {out['both']:.0f}% |")
    print("\n| no true gap with | case | interval excludes 0 |")
    print("|---|---|---|")
    for (_, case, _, trade, _), out in zip(jobs, results, strict=True):
        if trade is not None:
            name = "C" if trade == 4 else "E"
            print(f"| {name} | {case} | {out['not 0 ' + name]:.0f}% |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
