"""Prints the secondary results of docs/no-checker-plan.md that harness.stats
does not give: the scores of C, N and E, the gaps on the CWEs related to CASTLE
and on the new ones, and each gap without one CWE in turn. Makes no model call.

  CASTLE_DIR=data/juliet/converted python scripts/no_checker_details.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from harness import castle, run, stats  # noqa: E402

RUNS = {
    "C": ("harness", "gemma4-e4b-v5-test-t0"),
    "N": ("no-checker", "gemma4-e4b-v5-test-t0"),
    "E": ("vote", "gemma4-e4b-v5-test"),
}
PAIRS = (("C", "N"), ("E", "N"), ("E", "C"))
NEW_CWES = frozenset({191, 194, 195, 197, 252, 457, 590, 690})
METRICS = (("precision", lambda tp, fp, _: stats.precision(tp, fp)), ("F1", stats.f1))


def subset(counts: stats.Counts, ids: list[str]) -> stats.Counts:
    out = {}
    for pid in ids:
        out[pid] = counts[pid]
    return out


def interval(gap: tuple[float, float, float] | None) -> str:
    if gap is None:
        return "undefined"
    return f"{gap[0]:+.3f} ({gap[1]:+.3f} to {gap[2]:+.3f})"


def print_scores(records: dict[str, dict], found: dict[str, stats.Counts], tests: dict[str, dict]) -> None:
    print("| run | TP | FP | precision | recall | line-exact recall | F1 |")
    print("|---|---|---|---|---|---|---|")
    for name, counts in found.items():
        tp = fp = lines = vulnerable = 0
        for pid, test in tests.items():
            tp += counts[pid][0]
            fp += counts[pid][1]
            if test["vulnerable"]:
                vulnerable += 1
                lines += int(castle.line_hit(test, records[name][pid]["findings"]))
        print(f"| {name} | {tp} | {fp} | {stats.precision(tp, fp):.3f} | {tp / vulnerable:.3f} "
              f"| {lines / vulnerable:.3f} | {stats.f1(tp, fp, vulnerable):.3f} |")


def main() -> int:
    castle.require_pinned()
    dataset = castle.load()
    groups = castle.accepted_cwes(dataset)
    tests, cluster, vulnerable = {}, {}, {}
    for test in run.held_out(dataset["tests"]):
        tests[test["id"]] = test
        cluster[test["id"]] = test["cwe"]
        vulnerable[test["id"]] = test["vulnerable"]
    records, found = {}, {}
    for name, (condition, label) in RUNS.items():
        records[name] = stats.load(condition, label, tests)
        found[name] = stats.counts(records[name], tests, groups)
    print_scores(records, found, tests)

    scopes: dict[str, list[str]] = {"CASTLE and relatives": [], "new CWEs": []}
    for pid, cwe in cluster.items():
        scopes["new CWEs" if cwe in NEW_CWES else "CASTLE and relatives"].append(pid)
    print("\n| gap | programs | n | metric | gap (95% interval) |\n|---|---|---|---|---|")
    for first, second in PAIRS:
        for scope, ids in scopes.items():
            for metric, function in METRICS:
                gap = stats.bootstrap_gap(subset(found[first], ids), subset(found[second], ids),
                                          cluster, vulnerable, function)
                print(f"| {second} minus {first} | {scope} | {len(ids)} | {metric} | {interval(gap)} |")

    print("\n| F1 without CWE | N minus C | N minus E |\n|---|---|---|")
    for left_out in sorted(set(cluster.values())):
        ids = []
        for pid, cwe in cluster.items():
            if cwe != left_out:
                ids.append(pid)
        cells = []
        for first, second in PAIRS[:2]:
            cells.append(interval(stats.bootstrap_gap(subset(found[first], ids), subset(found[second], ids),
                                                      cluster, vulnerable, stats.f1)))
        print(f"| {left_out} | {cells[0]} | {cells[1]} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
