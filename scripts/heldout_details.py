"""Prints the figures of the report on the 225 held-out programs that
harness.score and harness.stats do not give: the gaps between harness stages
and with ESBMC, the primary gap without each CWE in turn, what the verdicts
and the checkers are worth, and the turns of the single agent. Reads the
published records only.

  python scripts/heldout_details.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from harness import castle, run, score, stats  # noqa: E402

GEMMA = "gemma4-e4b-v4-heldout-t0"
QWEN = "qwen4-v4-heldout-t0"
SCOPES = (("all", None), ("sanitizer-observable", True), ("others", False))
PAIRS = (
    ("esbmc", "harness"),
    ("triage", "harness"),
    ("verifier", "harness"),
    ("verifier", "harness with qwen4"),
)


def heldout(dataset: dict) -> dict[str, dict]:
    pilot = set()
    for test in run.select(dataset["tests"], pilot=True, ids=[]):
        pilot.add(test["id"])
    tests = {}
    for test in dataset["tests"]:
        if test["id"] not in pilot:
            tests[test["id"]] = test
    return tests


def stage_view(records: dict[str, dict], stage: str) -> dict[str, dict]:
    out = {}
    for pid, record in records.items():
        out[pid] = {"findings": record["stages"][stage]}
    return out


def tool_view(records: dict[str, dict], tool: str) -> dict[str, dict]:
    out = {}
    for pid, record in records.items():
        mine = []
        for finding in record["per_tool"]:
            if finding["tool"] == tool:
                mine.append(finding)
        out[pid] = {"findings": mine}
    return out


def subset(counts: stats.Counts, ids: list[str]) -> stats.Counts:
    out = {}
    for pid in ids:
        out[pid] = counts[pid]
    return out


def precision(tp: int, fp: int, _: int) -> float | None:
    return stats.precision(tp, fp)


def interval(result: tuple[float, float, float] | None) -> str:
    return "n/a" if result is None else f"{result[0]:+.3f} ({result[1]:+.3f} to {result[2]:+.3f})"


def print_gaps(found: dict[str, stats.Counts], tests: dict[str, dict], cluster: dict[str, int],
               vulnerable: dict[str, bool]) -> None:
    print("## Gaps, second minus first")
    print("| first | second | CWEs | precision | F1 | gained | lost | p |")
    print("|---|---|---|---|---|---|---|---|")
    for first, second in PAIRS:
        for name, keep in SCOPES:
            ids = []
            gained = lost = 0
            for pid in tests:
                if keep is not None and castle.is_sanitizer_cwe(cluster[pid]) != keep:
                    continue
                ids.append(pid)
                if found[second][pid][0] > found[first][pid][0]:
                    gained += 1
                elif found[first][pid][0] > found[second][pid][0]:
                    lost += 1
            base = subset(found[first], ids)
            other = subset(found[second], ids)
            gap = interval(stats.bootstrap_gap(base, other, cluster, vulnerable, precision))
            f1 = interval(stats.bootstrap_gap(base, other, cluster, vulnerable, stats.f1))
            print(f"| {first} | {second} | {name} | {gap} | {f1} | {gained} | {lost} "
                  f"| {score.mcnemar(gained, lost):.3f} |")


def print_leave_one_out(found: dict[str, stats.Counts], cluster: dict[str, int]) -> None:
    print("\n## Primary gap without one CWE")
    for left_out in sorted(castle.SANITIZER_CWES):
        ids = []
        for pid, cwe in cluster.items():
            if castle.is_sanitizer_cwe(cwe) and cwe != left_out:
                ids.append(pid)
        gap = stats.bootstrap_precision_gap(subset(found["llm"], ids), subset(found["harness"], ids), cluster)
        print(f"- CWE-{left_out}: {interval(gap)}")


def keys(findings: list[dict]) -> set[tuple[int, int]]:
    out = set()
    for finding in findings:
        out.add((finding["line"], finding["cwe"]))
    return out


def print_decisions(gemma: dict[str, dict], qwen: dict[str, dict], tests: dict[str, dict], groups: dict) -> None:
    """Every finding that reaches the checker. It is real when CASTLE would
    count it as the bug of its program."""
    totals: dict[str, list[int]] = {}
    for pid, record in gemma.items():
        accepted = (("gemma", keys(record["stages"]["checker"])),
                    ("qwen4", keys(qwen[pid]["stages"]["checker"])))
        retried = keys(qwen[pid]["stages"]["checker-or-retry"])
        for finding in record["stages"]["verifier"]:
            key = (finding["line"], finding["cwe"])
            real = stats.judge(tests[pid], [finding], groups)["tp"]
            names = [f"verifier says {finding['verdict']}"]
            for model, kept in accepted:
                names.append(f"{model} {'accepts' if key in kept else 'does not accept'}")
                if key not in kept and finding["verdict"] == "confirmed":
                    names.append(f"{model} does not accept, though confirmed")
            if key in retried and key not in accepted[1][1]:
                names.append("qwen4 asks for a retry")
            for name in names:
                total = totals.setdefault(name, [0, 0])
                total[0] += real
                total[1] += 1
    print("\n## Findings that reach the checker")
    for name in sorted(totals):
        print(f"- {name}: {totals[name][1]}, of which {totals[name][0]} real")


def main() -> int:
    castle.require_pinned()
    dataset = castle.load()
    groups = castle.accepted_cwes(dataset)
    tests = heldout(dataset)
    harness = stats.load("harness", GEMMA, tests)
    qwen = stats.load("checker-replay", QWEN, tests)
    solo = stats.load("solo", GEMMA, tests)
    views = {
        "llm": stats.load("llm", GEMMA, tests),
        "esbmc": tool_view(stats.load("analyzers", "tools-v4-heldout", tests), "esbmc"),
        "triage": stage_view(harness, "triage"),
        "verifier": stage_view(harness, "verifier"),
        "harness": harness,
        "harness with qwen4": qwen,
    }
    found = {}
    for name, records in views.items():
        found[name] = stats.counts(records, tests, groups)
    cluster = {}
    vulnerable = {}
    for pid, test in tests.items():
        cluster[pid] = test["cwe"]
        vulnerable[pid] = test["vulnerable"]
    print_gaps(found, tests, cluster, vulnerable)
    print_leave_one_out(found, cluster)
    print_decisions(harness, qwen, tests, groups)
    single = 0
    for record in solo.values():
        if len(record["trace"]) == 1:
            single += 1
    print(f"\nsingle agent: {single} of {len(solo)} programs answered in one turn, without a tool")
    return 0


if __name__ == "__main__":
    sys.exit(main())
