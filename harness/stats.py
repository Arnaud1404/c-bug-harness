"""Statistics on the runs that harness.score does not print.

  python -m harness.stats --llm gemma4-e4b-v2-t0 --harness gemma4-e4b-v2-t0 [--pilot | --exclude-pilot]
  python -m harness.stats --repeats llm/LABEL-r1 llm/LABEL-r2 llm/LABEL-r3 [--pilot | --exclude-pilot]
  python -m harness.stats --compare solo/LABEL harness/LABEL [--pilot | --exclude-pilot]
  python -m harness.stats --random-filter no-checker/LABEL harness/LABEL [--pilot | --exclude-pilot]

The first form compares the harness with the model alone: bootstrap interval
on the precision gap, the stage where each real bug is lost, the reasons of
the rejections, and the cost per true positive. The second one gives the
spread of the scores over runs of one condition. The third one gives the
precision and F1 gaps of the second run minus the first, with what each cost.
The fourth one compares the F1 of the second run with that of a filter that
removes as many findings from the first one at random.
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from collections.abc import Callable

from harness import castle, run, score
from harness.analyze import RUNS
from harness.pipeline import NO_ANSWER

STAGES = ("triage", "verifier", "checker")
RESAMPLES = 10_000
FILTER_DRAWS = 1_000
Counts = dict[str, tuple[int, int]]  # program id -> (tp, fp)


def precision(tp: int, fp: int) -> float | None:
    return tp / (tp + fp) if tp + fp else None


def f1(tp: int, fp: int, vulnerable: int) -> float | None:
    total = tp + fp + vulnerable
    return 2 * tp / total if total else None


def bootstrap_precision_gap(base: Counts, other: Counts, cluster: dict[str, int],
                            resamples: int = RESAMPLES, seed: int = 0) -> tuple[float, float, float] | None:
    return bootstrap_gap(base, other, cluster, {}, lambda tp, fp, _: precision(tp, fp), resamples, seed)


def bootstrap_gap(base: Counts, other: Counts, cluster: dict[str, int], vulnerable: dict[str, bool],
                  metric: Callable[[int, int, int], float | None],
                  resamples: int = RESAMPLES, seed: int = 0) -> tuple[float, float, float] | None:
    """metric(tp, fp, vulnerable programs) of other minus base, with its 95%
    percentile interval. Whole CWEs are drawn, because programs of one CWE
    look alike and count for less than independent ones. Both conditions keep
    the same draw, as they ran on the same programs. None when the metric is
    undefined."""
    if set(base) != set(other):
        raise ValueError("both conditions need the same programs")
    sums: dict[int, list[int]] = {}
    for pid in base:
        total = sums.setdefault(cluster[pid], [0, 0, 0, 0, 0])
        for i, value in enumerate((*base[pid], *other[pid], int(vulnerable.get(pid, False)))):
            total[i] += value
    clusters = list(sums.values())

    def gap(drawn: list[list[int]]) -> float | None:
        base_tp = base_fp = other_tp = other_fp = positives = 0
        for a, b, c, d, e in drawn:
            base_tp += a
            base_fp += b
            other_tp += c
            other_fp += d
            positives += e
        first = metric(base_tp, base_fp, positives)
        second = metric(other_tp, other_fp, positives)
        return None if first is None or second is None else second - first

    observed = gap(clusters)
    if observed is None:
        return None
    rng = random.Random(seed)
    gaps = []
    for _ in range(resamples):
        value = gap(rng.choices(clusters, k=len(clusters)))
        if value is not None:
            gaps.append(value)
    gaps.sort()
    return observed, gaps[int(0.025 * len(gaps))], gaps[min(int(0.975 * len(gaps)), len(gaps) - 1)]


def judge(test: dict, findings: list[dict], groups: dict) -> dict:
    """castle.judge, for stage findings too: those carry no severity."""
    kept = []
    for f in findings:
        kept.append({**f, "severity": f.get("severity", "")})
    return castle.judge(test, kept, groups)


def load(condition: str, label: str, tests: dict[str, dict]) -> dict[str, dict]:
    """Every record of these programs, from one run on the loaded dataset."""
    name = f"runs/{condition}/{label}"
    expected = run._dataset_label(castle.CASTLE_DIR)
    records = {}
    stamps = set()
    for path in sorted((RUNS / condition / label).glob("*.json")):
        if path.stem not in tests:
            continue
        record = json.loads(path.read_text(encoding="utf-8"))
        problem = score.record_problem(record, expected)
        if problem:
            raise SystemExit(f"{name}: {problem}")
        stamps.add(json.dumps([record.get("provenance"), record.get("temperature")], sort_keys=True))
        records[path.stem] = record
    if len(records) != len(tests):
        raise SystemExit(f"{name}: {len(records)} records for {len(tests)} programs")
    if len(stamps) > 1:
        raise SystemExit(f"{name}: records of different runs")
    return records


def counts(records: dict[str, dict], tests: dict[str, dict], groups: dict) -> Counts:
    out = {}
    for pid, record in records.items():
        result = judge(tests[pid], record["findings"], groups)
        out[pid] = (result["tp"], result["fp"])
    return out


def bug_losses(records: dict[str, dict], tests: dict[str, dict], groups: dict) -> dict[str, list[str]]:
    """Vulnerable programs by the stage after which their bug is gone, and
    "found" for those the checker still holds."""
    lost: dict[str, list[str]] = {"triage": [], "verifier": [], "checker": [], "found": []}
    for pid, record in records.items():
        if not tests[pid]["vulnerable"]:
            continue
        where = "found"
        for stage in STAGES:
            if not judge(tests[pid], record["stages"][stage], groups)["tp"]:
                where = stage
                break
        lost[where].append(pid)
    return lost


def rejections(records: dict[str, dict]) -> dict[str, int]:
    """Rejected findings by cause. "invalid" is an answer the pipeline could
    not read, which says nothing about the bug. An unreadable triage answer
    counts once, whatever the findings it held."""
    out = {"triage": 0, "triage invalid": 0, "harness": 0, "verifier refuted": 0, "verifier invalid": 0,
           "checker": 0, "checker invalid": 0}
    for record in records.values():
        if record["stages"].get("invalid") == "triage":
            out["triage invalid"] += 1
        for item in record["stages"]["rejected"]:
            stage = item["stage"]
            if stage == "verifier":
                stage = "verifier invalid" if item["reason"] == NO_ANSWER else "verifier refuted"
            elif stage == "checker" and item["reason"] == NO_ANSWER:
                stage = "checker invalid"
            out[stage] += 1
    return out


def cost(records: dict[str, dict]) -> dict[str, dict]:
    """Model calls, tokens and model seconds by agent. The time of the tool
    containers is in the record's "seconds" only."""
    out: dict[str, dict] = {}
    for record in records.values():
        for call in record["trace"]:
            total = out.setdefault(call["agent"], {"calls": 0, "prompt": 0, "completion": 0, "seconds": 0.0})
            total["calls"] += 1
            total["prompt"] += call.get("prompt_tokens", 0)
            total["completion"] += call.get("completion_tokens", 0)
            total["seconds"] += call.get("seconds", 0.0)
    return out


def summary(records: dict[str, dict], tests: dict[str, dict], groups: dict) -> tuple[dict[str, float], dict[str, bool]]:
    """TP, FP, precision, recall and F1 of one run, and for each program
    whether its verdict is right: bug found, or clean program left alone."""
    tp = fp = vulnerable = 0
    right = {}
    for pid, (hit, false) in counts(records, tests, groups).items():
        tp += hit
        fp += false
        if tests[pid]["vulnerable"]:
            vulnerable += 1
            right[pid] = hit > 0
        else:
            right[pid] = false == 0
    p = precision(tp, fp) or 0.0
    r = tp / vulnerable if vulnerable else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"TP": tp, "FP": fp, "precision": p, "recall": r, "F1": f1}, right


def unstable(rights: list[dict[str, bool]]) -> list[str]:
    """Programs whose verdict is not the same in every run."""
    out = []
    for pid in rights[0]:
        seen = set()
        for right in rights:
            seen.add(right[pid])
        if len(seen) > 1:
            out.append(pid)
    return out


def print_comparison(llm: dict[str, dict], harness: dict[str, dict], tests: dict[str, dict], groups: dict) -> None:
    cluster = {}
    for pid in tests:
        cluster[pid] = tests[pid]["cwe"]
    llm_counts = counts(llm, tests, groups)
    harness_counts = counts(harness, tests, groups)
    print("## Precision gap, harness minus model alone")
    print("| CWEs | programs | gap | 95% interval | excludes 0 |")
    print("|---|---|---|---|---|")
    for name, keep in (("sanitizer-observable", True), ("others", False), ("all", None)):
        first = {}
        second = {}
        for pid in llm_counts:
            if keep is None or castle.is_sanitizer_cwe(cluster[pid]) == keep:
                first[pid] = llm_counts[pid]
                second[pid] = harness_counts[pid]
        result = bootstrap_precision_gap(first, second, cluster) if first else None
        if result is None:
            print(f"| {name} | {len(first)} | n/a | n/a | n/a |")
        else:
            shown = "yes" if result[1] > 0 or result[2] < 0 else "no"
            print(f"| {name} | {len(first)} | {result[0]:+.3f} | {result[1]:+.3f} to {result[2]:+.3f} | {shown} |")

    print("\n## Vulnerable programs by the stage that loses the bug")
    for where, ids in bug_losses(harness, tests, groups).items():
        print(f"- {where}: {len(ids)} {' '.join(ids)}".rstrip())
    print("\n## Rejected findings by cause")
    for cause, number in rejections(harness).items():
        print(f"- {cause}: {number}")

    print("\n## Cost, without the analysers")
    print("| agent | calls | prompt tok | compl tok | model s |")
    print("|---|---|---|---|---|")
    for records in (llm, harness):
        for agent, total in cost(records).items():
            print(f"| {agent} | {total['calls']} | {total['prompt']} | {total['completion']} "
                  f"| {total['seconds']:.0f} |")
    for name, records, found in (("model alone", llm, llm_counts), ("harness", harness, harness_counts)):
        seconds = 0.0
        tokens = 0
        for record in records.values():
            seconds += record["seconds"]
        for total in cost(records).values():
            tokens += total["prompt"] + total["completion"]
        tp = 0
        for hit, _ in found.values():
            tp += hit
        if tp:
            print(f"\n{name}: {seconds / tp:.0f} s and {tokens / tp:.0f} tokens per true positive")


def print_repeats(names: list[str], tests: dict[str, dict], groups: dict) -> None:
    summaries = []
    rights = []
    print("| run | TP | FP | precision | recall | F1 |")
    print("|---|---|---|---|---|---|")
    for name in names:
        condition, label = name.split("/", 1)
        records = load(condition, label, tests)
        out, right = summary(records, tests, groups)
        summaries.append(out)
        rights.append(right)
        print(f"| {name} | {out['TP']} | {out['FP']} | {out['precision']:.2f} | {out['recall']:.2f} "
              f"| {out['F1']:.2f} |")
    print()
    for key in summaries[0]:
        values = []
        for out in summaries:
            values.append(out[key])
        deviation = statistics.stdev(values) if len(values) > 1 else 0.0
        print(f"- {key}: mean {statistics.mean(values):.2f}, standard deviation {deviation:.2f}, "
              f"range {min(values):.2f} to {max(values):.2f}")
    changed = unstable(rights)
    print(f"- verdict not the same in every run: {len(changed)} of {len(rights[0])} programs "
          f"{' '.join(changed)}".rstrip())


def random_filter(base: dict[str, dict], filtered: dict[str, dict], tests: dict[str, dict], groups: dict,
                  draws: int = FILTER_DRAWS, seed: int = 0) -> tuple[int, list[float]]:
    """How many findings of base the filter removed, and the sorted F1 of base
    without that many findings drawn at random. Each draw is judged again:
    a program keeps its tp while one matching finding is left."""
    pool = []
    vulnerable = left = 0
    for pid, record in base.items():
        keys = set()
        for index, finding in enumerate(record["findings"]):
            pool.append((pid, index))
            keys.add((finding["line"], finding["cwe"]))
        for finding in filtered[pid]["findings"]:
            if (finding["line"], finding["cwe"]) not in keys:
                raise SystemExit(f"{pid}: the second run has a finding that the first one lacks")
        left += len(filtered[pid]["findings"])
        vulnerable += tests[pid]["vulnerable"]
    whole = counts(base, tests, groups)
    total_tp = total_fp = 0
    for tp, fp in whole.values():
        total_tp += tp
        total_fp += fp
    removed = len(pool) - left
    rng = random.Random(seed)
    scores = []
    for _ in range(draws):
        gone: dict[str, set[int]] = {}
        for pid, index in rng.sample(pool, removed):
            gone.setdefault(pid, set()).add(index)
        tp, fp = total_tp, total_fp
        for pid, indexes in gone.items():
            rest = []
            for index, finding in enumerate(base[pid]["findings"]):
                if index not in indexes:
                    rest.append(finding)
            result = judge(tests[pid], rest, groups)
            tp += result["tp"] - whole[pid][0]
            fp += result["fp"] - whole[pid][1]
        scores.append(f1(tp, fp, vulnerable) or 0.0)
    scores.sort()
    return removed, scores


def print_random_filter(names: list[str], tests: dict[str, dict], groups: dict) -> None:
    runs = []
    for name in names:
        condition, label = name.split("/", 1)
        runs.append(load(condition, label, tests))
    removed, scores = random_filter(runs[0], runs[1], tests, groups)
    print(f"## {names[1]} against a random filter of {names[0]}")
    for name, records in zip(names, runs, strict=True):
        print(f"- {name}: F1 {summary(records, tests, groups)[0]['F1']:.3f}")
    low = scores[int(0.025 * len(scores))]
    high = scores[min(int(0.975 * len(scores)), len(scores) - 1)]
    reached = 0
    own = summary(runs[1], tests, groups)[0]["F1"]
    for value in scores:
        if value >= own:
            reached += 1
    print(f"- {removed} findings removed at random, {len(scores)} draws: median F1 {statistics.median(scores):.3f}, "
          f"95% of draws from {low:.3f} to {high:.3f}")
    print(f"- draws at least as good as {names[1]}: {reached} of {len(scores)}")


def nested(names: list[str], runs: list[dict[str, dict]]) -> bool:
    """True when one run is the other without its checker. Its findings then
    include those of the other, so one count of McNemar's test is 0 by construction."""
    for own, other in ((0, 1), (1, 0)):
        if names[own].startswith("no-checker/"):
            for record in runs[own].values():
                return names[other] in record["provenance"].get("sources", {})
    return False


def print_pair(names: list[str], tests: dict[str, dict], groups: dict) -> None:
    runs = []
    found = []
    for name in names:
        condition, label = name.split("/", 1)
        records = load(condition, label, tests)
        runs.append(records)
        found.append(counts(records, tests, groups))
    cluster = {}
    vulnerable = {}
    for pid, test in tests.items():
        cluster[pid] = test["cwe"]
        vulnerable[pid] = test["vulnerable"]
    print(f"## {names[1]} minus {names[0]}")
    print("| CWEs | programs | metric | gap | 95% interval | excludes 0 | bug found by the second only "
          "| by the first only | p (bugs found) |")
    print("|---|---|---|---|---|---|---|---|---|")
    for scope, keep in (("all", None), ("sanitizer-observable", True), ("others", False)):
        first = {}
        second = {}
        gained = lost = 0
        for pid in tests:
            if keep is not None and castle.is_sanitizer_cwe(cluster[pid]) != keep:
                continue
            first[pid] = found[0][pid]
            second[pid] = found[1][pid]
            if second[pid][0] > first[pid][0]:
                gained += 1
            elif first[pid][0] > second[pid][0]:
                lost += 1
        if not first:
            continue
        for title, metric in (("precision", lambda tp, fp, _: precision(tp, fp)), ("F1", f1)):
            result = bootstrap_gap(first, second, cluster, vulnerable, metric)
            shown = "n/a | n/a | n/a"
            if result is not None:
                excludes = "yes" if result[1] > 0 or result[2] < 0 else "no"
                shown = f"{result[0]:+.3f} | {result[1]:+.3f} to {result[2]:+.3f} | {excludes}"
            p = "n/a" if nested(names, runs) else f"{score.mcnemar(gained, lost):.3f}"
            print(f"| {scope} | {len(first)} | {title} | {shown} | {gained} | {lost} | {p} |")
    print("\n| run | calls | prompt tok | compl tok | compl tok per program | s | programs with an unreadable answer |")
    print("|---|---|---|---|---|---|---|")
    for name, records in zip(names, runs, strict=True):
        calls = prompt = completion = 0
        seconds = 0.0
        for total in cost(records).values():
            calls += total["calls"]
            prompt += total["prompt"]
            completion += total["completion"]
        unreadable = 0
        for record in records.values():
            seconds += record["seconds"]
            if score.invalid_count([record]):
                unreadable += 1
        print(f"| {name} | {calls} | {prompt} | {completion} | {completion / len(records):.0f} | {seconds:.0f} "
              f"| {unreadable} of {len(records)} |")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--llm")
    parser.add_argument("--harness")
    parser.add_argument("--repeats", nargs="+", metavar="CONDITION/LABEL")
    parser.add_argument("--compare", nargs=2, metavar="CONDITION/LABEL")
    parser.add_argument("--random-filter", nargs=2, metavar="CONDITION/LABEL")
    parser.add_argument("--without", nargs="*", default=[], metavar="ID")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--pilot", action="store_true")
    group.add_argument("--exclude-pilot", action="store_true")
    args = parser.parse_args()
    if not (args.repeats or args.compare or args.random_filter or (args.llm and args.harness)):
        parser.error("give --llm and --harness, --repeats, --compare, or --random-filter")
    castle.require_pinned()
    dataset = castle.load()
    groups = castle.accepted_cwes(dataset)
    pilot = set()
    for test in run.select(dataset["tests"], pilot=True, ids=[]):
        pilot.add(test["id"])
    tests = {}
    for test in dataset["tests"]:
        if test["id"] in args.without:
            continue
        if (args.pilot and test["id"] not in pilot) or (args.exclude_pilot and test["id"] in pilot):
            continue
        tests[test["id"]] = test
    if args.repeats:
        print_repeats(args.repeats, tests, groups)
        return 0
    if args.compare:
        print_pair(args.compare, tests, groups)
        return 0
    if args.random_filter:
        print_random_filter(args.random_filter, tests, groups)
        return 0
    llm = load("llm", args.llm, tests)
    harness = load("harness", args.harness, tests)
    print_comparison(llm, harness, tests, groups)
    return 0


if __name__ == "__main__":
    sys.exit(main())
