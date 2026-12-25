"""Scores every run under runs/ and prints Markdown tables.

Prints All CWEs, plus Sanitizer-observable and Non-sanitizer CWE tables when
populated. One row per analyser (with Infer split by checker), per condition
and model, and per harness stage. Precision and recall carry 95% Wilson
intervals, line-rec counts a finding on a vulnerable line and strict-rec one
on a vulnerable line with a related CWE (CASTLE accepts either). FPR reports
false-positive rate on clean programs, prompt and completion tokens are
listed separately, and invalid responses are counted.
For each model, McNemar's exact test compares "llm" with the harness on the
paired vulnerable programs in each table.

  python -m harness.score [--exclude-pilot]
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Callable

from harness import castle, run
from harness.analyze import RUNS
from harness.normalize import SCORED_TOOLS

TABLE_HEADER = (
    "| run | programs | TP | FN | FP | TN | precision (95% CI) | recall (95% CI) | line-rec | strict-rec | F1 | FPR "
    "| CASTLE score | invalid | prompt tok | compl tok | s |"
)
TABLE_SEP = "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"
LEGACY_DATASET = "data/castle"


def wilson(k: int, n: int, z: float = 1.96) -> str:
    if not n:
        return "n/a"
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{100 * max(0.0, centre - half):.0f}-{100 * min(1.0, centre + half):.0f}%"


def mcnemar(b: int, c: int) -> float:
    """Exact two-sided p-value on the b and c discordant pairs."""
    n = b + c
    if not n:
        return 1.0
    tail = 0
    for k in range(min(b, c) + 1):
        tail += math.comb(n, k)
    return min(1.0, 2 * tail / 2 ** n)


def unreadable(answer: str) -> bool:
    """castle.parse_llm_report reads no JSON list as no finding; for the model it is an invalid answer."""
    match = castle.JSON_BLOCK.search(answer)
    try:
        return match is None or not isinstance(json.loads(match.group("json")), list)
    except (ValueError, RecursionError):
        return True


def invalid_count(records: list[dict]) -> int:
    total = 0
    for record in records:
        stages = record.get("stages")
        if isinstance(stages, dict):
            if "invalid_calls" in stages:
                total += stages["invalid_calls"]
            elif "invalid" in stages:
                total += 1
            continue
        if "answers" in record:
            # A vote counts the unreadable answers of its passes.
            for answer in record["answers"]:
                if unreadable(answer):
                    total += 1
            continue
        if "answer" not in record:
            for call in record.get("trace", []):
                if call.get("error"):
                    total += 1
            continue
        if unreadable(record["answer"]):
            total += 1
    return total


def row(name: str, tests: list[dict], findings: list[list[dict]], groups: dict, records: list[dict]) -> tuple:
    results = []
    line_hits = 0
    strict_hits = 0
    for test, found in zip(tests, findings, strict=True):
        results.append(castle.judge(test, found, groups))
        if castle.line_hit(test, found):
            line_hits += 1
        if castle.strict_hit(test, found, groups):
            strict_hits += 1
    s = castle.score(tests, results)
    precision = s["tp"] / (s["tp"] + s["fp"]) if s["tp"] + s["fp"] else 0.0
    vuln_n = s["tp"] + s["fn"]
    recall = s["tp"] / vuln_n if vuln_n else 0.0
    line_rec = f"{line_hits / vuln_n:.2f}" if vuln_n else "n/a"
    strict_rec = f"{strict_hits / vuln_n:.2f}" if vuln_n else "n/a"
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    clean_n = 0
    for test in tests:
        if not test["vulnerable"]:
            clean_n += 1
    fpr = f"{(clean_n - s['tn']) / clean_n:.2f}" if clean_n else "n/a"
    prompt_tokens = 0
    completion_tokens = 0
    seconds = 0.0
    for record in records:
        seconds += record.get("seconds", 0)
        for call in record.get("trace", []):
            prompt_tokens += call.get("prompt_tokens", 0)
            completion_tokens += call.get("completion_tokens", 0)
    invalids = invalid_count(records)
    line = (
        f"| {name} | {len(tests)} | {s['tp']} | {s['fn']} | {s['fp']} | {s['tn']} | "
        f"{precision:.2f} ({wilson(s['tp'], s['tp'] + s['fp'])}) | "
        f"{recall:.2f} ({wilson(s['tp'], vuln_n)}) | {line_rec} | {strict_rec} | {f1:.2f} | {fpr} | {s['score']} | "
        f"{invalids} | {prompt_tokens} | {completion_tokens} | {seconds:.0f} |"
    )
    return line, results


def stage_records(records: list[dict], stage: str) -> list[dict]:
    """Time and tokens spent up to the end of a stage. Only the verifier runs
    containers, so the time outside model calls is its own. Its count includes
    the attempts the checker asked for."""
    agents = {"triage": ("triage",), "verifier": ("triage", "verifier")}[stage]
    out = []
    for record in records:
        calls = []
        model_seconds = 0.0
        stage_seconds = 0.0
        for call in record.get("trace", []):
            model_seconds += call.get("seconds", 0.0)
            if call.get("agent") in agents:
                calls.append(call)
                stage_seconds += call.get("seconds", 0.0)
        if stage == "verifier":
            stage_seconds += record.get("seconds", 0.0) - model_seconds
        out.append({"trace": calls, "seconds": stage_seconds})
    return out


def tool_records(records: list[dict], tool: str) -> list[dict]:
    """The time of one analyser. Pulse and Starvation share one Infer run."""
    name = "infer" if tool.startswith("infer") else tool
    out = []
    for record in records:
        out.append({"trace": [], "seconds": record.get("tool_seconds", {}).get(name, 0.0)})
    return out


def record_problem(record: dict, expected_dataset: str) -> str:
    """Why a record cannot be scored against the loaded dataset, or ""."""
    prov = record.get("provenance") or {}
    # Runs older than provenance stamping were all on the original CASTLE.
    if (prov.get("dataset_dir") or LEGACY_DATASET) != expected_dataset:
        return f"dataset_dir != {expected_dataset}"
    if prov.get("castle_commit") and prov["castle_commit"] != castle.PINNED_COMMIT:
        return "another CASTLE commit"
    return ""


def _load_runs(
    by_id: dict[str, dict],
    expected_dataset: str = LEGACY_DATASET,
    exclude_ids: set[str] | None = None,
) -> list[tuple[str, str, list[dict], list[dict]]]:
    loaded = []
    for condition in ("analyzers", "llm", "llm-warnings", "harness", "solo", "vote", "sanitizer-rule",
                      "no-checker", "checker-replay"):
        cond_dir = RUNS / condition
        if not cond_dir.is_dir():
            continue
        for label_dir in sorted(cond_dir.iterdir()):
            if not label_dir.is_dir():
                continue
            records = []
            skip_reason = ""
            stamps: set[str] = set()
            for path in sorted(label_dir.glob("*.json")):
                rec = json.loads(path.read_text(encoding="utf-8"))
                skip_reason = record_problem(rec, expected_dataset)
                if skip_reason:
                    break
                stamps.add(json.dumps(rec.get("provenance"), sort_keys=True))
                if len(stamps) > 1:
                    skip_reason = "records carry different provenance"
                    break
                if exclude_ids and rec["id"] in exclude_ids:
                    continue
                if rec["id"] not in by_id:
                    continue
                records.append(rec)
            if skip_reason:
                print(f"note: skipping {condition}/{label_dir.name} ({skip_reason})", file=sys.stderr)
                continue
            if not records:
                continue
            tests = []
            for r in records:
                tests.append(by_id[r["id"]])
            loaded.append((condition, label_dir.name, records, tests))
    return loaded


def _is_non_sanitizer_cwe(cwe: int) -> bool:
    return not castle.is_sanitizer_cwe(cwe)


def print_section(
    title: str,
    scope: str,
    loaded: list[tuple[str, str, list[dict], list[dict]]],
    groups: dict,
    keep_cwe: Callable[[int], bool] | None,
    *,
    show_liveness: bool = False,
    always_show: bool = False,
    leading_blank: bool = False,
) -> bool:
    filtered = []
    for condition, label, records, tests in loaded:
        sub_records = []
        sub_tests = []
        for r, t in zip(records, tests, strict=True):
            if keep_cwe is None or keep_cwe(t["cwe"]):
                sub_records.append(r)
                sub_tests.append(t)
        if sub_records:
            filtered.append((condition, label, sub_records, sub_tests))
    if not filtered and not always_show:
        return False
    if leading_blank:
        print()
    print(f"## {title}")
    print(TABLE_HEADER)
    print(TABLE_SEP)
    detected: dict[tuple[str, str], dict[str, int]] = {}
    liveness_summary: list[str] = []
    for condition, label, records, tests in filtered:
        views: dict[str, list[list[dict]]] = {"": []}
        if condition == "harness":
            views = {" triage": [], " verifier": [], " checker": []}
        elif condition == "checker-replay":
            views = {" checker": [], " checker-or-retry": []}
        for r in records:
            for view in views:
                stage = view.strip()
                views[view].append(r["stages"].get(stage, []) if stage else r["findings"])
        for view, findings in views.items():
            for found in findings:
                for f in found:
                    f.setdefault("severity", "")
            line, results = row(
                f"{condition}/{label}{view}",
                tests,
                findings,
                groups,
                stage_records(records, view.strip()) if view in (" triage", " verifier") else records,
            )
            print(line)
            if view in ("", " checker"):
                hits = {}
                for test, res in zip(tests, results, strict=True):
                    if test["vulnerable"]:
                        hits[test["id"]] = res["tp"]
                detected[(condition, label)] = hits
        if condition == "analyzers":
            for tool in SCORED_TOOLS:
                findings = []
                for r in records:
                    mine = []
                    for f in r["per_tool"]:
                        if f["tool"] == tool:
                            mine.append(f)
                    findings.append(mine)
                print(row(f"analyser/{tool}", tests, findings, groups, tool_records(records, tool))[0])
            if show_liveness:
                dead_total = 0
                dead_vuln = 0
                dead_clean = 0
                for test, r in zip(tests, records, strict=True):
                    count = 0
                    for f in r["per_tool"]:
                        if f["tool"] == "infer-liveness":
                            count += 1
                    dead_total += count
                    if count:
                        if test["vulnerable"]:
                            dead_vuln += 1
                        else:
                            dead_clean += 1
                liveness_summary.append(
                    f"infer-liveness (DEAD_STORE, separate): {dead_total} findings "
                    f"across {dead_vuln} vulnerable and {dead_clean} clean programs"
                )
    mcnemar_lines = []
    for (cond, label), harness_hits in detected.items():
        if cond != "harness" or ("llm", label) not in detected:
            continue
        llm_hits = detected[("llm", label)]
        paired = 0
        b = 0
        c = 0
        for pid, hit in harness_hits.items():
            if pid in llm_hits:
                paired += 1
                if hit and not llm_hits[pid]:
                    b += 1
                elif llm_hits[pid] and not hit:
                    c += 1
        if paired > 0:
            mcnemar_lines.append(
                f"McNemar {label} ({scope}): n={paired}, harness only {b}, llm only {c}, p = {mcnemar(b, c):.3f}"
            )
    if liveness_summary or mcnemar_lines:
        print()
        for note in liveness_summary:
            print(note)
        for note in mcnemar_lines:
            print(note)
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--exclude-pilot", action="store_true",
                        help="Exclude the 25 --pilot programs to score only the 225 held-out programs.")
    args = parser.parse_args([] if argv is None and __name__ != "__main__" else argv)
    castle.require_pinned()
    dataset = castle.load()
    groups = castle.accepted_cwes(dataset)
    by_id = {}
    for t in dataset["tests"]:
        by_id[t["id"]] = t
    exclude_ids: set[str] | None = None
    if args.exclude_pilot:
        exclude_ids = set()
        for t in run.select(dataset["tests"], pilot=True, ids=[]):
            exclude_ids.add(t["id"])
    expected_dataset = run._dataset_label(castle.CASTLE_DIR)
    loaded = _load_runs(by_id, expected_dataset=expected_dataset, exclude_ids=exclude_ids)
    printed = print_section("All CWEs", "all", loaded, groups, None, show_liveness=True, always_show=True)
    printed = (
        print_section(
            "Sanitizer-observable CWEs",
            "sanitizer",
            loaded,
            groups,
            castle.is_sanitizer_cwe,
            leading_blank=printed,
        )
        or printed
    )
    print_section(
        "Non-sanitizer CWEs",
        "non-sanitizer",
        loaded,
        groups,
        _is_non_sanitizer_cwe,
        leading_blank=printed,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
