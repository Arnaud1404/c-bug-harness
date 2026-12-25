"""CASTLE-C250: loading, the LLM answer parser and the CASTLE score.

Ported from CASTLE-Source at a76fcfb (wrappers/llm/run.py and charts.ipynb,
which fixed the Top-25 bonus check to test per-program tp instead of running
tps). Two departures are marked: parse_llm_report drops malformed dicts, and
judge never scores findings on clean programs (vulnerable: False) as tp
(upstream validate_findings omits the vulnerable guard).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

CASTLE_DIR = Path(os.environ.get("CASTLE_DIR", Path(__file__).resolve().parent.parent / "data" / "castle"))
# CASTLE v1.3, the commit scripts/fetch.sh checks out.
PINNED_COMMIT = "0f1105172d7b7d1daec336f1803f3a2aec7bac5b"
# The set harness.juliet writes, by the checksum of its JSON file.
JULIET_NAME = "Juliet-1.3.1-single"
JULIET_SHA256 = "6299d9a1d44a98daa77cff93a550ebd5a40559a8bdfbf704e93d9ab1162d3d15"

SCORING = {"tp": 5, "tn": 2, "fp": -1, "fn": 0}
TOPLIST_BONUS = 5
# MITRE 2024 Top 25, the list charts.ipynb ranks against.
TOP_25 = [79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77, 287, 269,
          502, 200, 863, 918, 119, 476, 798, 190, 400, 306]
# charts.ipynb keeps only these severities; tools without one report "".
RELEVANT = {"", "none", "warning", "error", "medium", "high", "critical", "portability"}
JSON_BLOCK = re.compile(r"```json(?P<json>[\s\S]*)```")

# 12 of 25 CASTLE-C250 CWEs dynamically observable under ASan/UBSan with
# detect_leaks=0 (memory errors, UB, assertion aborts, stack exhaustion).
# CWE-401 (memory leak) is excluded because detect_leaks=0; the other 12
# non-sanitizer CWEs are logic, injection, crypto, race, or resource issues.
SANITIZER_CWES: frozenset[int] = frozenset({125, 134, 190, 369, 415, 416, 476, 617, 674, 761, 787, 822})
# The others that the Juliet set adds: overflows, wrong frees, and sign errors that end in an oversized copy.
JULIET_SANITIZER_CWES: frozenset[int] = frozenset({121, 122, 124, 126, 127, 191, 194, 195, 590, 680})


def is_sanitizer_cwe(cwe: int) -> bool:
    return cwe in SANITIZER_CWES or cwe in JULIET_SANITIZER_CWES


def require_pinned() -> None:
    """Stops when the dataset clone is on another commit or was edited: versions
    change some programs under the same IDs. The Juliet set is checked by its
    checksum. Another copy without .git (harness.mutate) passes."""
    if not (CASTLE_DIR / ".git").exists():
        path = dataset_path()
        if path.is_file():
            data = path.read_bytes()
            if json.loads(data).get("dataset") == JULIET_NAME and hashlib.sha256(data).hexdigest() != JULIET_SHA256:
                raise SystemExit(f"{path} is not the pinned Juliet set: run python -m harness.juliet")
        return
    done = subprocess.run(["git", "-C", str(CASTLE_DIR), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=False, timeout=10)
    head = done.stdout.strip()
    if head != PINNED_COMMIT:
        raise SystemExit(f"{CASTLE_DIR} is at {head or 'an unknown commit'}, not {PINNED_COMMIT}: "
                         "run scripts/fetch.sh")
    changed = subprocess.run(["git", "-C", str(CASTLE_DIR), "status", "--porcelain", "--untracked-files=no"],
                             capture_output=True, text=True, check=False, timeout=30)
    if changed.returncode or changed.stdout:
        raise SystemExit(f"{CASTLE_DIR} has modified files: restore them with git")


def dataset_path() -> Path:
    return CASTLE_DIR / "datasets" / "CASTLE-C250.json"


def load() -> dict:
    with open(dataset_path(), encoding="utf-8") as f:
        return json.load(f)


def accepted_cwes(dataset: dict) -> dict[int, set[int]]:
    """CWE -> itself, its children and its parents, as charts.ipynb matches them."""
    groups = {0: set()}
    for cwe, entry in dataset["cwes"].items():
        group = {int(cwe)}
        for relative in entry["children"] + entry["parents"]:
            for key in relative:
                group.add(int(key))
        groups[int(cwe)] = group
    return groups


def parse_llm_report(code: str, report: str) -> list[dict]:
    """CASTLE's parse_report. Departure: it returns the input list, so findings
    with missing keys stayed in; this returns only the validated ones."""
    match = JSON_BLOCK.search(report)
    if not match:
        return []
    try:
        findings = json.loads(match.group("json"))
    except (ValueError, RecursionError):  # invalid JSON, a very long number, or deep nesting
        return []
    if not isinstance(findings, list):
        return []
    lines = code.split("\n")
    cleaned = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        types = {"severity": str, "line": int, "cwe": int, "message": str, "line_content": str}
        valid = True
        for key, kind in types.items():
            if not isinstance(f.get(key), kind) or isinstance(f.get(key), bool):
                valid = False
        if not valid:
            continue
        line = min(max(f["line"], 1), len(lines))
        wanted = f["line_content"].strip()
        if lines[line - 1].strip() != wanted:
            # CASTLE moves the finding to the first line holding that content.
            for i, text in enumerate(lines):
                if text.strip() == wanted:
                    line = i + 1
                    break
        cleaned.append({"line": line, "cwe": f["cwe"], "severity": f["severity"], "message": f["message"]})
    return cleaned


def line_hit(test: dict, findings: list[dict]) -> bool:
    """True when at least one relevant finding lands on a vulnerable line."""
    if not test["vulnerable"]:
        return False
    for f in findings:
        if f.get("severity", "").lower() in RELEVANT and f["line"] != 0 and f["line"] in test["lines"]:
            return True
    return False


def strict_hit(test: dict, findings: list[dict], groups: dict[int, set[int]]) -> bool:
    """True when one relevant finding has both a vulnerable line and a related
    CWE. Not a CASTLE metric: judge() accepts either one."""
    if not test["vulnerable"]:
        return False
    for f in findings:
        if (f.get("severity", "").lower() in RELEVANT and f["line"] != 0 and f["line"] in test["lines"]
                and f["cwe"] in groups[test["cwe"]]):
            return True
    return False


def judge(test: dict, findings: list[dict], groups: dict[int, set[int]]) -> dict:
    """charts.ipynb validate_findings: one tp at most per program, every other
    finding is a fp. A finding matches on the line or on a related CWE.
    Departure: clean programs (vulnerable: False) never get a tp; upstream
    omits the vulnerable guard."""
    kept = []
    for f in findings:
        if f.get("severity", "").lower() in RELEVANT:
            kept.append(f)
    if not test["vulnerable"]:
        if not kept:
            return {"tp": 0, "fp": 0, "tn": 1, "fn": 0}
        return {"tp": 0, "fp": len(kept), "tn": 0, "fn": 0}
    matches = 0
    for f in kept:
        line_hit = f["line"] != 0 and f["line"] in test["lines"]
        if line_hit or f["cwe"] in groups[test["cwe"]]:
            matches += 1
    fp = len(kept) - matches
    if matches == 0:
        return {"tp": 0, "fp": fp, "tn": 0, "fn": 1}
    return {"tp": 1, "fp": fp, "tn": 0, "fn": 0}


def score(tests: list[dict], results: list[dict]) -> dict:
    """charts.ipynb castle() at a76fcfb: Top 25 bonus applies only when that
    program's vulnerability was found (result['tp'] > 0)."""
    total = {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    bonus = 0
    for test, result in zip(tests, results, strict=True):
        for key in total:
            total[key] += result[key]
        if test["cwe"] in TOP_25 and result["tp"] > 0:
            bonus += TOPLIST_BONUS - TOP_25.index(test["cwe"]) // TOPLIST_BONUS
    points = bonus
    for key, weight in SCORING.items():
        points += total[key] * weight
    return {"score": points, "bonus": bonus, **total}
