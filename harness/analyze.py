"""Runs analyzers/run.sh on every CASTLE program, one container each, and
writes runs/raw/<id>/findings.json. A program already done is skipped,
so an interrupted run resumes. Findings computed on another version of the
program are computed again.

  python -m harness.analyze [--only ID ...]
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from harness import castle, docker
from harness.normalize import normalize

RUNS = Path(__file__).resolve().parent.parent / "runs"


def is_current(test: dict) -> bool:
    """True when runs/raw holds findings computed on the code the model reads."""
    out = RUNS / "raw" / test["id"]
    copy = out / test["name"]
    if not (out / "findings.json").exists() or not copy.exists():
        return False
    return copy.read_text(encoding="utf-8") == test["code"]


def load_findings(test: dict) -> list[dict]:
    if not is_current(test):
        raise SystemExit(f"{test['id']}: no analyser findings for this version of the program, "
                         f"run python -m harness.analyze --only {test['id']}")
    return json.loads((RUNS / "raw" / test["id"] / "findings.json").read_text(encoding="utf-8"))


def tool_seconds(test: dict) -> dict[str, float]:
    """Duration of each run of analyzers/run.sh on this program, empty when it
    ran before the script timed its tools."""
    path = RUNS / "raw" / test["id"] / "out" / "milliseconds"
    out = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            name, value = line.split()
            out[name] = int(value) / 1000
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", nargs="*", default=[])
    args = parser.parse_args()
    castle.require_pinned()
    dataset = castle.load()
    failed = 0
    for test in dataset["tests"]:
        if args.only and test["id"] not in args.only:
            continue
        out = RUNS / "raw" / test["id"]
        if is_current(test):
            continue
        # In a folder of its own: no older report reaches normalize(), and the
        # findings already there stay until the new ones are complete.
        part = RUNS / "raw" / f"{test['id']}.part"
        shutil.rmtree(part, ignore_errors=True)
        part.mkdir(parents=True)
        # The dataset's "code" field, not its .c file: they differ on 617-10 in v1.3.
        (part / test["name"]).write_text(test["code"], encoding="utf-8", newline="\n")
        code = docker.run(part, ["./analyzers/run.sh", "/work/" + test["name"], "/work/out", test["compile"]])
        # run.sh exits 2 when a tool timed out or crashed; the others still count.
        if code not in (0, 2):
            print(f"{test['id']}: run.sh exited {code}", file=sys.stderr)
            failed += 1
            continue
        findings = normalize(part / "out")
        (part / "findings.json").write_text(json.dumps(findings, indent=1), encoding="utf-8")
        shutil.rmtree(out, ignore_errors=True)
        part.rename(out)
        print(f"{test['id']}: {len(findings)} findings, status {code}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
