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
    """True when runs/raw holds findings computed on this exact source file."""
    out = RUNS / "raw" / test["id"]
    copy = out / test["name"]
    source = castle.CASTLE_DIR / "datasets" / "CASTLE-C250" / test["name"]
    if not (out / "findings.json").exists() or not copy.exists():
        return False
    return copy.read_bytes() == source.read_bytes()


def load_findings(test: dict) -> list[dict]:
    if not is_current(test):
        raise SystemExit(f"{test['id']}: no analyser findings for this version of the program, "
                         f"run python -m harness.analyze --only {test['id']}")
    return json.loads((RUNS / "raw" / test["id"] / "findings.json").read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", nargs="*", default=[])
    args = parser.parse_args()
    castle.require_pinned()
    dataset = castle.load()
    source = castle.CASTLE_DIR / "datasets" / "CASTLE-C250"
    failed = 0
    for test in dataset["tests"]:
        if args.only and test["id"] not in args.only:
            continue
        out = RUNS / "raw" / test["id"]
        if is_current(test):
            continue
        # No report of an older run may reach normalize().
        shutil.rmtree(out / "out", ignore_errors=True)
        (out / "findings.json").unlink(missing_ok=True)
        out.mkdir(parents=True, exist_ok=True)
        (out / test["name"]).write_bytes((source / test["name"]).read_bytes())
        code = docker.run(out, ["./analyzers/run.sh", "/work/" + test["name"], "/work/out", test["compile"]])
        # run.sh exits 2 when a tool timed out or crashed; the others still count.
        if code not in (0, 2):
            print(f"{test['id']}: run.sh exited {code}", file=sys.stderr)
            failed += 1
            continue
        findings = normalize(out / "out")
        (out / "findings.json").write_text(json.dumps(findings, indent=1), encoding="utf-8")
        print(f"{test['id']}: {len(findings)} findings, status {code}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
