"""Runs ESBMC again with a longer limit on the pilot programs it did not finish
in 10 s, with the other flags of analyzers/run.sh. The harness keeps the 10 s
findings: this only tells whether the limit hides bugs from ESBMC.

  python scripts/esbmc_limit.py SECONDS
"""

from __future__ import annotations

import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harness import castle, docker, run, stats  # noqa: E402
from harness.analyze import RUNS, load_findings  # noqa: E402
from harness.normalize import esbmc  # noqa: E402

FLAGS = "--overflow --no-unwinding-assertions --memory-leak-check --multi-property --show-stacktrace"
WORKERS = 2  # as many containers as the analyser run


def timed_out(log: Path) -> bool:
    return "Timed out" in log.read_text(encoding="utf-8", errors="replace")


def check(test: dict, seconds: int, groups: dict) -> tuple[bool, dict, list[dict]]:
    out = RUNS / f"esbmc-{seconds}s" / test["id"]
    out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(RUNS / "raw" / test["id"] / test["name"], out / test["name"])
    log = out / "esbmc.log"
    if not log.exists() or not log.stat().st_size:
        script = f"cd /work && esbmc {FLAGS} --timeout {seconds} {test['name']} > esbmc.log 2>&1"
        docker.run(out, ["sh", "-c", script])
    findings = esbmc(log)
    return timed_out(log), stats.judge(test, findings, groups), findings


def main() -> int:
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print(__doc__, file=sys.stderr)
        return 2
    seconds = int(sys.argv[1])
    castle.require_pinned()
    dataset = castle.load()
    groups = castle.accepted_cwes(dataset)
    unfinished = []
    for test in run.select(dataset["tests"], pilot=True, ids=[]):
        load_findings(test)
        if timed_out(RUNS / "raw" / test["id"] / "out" / "esbmc.log"):
            unfinished.append(test)
    with ThreadPoolExecutor(WORKERS) as pool:
        futures = []
        for test in unfinished:
            futures.append(pool.submit(check, test, seconds, groups))
        for test, future in zip(unfinished, futures, strict=True):
            late, result, findings = future.result()
            kind = "vulnerable" if test["vulnerable"] else "clean"
            print(f"{test['id']} ({kind}): {'timed out' if late else 'finished'}, "
                  f"TP {result['tp']}, FP {result['fp']}, {len(findings)} findings", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
