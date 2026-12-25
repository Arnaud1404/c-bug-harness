"""Records a program that the model server cannot answer as an unreadable answer.

  python scripts/record_failure.py LOG RUN_DIR ID

LOG is the output of harness.run, with a line "HH:MM:SS condition/label" where each
run starts. RUN_DIR is runs/<condition>/<label>, possibly of another checkout.

docs/no-checker-plan.md, 25 December 2026: the same HTTP 5xx error 3 times on one
program counts as an unreadable answer. This checks the 3 errors in LOG, then writes
the record that an unreadable answer gives, with the error in "failure". The
other records of the run give its provenance.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from harness import run  # noqa: E402

TIMES = 3
SECTION = re.compile(r"\d\d:\d\d:\d\d ([a-z-]+/\S+)")


def repeated_error(log: str, name: str, program: str) -> str:
    """The HTTP 5xx that this program got TIMES times in the run called name."""
    seen: dict[str, int] = {}
    current = ""
    for line in log.splitlines():
        section = SECTION.fullmatch(line.strip())
        if section:
            current = section.group(1)
            continue
        start = f"{program}: not written, HTTP 5"
        if current == name and line.startswith(start):
            error = line.split("not written, ", 1)[1]
            seen[error] = seen.get(error, 0) + 1
    for error, times in seen.items():
        if times >= TIMES:
            return error
    raise SystemExit(f"{name}: {program} did not get the same HTTP 5xx {TIMES} times, found {list(seen.values())}")


def shared_settings(directory: Path) -> dict:
    """The model, temperature and provenance that every record of the run has."""
    found = {}
    for path in sorted(directory.glob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        settings = {"model": record["model"], "temperature": record["temperature"],
                    "provenance": record["provenance"]}
        found[json.dumps(settings, sort_keys=True)] = settings
    if len(found) != 1:
        raise SystemExit(f"{directory}: {len(found)} different settings in its records, expected 1")
    return next(iter(found.values()))


def unreadable_record(condition: str, program: str, settings: dict, error: str) -> dict:
    record = {"id": program, **settings, "trace": [], "cooling_seconds": 0.0, "seconds": 0.0, "findings": [],
              "failure": {"error": error, "times": TIMES}}
    if condition == "harness":
        record["stages"] = {"triage": [], "verifier": [], "checker": [], "rejected": [], "invalid_calls": 1,
                            "invalid": "triage"}
    elif condition in ("llm", "llm-warnings"):
        record["answer"] = ""
    else:
        raise SystemExit(f"{condition}: only harness, llm and llm-warnings have a rule")
    return record


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    directory = Path(argv[1])
    program = argv[2]
    condition = directory.resolve().parent.name
    out = directory / f"{program}.json"
    if out.exists():
        raise SystemExit(f"{out} exists")
    log = Path(argv[0]).read_text(encoding="utf-8", errors="replace")
    error = repeated_error(log, f"{condition}/{directory.resolve().name}", program)
    run.save_record(out, unreadable_record(condition, program, shared_settings(directory), error))
    print(f"{out}: recorded as an unreadable answer, {error}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
