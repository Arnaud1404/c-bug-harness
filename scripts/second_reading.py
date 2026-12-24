"""Second reading of the held-out false positives, blind to the condition.

  python scripts/second_reading.py packet DIR   packet.md, labels.json and key.json, from a fixed seed
  python scripts/second_reading.py join         adds the finding behind each item to docs/second-reading.tsv
  python scripts/second_reading.py table        prints the categories per condition
  python scripts/second_reading.py agreement    compares with the first reading, item by item

The packet shows each program once, under a neutral id, with its findings. It
leaves out what gives the condition or the label away: program id, CASTLE
label, severity (only A fills it), votes, and the number of merged findings.
"""

from __future__ import annotations

import csv
import json
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from harness import castle, run, stats  # noqa: E402

SEED = 20261224
VERDICTS = ROOT / "docs" / "second-reading.tsv"
CONDITIONS = {
    "A": ("llm", "gemma4-e4b-v4-heldout-t0", 77),
    "C": ("harness", "gemma4-e4b-v4-heldout-t0", 18),
    "D": ("solo", "gemma4-e4b-v4-heldout-t0", 80),
    "E": ("vote", "gemma4-e4b-v4-heldout", 45),
}
# The first reading, from docs/analysis-plan.md: programs whose findings were not
# read as "not a defect". It covered all of C, then 15 of D and 15 of A.
FIRST = {
    "C": {"327-10": "unlabelled defect", "617-7": "unlabelled defect", "770-5": "unlabelled defect",
          "798-9": "unlabelled defect", "674-6": "labelled bug, other line", "787-5": "labelled bug, other line",
          "822-5": "labelled bug, other line", "822-6": "labelled bug, other line"},
    "D": {},
    "A": {"327-8": "unlabelled defect", "476-6": "unlabelled defect", "415-3": "labelled bug, other line",
          "822-6": "labelled bug, other line"},
}
FIRST_SAMPLE = 15
COLUMNS = ("item", "program", "line", "cwe", "found by", "category", "reason")
CATEGORIES = ("unlabelled defect", "labelled bug, other line", "not a defect")
# Wording that only a condition with tools or analyser warnings would use.
HINT = re.compile(r"sanitizer|\basan\b|\bubsan\b|confirmed|analy[sz]er|cppcheck|flawfinder|esbmc|infer\b", re.I)


def false_positives(test: dict, findings: list[dict], groups: dict[int, set[int]]) -> list[dict]:
    """The findings castle.judge counts as fp, one by one."""
    out = []
    for finding in findings:
        result = stats.judge(test, [finding], groups)
        if result["fp"]:
            out.append(finding)
    return out


def findings_of(name: str, tests: dict[str, dict], groups: dict[int, set[int]]) -> list[tuple]:
    """The false positives of one condition, as (program, line, cwe, message), in file order."""
    condition, label, expected = CONDITIONS[name]
    out = []
    for pid, record in stats.load(condition, label, tests).items():
        mine = false_positives(tests[pid], record["findings"], groups)
        if len(mine) != stats.judge(tests[pid], record["findings"], groups)["fp"]:
            raise SystemExit(f"{name} {pid}: the split differs from castle.judge")
        for f in mine:
            out.append((pid, f["line"], f["cwe"], f["message"]))
    if len(out) != expected:
        raise SystemExit(f"{name}: {len(out)} false positives, expected {expected}")
    return out


def collect() -> tuple[dict[str, dict], dict[tuple, list[str]]]:
    """Held-out programs, and (program, line, cwe, message) -> one condition per finding."""
    castle.require_pinned()
    dataset = castle.load()
    groups = castle.accepted_cwes(dataset)
    tests = {}
    for test in run.held_out(dataset["tests"]):
        tests[test["id"]] = test
    merged: dict[tuple, list[str]] = {}
    for name in CONDITIONS:
        for finding in findings_of(name, tests, groups):
            merged.setdefault(finding, []).append(name)
    return tests, merged


def items(merged: dict[tuple, list[str]]) -> dict[str, tuple]:
    """Neutral item id -> (program, line, cwe, message), in packet order."""
    by_program: dict[str, list[tuple]] = {}
    for finding in sorted(merged):
        by_program.setdefault(finding[0], []).append(finding)
    rng = random.Random(SEED)
    programs = sorted(by_program)
    rng.shuffle(programs)
    out = {}
    for number, pid in enumerate(programs, 1):
        rng.shuffle(by_program[pid])
        for rank, finding in enumerate(by_program[pid], 1):
            out[f"P{number:03d}-{rank}"] = finding
    return out


def write_packet(directory: Path) -> None:
    tests, merged = collect()
    found = items(merged)
    text = []
    labels = {}
    key = {}
    hints = 0
    last = ""
    for item, (pid, line, cwe, message) in found.items():
        program = item.split("-")[0]
        if program != last:
            text.append(f"\n## {program}\n")
            for number, source in enumerate(tests[pid]["code"].split("\n"), 1):
                text.append(f"{number:3d} {source}")
            text.append("")
            labels[program] = {"vulnerable": tests[pid]["vulnerable"], "cwe": tests[pid]["cwe"],
                               "lines": tests[pid]["lines"], "description": tests[pid]["description"]}
            last = program
        text.append(f"> {item} | line {line} | CWE-{cwe} | {message}")
        if HINT.search(message):
            hints += 1
        key[item] = {"program": pid, "conditions": merged[(pid, line, cwe, message)]}
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "packet.md").write_text("\n".join(text) + "\n", encoding="utf-8")
    (directory / "labels.json").write_text(json.dumps(labels, indent=1), encoding="utf-8")
    (directory / "key.json").write_text(json.dumps(key, indent=1), encoding="utf-8")
    print(f"{len(found)} items on {len(labels)} programs; {hints} messages hint at tools or warnings")


def read_verdicts() -> dict[str, dict]:
    out = {}
    with open(VERDICTS, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
            if row["category"] not in CATEGORIES:
                raise SystemExit(f"{row['item']}: unknown category {row['category']!r}")
            if row["item"] in out:
                raise SystemExit(f"{row['item']}: two verdicts")
            out[row["item"]] = row
    return out


def join() -> None:
    _, merged = collect()
    found = items(merged)
    verdicts = read_verdicts()
    check_items(found, verdicts)
    with open(VERDICTS, "w", encoding="utf-8", newline="") as f:
        out = csv.writer(f, delimiter="\t", quoting=csv.QUOTE_NONE, quotechar=None, lineterminator="\n")
        out.writerow(COLUMNS)
        for item, finding in found.items():
            pid, line, cwe, _ = finding
            verdict = verdicts[item]
            out.writerow((item, pid, line, cwe, "".join(merged[finding]), verdict["category"], verdict["reason"]))


def check_items(found: dict[str, tuple], verdicts: dict[str, dict]) -> None:
    if set(found) != set(verdicts):
        raise SystemExit(f"items without a verdict, or unknown: {sorted(set(found) ^ set(verdicts))}")


def tabulate(found: dict[str, tuple], merged: dict[tuple, list[str]], verdicts: dict[str, dict]) -> dict:
    """category -> condition -> findings, each merged item counted once per finding."""
    check_items(found, verdicts)
    table: dict[str, dict[str, int]] = {}
    for category in CATEGORIES:
        table[category] = dict.fromkeys(CONDITIONS, 0)
    for item, finding in found.items():
        for name in merged[finding]:
            table[verdicts[item]["category"]][name] += 1
    return table


def first_sample(name: str, findings: list[tuple], rng: random.Random) -> list[tuple]:
    """The findings of the first reading. D is drawn before A, from one generator."""
    return findings if name == "C" else rng.sample(findings, FIRST_SAMPLE)


def print_agreement() -> None:
    tests, merged = collect()
    groups = castle.accepted_cwes(castle.load())
    verdicts = read_verdicts()
    item_of = {}
    for item, finding in items(merged).items():
        item_of[finding] = item
    rng = random.Random(0)
    for name, first in FIRST.items():
        sample = first_sample(name, findings_of(name, tests, groups), rng)
        drawn = set()
        same = 0
        for finding in sample:
            drawn.add(finding[0])
            before = first.get(finding[0], "not a defect")
            now = verdicts[item_of[finding]]["category"]
            if before == now:
                same += 1
            else:
                print(f"- {name} {item_of[finding]} ({finding[0]}): first {before}, second {now}")
        if not set(first) <= drawn:
            raise SystemExit(f"{name}: the draw misses {sorted(set(first) - drawn)}")
        print(f"{name}: {same} of {len(sample)} findings read twice have the same category")


def print_table() -> None:
    _, merged = collect()
    table = tabulate(items(merged), merged, read_verdicts())
    print("| Finding read as | A (77) | C (18) | D (80) | E (45) |\n|---|---|---|---|---|")
    for category, row in table.items():
        print(f"| {category} | {row['A']} | {row['C']} | {row['D']} | {row['E']} |")


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "packet":
        write_packet(Path(argv[1]))
    elif argv == ["join"]:
        join()
    elif argv == ["agreement"]:
        print_agreement()
    elif argv == ["table"]:
        print_table()
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
