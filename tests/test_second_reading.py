"""The blind packet and the join of scripts/second_reading.py, on two small programs."""

from __future__ import annotations

import json

import pytest

from harness import castle, stats
from scripts import second_reading

GROUPS = {125: {125}, 22: {22}, 0: set()}
TESTS = {
    "125-3": {"id": "125-3", "cwe": 125, "vulnerable": True, "lines": [2], "description": "over-read",
              "code": "int a[2];\nint b = a[2];"},
    "22-7": {"id": "22-7", "cwe": 22, "vulnerable": False, "lines": [], "description": "checked path",
             "code": "int c;"},
}
MERGED = {
    ("125-3", 1, 787, "seen by A only"): ["A"],
    ("125-3", 1, 787, "same text twice"): ["A", "E"],
    ("22-7", 1, 78, "Confirmed by AddressSanitizer"): ["D"],
}


def finding(line: int, cwe: int, severity: str = "") -> dict:
    return {"line": line, "cwe": cwe, "severity": severity, "message": "m"}


def test_false_positives_follow_the_score():
    findings = [finding(2, 787), finding(1, 125), finding(1, 787), finding(1, 787, "info")]
    for test in TESTS.values():
        mine = second_reading.false_positives(test, findings, GROUPS)
        assert len(mine) == stats.judge(test, findings, GROUPS)["fp"]
    assert second_reading.false_positives(TESTS["125-3"], findings, GROUPS) == [findings[2]]


def test_the_packet_hides_the_program_the_label_and_the_conditions(tmp_path):
    second_reading.write_packet(tmp_path, TESTS, MERGED)
    packet = (tmp_path / "packet.md").read_text(encoding="utf-8")
    for hidden in ("125-3", "22-7", "over-read", "checked path", "vulnerable"):
        assert hidden not in packet
    key = json.loads((tmp_path / "key.json").read_text(encoding="utf-8"))
    assert len(key) == 3
    for item in key:
        assert packet.count(f"> {item} |") == 1


def write(path, rows: list[str]) -> None:
    path.write_text("item\tcategory\treason\n" + "\n".join(rows) + "\n", encoding="utf-8")


def test_the_join_keeps_the_verdicts_and_counts_each_finding(tmp_path):
    verdicts = tmp_path / "verdicts.tsv"
    found = second_reading.items(MERGED)
    rows = []
    for item, value in found.items():
        category = "not a defect" if value[0] == "22-7" else "unlabelled defect"
        rows.append(f'{item}\t{category}\ta "quoted" reason')
    write(verdicts, rows)
    before = second_reading.read_verdicts(verdicts)
    second_reading.join(verdicts, MERGED)
    after = second_reading.read_verdicts(verdicts)
    for item, row in before.items():
        assert after[item]["program"] == found[item][0]
        assert (after[item]["category"], after[item]["reason"]) == (row["category"], row["reason"])
    table = second_reading.tabulate(found, MERGED, after)
    assert table["unlabelled defect"] == {"A": 2, "C": 0, "D": 0, "E": 1}
    assert table["not a defect"] == {"A": 0, "C": 0, "D": 1, "E": 0}

    write(verdicts, rows[1:])
    with pytest.raises(SystemExit, match="without a verdict"):
        second_reading.join(verdicts, MERGED)
    write(verdicts, [rows[0].replace("defect", "bug")])
    with pytest.raises(SystemExit, match="unknown category"):
        second_reading.read_verdicts(verdicts)


def test_the_no_checker_sample_is_blind_and_stops_at_thirty(monkeypatch, tmp_path, capsys):
    tests = []
    for number in range(1, 41):
        tests.append({"id": f"J121-{number}", "cwe": 121, "vulnerable": number % 2 == 0, "lines": [2], "set": "test",
                      "code": "int a;\nint b;"})
    tests.append({**tests[0], "id": "J121-99", "set": "calibration"})
    records = {}
    for test in tests[:-1]:
        records[test["id"]] = {"findings": [{"line": 1, "cwe": 787, "severity": "", "message": "m"}]}
    empty = {"children": [], "parents": []}
    monkeypatch.setattr(castle, "require_pinned", lambda: None)
    monkeypatch.setattr(castle, "load", lambda: {"tests": tests, "cwes": {"121": empty}})
    asked = []

    def load(condition, label, expected):
        asked.append((condition, label, len(expected)))
        return records

    monkeypatch.setattr(stats, "load", load)
    assert second_reading.main(["no-checker-packet", str(tmp_path), "t0"]) == 0
    assert asked == [("no-checker", "t0", 40)]
    assert "40 false positives" in capsys.readouterr().out
    packet = (tmp_path / "packet.md").read_text(encoding="utf-8")
    assert packet.count("\n> P") == 30
    assert "J121" not in packet and "vulnerable" not in packet

    key = json.loads((tmp_path / "key.json").read_text(encoding="utf-8"))
    verdicts = tmp_path / "verdicts.tsv"
    rows = []
    for item in key:
        rows.append(f"{item}\tnot a defect\tr")
    write(verdicts, rows)
    monkeypatch.setattr(second_reading, "NO_CHECKER_VERDICTS", verdicts)
    assert second_reading.main(["no-checker-join", "t0"]) == 0
    assert "- not a defect: 30 of 30" in capsys.readouterr().out
    for row in second_reading.read_verdicts(verdicts).values():
        assert row["program"] == key[row["item"]]["program"]
