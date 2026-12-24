"""The blind packet and the join of scripts/second_reading.py, on two small programs."""

from __future__ import annotations

import json

import pytest

from harness import stats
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


def test_the_packet_hides_the_program_the_label_and_the_conditions(monkeypatch, tmp_path):
    monkeypatch.setattr(second_reading, "collect", lambda: (TESTS, MERGED))
    second_reading.write_packet(tmp_path)
    packet = (tmp_path / "packet.md").read_text(encoding="utf-8")
    for hidden in ("125-3", "22-7", "over-read", "checked path", "vulnerable"):
        assert hidden not in packet
    key = json.loads((tmp_path / "key.json").read_text(encoding="utf-8"))
    assert len(key) == 3
    for item in key:
        assert packet.count(f"> {item} |") == 1


def write(path, rows: list[str]) -> None:
    path.write_text("item\tcategory\treason\n" + "\n".join(rows) + "\n", encoding="utf-8")


def test_the_join_keeps_the_verdicts_and_counts_each_finding(monkeypatch, tmp_path):
    verdicts = tmp_path / "verdicts.tsv"
    monkeypatch.setattr(second_reading, "VERDICTS", verdicts)
    monkeypatch.setattr(second_reading, "collect", lambda: (TESTS, MERGED))
    found = second_reading.items(MERGED)
    rows = []
    for item, value in found.items():
        category = "not a defect" if value[0] == "22-7" else "unlabelled defect"
        rows.append(f'{item}\t{category}\ta "quoted" reason')
    write(verdicts, rows)
    before = second_reading.read_verdicts()
    second_reading.join()
    after = second_reading.read_verdicts()
    for item, row in before.items():
        assert after[item]["program"] == found[item][0]
        assert (after[item]["category"], after[item]["reason"]) == (row["category"], row["reason"])
    table = second_reading.tabulate(found, MERGED, after)
    assert table["unlabelled defect"] == {"A": 2, "C": 0, "D": 0, "E": 1}
    assert table["not a defect"] == {"A": 0, "C": 0, "D": 1, "E": 0}

    write(verdicts, rows[1:])
    with pytest.raises(SystemExit, match="without a verdict"):
        second_reading.join()
    write(verdicts, [rows[0].replace("defect", "bug")])
    with pytest.raises(SystemExit, match="unknown category"):
        second_reading.read_verdicts()
