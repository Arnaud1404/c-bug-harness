"""Statistics of harness/stats.py, on small hand-computed cases."""

from __future__ import annotations

import json
import sys

import pytest

from harness import castle, stats

GROUPS = {125: {125}, 22: {22}, 0: set()}


def vulnerable(pid: str, cwe: int = 125) -> dict:
    return {"id": pid, "cwe": cwe, "vulnerable": True, "lines": [7]}


def test_bootstrap_gap_keeps_the_pairs_and_draws_whole_cwes():
    # Same counts on both sides: every draw gives a gap of 0, whatever the CWEs drawn.
    same = {"a": (1, 3), "b": (1, 0), "c": (0, 2)}
    assert stats.bootstrap_precision_gap(same, dict(same), {"a": 1, "b": 2, "c": 3}, 500) == (0.0, 0.0, 0.0)
    # One CWE only: there is nothing else to draw, so the interval is the point.
    base = {"a": (1, 1), "b": (1, 1)}
    other = {"a": (1, 0), "b": (1, 0)}
    assert stats.bootstrap_precision_gap(base, other, {"a": 1, "b": 1}, 500) == (0.5, 0.5, 0.5)
    # Two CWEs, one with the whole gap: draws give 0, 1/3 or 1/2, with the extremes at 1/4 each.
    base = {"a": (1, 1), "b": (1, 0)}
    other = {"a": (1, 0), "b": (1, 0)}
    gap, low, high = stats.bootstrap_precision_gap(base, other, {"a": 1, "b": 2}, 2000)
    assert gap == pytest.approx(1 / 3)
    assert (low, high) == (0.0, 0.5)


def test_bootstrap_gap_needs_paired_programs_and_a_defined_precision():
    with pytest.raises(ValueError, match="same programs"):
        stats.bootstrap_precision_gap({"a": (1, 0)}, {"b": (1, 0)}, {"a": 1, "b": 1})
    assert stats.bootstrap_precision_gap({"a": (1, 0)}, {"a": (0, 0)}, {"a": 1}) is None


def test_f1_gap_counts_the_missed_bugs():
    # Same precision, one bug in two missed: F1 goes from 1 to 2/3.
    base = {"a": (1, 0), "b": (1, 0)}
    other = {"a": (1, 0), "b": (0, 0)}
    result = stats.bootstrap_gap(base, other, {"a": 1, "b": 1}, {"a": True, "b": True}, stats.f1, 100)
    assert result == pytest.approx((-1 / 3, -1 / 3, -1 / 3))
    assert stats.f1(0, 0, 0) is None


def test_compare_prints_the_gaps_and_the_cost_of_both_runs(monkeypatch, tmp_path, capsys):
    tests = [vulnerable("125-1"), vulnerable("22-1", 22)]
    call = {"agent": "solo", "prompt_tokens": 100, "completion_tokens": 30, "seconds": 2.0}
    for name, hits in (("solo/x", ["125-1"]), ("harness/x", ["125-1", "22-1"])):
        folder = tmp_path / name
        folder.mkdir(parents=True)
        for test in tests:
            findings = [{"line": 7, "cwe": 0}] if test["id"] in hits else []
            (folder / f"{test['id']}.json").write_text(
                json.dumps({"findings": findings, "trace": [call], "seconds": 3.0}), encoding="utf-8")
    monkeypatch.setattr(castle, "require_pinned", lambda: None)
    empty = {"children": [], "parents": []}
    monkeypatch.setattr(castle, "load", lambda: {"tests": tests, "cwes": {"125": empty, "22": empty}})
    monkeypatch.setattr(stats, "RUNS", tmp_path)
    monkeypatch.setattr(sys, "argv", ["stats", "--compare", "solo/x", "harness/x"])
    assert stats.main() == 0
    out = capsys.readouterr().out
    assert "## harness/x minus solo/x" in out
    assert "| all | 2 | precision | +0.000 | +0.000 to +0.000 | no | 1 | 0 | 1.000 |" in out
    assert "| all | 2 | F1 | +0.333 | +0.000 to +1.000 | no | 1 | 0 | 1.000 |" in out
    assert "| solo/x | 2 | 200 | 60 | 30 | 6 | 0 of 2 |" in out


def test_bug_losses_names_the_first_stage_without_the_bug():
    hit = [{"line": 7, "cwe": 125}]
    miss = [{"line": 3, "cwe": 22}]
    tests = {}
    for pid in ("t", "v", "c", "f"):
        tests[pid] = vulnerable(pid)
    tests["clean"] = {"id": "clean", "cwe": 125, "vulnerable": False, "lines": []}
    records = {
        "t": {"stages": {"triage": miss, "verifier": miss, "checker": []}},
        "v": {"stages": {"triage": hit, "verifier": [], "checker": []}},
        "c": {"stages": {"triage": hit, "verifier": hit, "checker": []}},
        "f": {"stages": {"triage": hit, "verifier": hit, "checker": hit}},
        "clean": {"stages": {"triage": hit, "verifier": hit, "checker": hit}},
    }
    assert stats.bug_losses(records, tests, GROUPS) == {
        "triage": ["t"], "verifier": ["v"], "checker": ["c"], "found": ["f"]}


def test_rejections_separate_refuted_from_unreadable_answers():
    rejected = [
        {"stage": "triage", "reason": "style"},
        {"stage": "harness", "reason": "no such line in the program"},
        {"stage": "verifier", "reason": "no valid answer"},
        {"stage": "verifier", "reason": "the index is checked"},
        {"stage": "checker", "reason": "no valid answer"},
        {"stage": "checker", "reason": "wrong CWE"},
        {"stage": "checker", "reason": "wrong line"},
    ]
    records = {"p": {"stages": {"rejected": rejected}}, "q": {"stages": {"rejected": [], "invalid": "triage"}}}
    assert stats.rejections(records) == {
        "triage": 1, "triage invalid": 1, "harness": 1, "verifier refuted": 1, "verifier invalid": 1,
        "checker": 2, "checker invalid": 1}


def test_repeats_report_the_spread_and_the_programs_that_change(monkeypatch, tmp_path, capsys):
    tests = [vulnerable("125-1"), vulnerable("125-2"),
             {"id": "125-7", "cwe": 125, "vulnerable": False, "lines": []}]
    found = {"line": 7, "cwe": 125, "severity": ""}
    wrong = {"line": 2, "cwe": 22, "severity": ""}
    runs = {"r1": {"125-1": [found], "125-2": [found], "125-7": []},
            "r2": {"125-1": [found], "125-2": [], "125-7": [wrong]}}
    for label, programs in runs.items():
        folder = tmp_path / "llm" / label
        folder.mkdir(parents=True)
        for pid, findings in programs.items():
            (folder / f"{pid}.json").write_text(json.dumps({"findings": findings}), encoding="utf-8")
    monkeypatch.setattr(castle, "require_pinned", lambda: None)
    monkeypatch.setattr(castle, "load", lambda: {"tests": tests, "cwes": {"125": {"children": [], "parents": []}}})
    monkeypatch.setattr(stats, "RUNS", tmp_path)
    monkeypatch.setattr(sys, "argv", ["stats", "--repeats", "llm/r1", "llm/r2"])
    assert stats.main() == 0
    out = capsys.readouterr().out
    assert "| llm/r1 | 2 | 0 | 1.00 | 1.00 | 1.00 |" in out
    assert "| llm/r2 | 1 | 1 | 0.50 | 0.50 | 0.50 |" in out
    assert "- F1: mean 0.75, standard deviation 0.35, range 0.50 to 1.00" in out
    assert "2 of 3 programs 125-2 125-7" in out
    last = tmp_path / "llm" / "r2" / "125-7.json"
    for provenance, message in (({"castle_commit": "c7391c9"}, "another CASTLE commit"),
                                ({"dataset_dir": "runs/mutated"}, "dataset_dir"),
                                ({"git_commit": "b"}, "records of different runs")):
        last.write_text(json.dumps({"findings": [], "provenance": provenance}), encoding="utf-8")
        with pytest.raises(SystemExit, match=message):
            stats.main()
    last.unlink()
    with pytest.raises(SystemExit, match="2 records for 3 programs"):
        stats.main()
