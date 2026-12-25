"""The scoring of docs/no-checker-plan.md from raw records to the printed gaps, on a
small set in the Juliet format, with a server failure in C and in one pass of E."""

from __future__ import annotations

import json
import sys

import pytest

from harness import castle, controls, pipeline, run, stats
from scripts import record_failure

STAMP = {"git_commit": "c", "git_dirty": False, "castle_commit": "", "dataset_dir": "data/juliet",
         "prompts_sha256": "p", "reasoning_budget": 1024}
ERROR = "HTTP 500: {\"error\":\"parse error\"}"
C = "harness/t0"
N = "no-checker/t0"
E = "vote/v"
PASSES = ["llm-warnings/v1", "llm-warnings/v2", "llm-warnings/v3"]


def program(pid: str, cwe: int, vulnerable: bool, dataset: str = "test") -> dict:
    return {"id": pid, "cwe": cwe, "vulnerable": vulnerable, "lines": [2] if vulnerable else [], "set": dataset,
            "code": "int a;\nint b;\nint c;"}


TESTS = [program("J121-1", 121, True), program("J121-2", 121, False), program("J190-1", 190, True),
         program("J190-2", 190, True), program("J121-9", 121, True, "calibration")]


def bug(line: int, cwe: int) -> dict:
    return {"line": line, "cwe": cwe, "tools": [], "reason": "r"}


def harness_record(pid: str, accepted: list[dict], rejected: list[dict]) -> dict:
    """The verifier confirms every bug of triage, and the checker keeps the accepted ones."""
    trace = [{"agent": "triage", "turn": 1, "seconds": 1.0, "prompt_tokens": 1, "completion_tokens": 1, "calls": []}]
    dropped = []
    for index, one in enumerate(accepted + rejected, start=1):
        for agent in ("verifier", "checker"):
            trace.append({"agent": agent, "turn": 1, "seconds": 1.0, "prompt_tokens": 1, "completion_tokens": 1,
                          "calls": [], "bug": index, "round": 1})
        if one in rejected:
            dropped.append({"stage": "checker", "round": 1, **one})
    stages = {"triage": accepted + rejected, "verifier": accepted + rejected, "checker": accepted,
              "rejected": dropped, "invalid_calls": 0}
    findings = []
    for one in accepted:
        findings.append({"line": one["line"], "cwe": one["cwe"], "severity": "", "message": "r"})
    return {"id": pid, "model": "m", "temperature": 0.0, "provenance": STAMP, "trace": trace, "stages": stages,
            "findings": findings, "seconds": 9.0}


def pass_record(pid: str, line: int) -> dict:
    found = [{"line": line, "cwe": 0, "severity": "high", "message": "m"}] if line else []
    return {"id": pid, "model": "m", "temperature": None, "provenance": STAMP, "trace": [], "findings": found,
            "answer": "```json\n[]\n```", "seconds": 1.0}


@pytest.fixture
def runs(monkeypatch, tmp_path):
    monkeypatch.setattr(castle, "require_pinned", lambda: None)
    empty = {"children": [], "parents": []}
    monkeypatch.setattr(castle, "load", lambda: {"prompt": "", "tests": TESTS, "cwes": {"121": empty, "190": empty}})
    monkeypatch.setattr(run, "RUNS", tmp_path)
    monkeypatch.setattr(stats, "RUNS", tmp_path)
    monkeypatch.setattr(run, "build_provenance", lambda dataset, condition: dict(STAMP))
    monkeypatch.setattr(run, "_dataset_label", lambda path: "data/juliet")
    records = {C: [harness_record("J121-1", [bug(2, 121)], []), harness_record("J121-2", [], [bug(1, 121)]),
                   harness_record("J190-1", [], [bug(2, 190), bug(3, 121)])]}
    for name in PASSES:
        records[name] = [pass_record("J121-1", 2), pass_record("J121-2", 0), pass_record("J190-1", 0),
                         pass_record("J190-2", 2)]
    records[PASSES[0]].pop()
    for name, saved in records.items():
        (tmp_path / name).mkdir(parents=True)
        for record in saved:
            (tmp_path / name / f"{record['id']}.json").write_text(json.dumps(record), encoding="utf-8")
    return tmp_path


def log_of(tmp_path, sections: dict[str, list[str]]):
    lines = []
    for name, errors in sections.items():
        lines.append(f"01:02:03 {name}")
        for error in errors:
            lines.append(f"J190-2: not written, {error}")
    path = tmp_path / "log.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def call(monkeypatch, module, *argv: str) -> int:
    monkeypatch.setattr(sys, "argv", ["x", *argv])
    return module.main()


def test_the_chain_scores_a_server_failure_as_no_finding(monkeypatch, runs, capsys):
    with pytest.raises(SystemExit, match="no record for J190-2"):
        call(monkeypatch, run, "no-checker", "--label", "t0", "--from", C, "--exclude-pilot")
    log = log_of(runs, {C: [ERROR] * 3, PASSES[0]: [ERROR] * 3})
    for name in (C, PASSES[0]):
        assert record_failure.main([log, str(runs / name), "J190-2"]) == 0
    assert call(monkeypatch, run, "no-checker", "--label", "t0", "--from", C, "--exclude-pilot") == 0
    assert call(monkeypatch, run, "vote", "--label", "v", "--from", *PASSES, "--exclude-pilot") == 0
    capsys.readouterr()

    assert call(monkeypatch, stats, "--compare", C, N, "--exclude-pilot") == 0
    out = capsys.readouterr().out
    # C: 1 TP, 0 FP. N: 2 TP, 2 FP. 3 vulnerable programs, so F1 goes from 2/4 to 4/7.
    assert "| all | 4 | F1 | +0.071 |" in out
    assert "| 1 | 0 | n/a |" in out
    assert out.count("| 1 of 4 |") == 2

    assert call(monkeypatch, stats, "--compare", E, N, "--exclude-pilot") == 0
    out = capsys.readouterr().out
    # E finds J121-1 and J190-2, the second with 2 passes out of 3: F1 is 4/5.
    assert "| all | 4 | F1 | -0.229 |" in out
    assert "| 1 | 1 | 1.000 |" in out

    assert call(monkeypatch, stats, "--random-filter", N, C, "--exclude-pilot") == 0
    out = capsys.readouterr().out
    assert "- 3 findings removed at random, 1000 draws" in out


def test_the_failure_rule_needs_the_same_error_three_times_in_one_run(runs):
    other = "HTTP 503: loading"
    for sections in ({C: [ERROR, ERROR, other]}, {C: [ERROR, ERROR], PASSES[0]: [ERROR]},
                     {C: ["HTTP 400: too long"] * 3}):
        with pytest.raises(SystemExit, match="did not get the same HTTP 5xx"):
            record_failure.main([log_of(runs, sections), str(runs / C), "J190-2"])
    assert not (runs / C / "J190-2.json").exists()
    # A stopped run starts its section again: the errors add up.
    log = log_of(runs, {C: [ERROR, ERROR]})
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(f"02:00:00 {C}\nJ190-2: not written, {ERROR}\n")
    assert record_failure.main([log, str(runs / C), "J190-2"]) == 0
    with pytest.raises(SystemExit, match="exists"):
        record_failure.main([log, str(runs / C), "J190-2"])


def test_a_recorded_failure_looks_like_an_unreadable_triage_answer(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "run_agent", lambda *args, **kwargs: "")
    test = {**TESTS[0], "name": "x.c", "compile": "gcc x.c -o x"}
    stages = pipeline.run_program(test, [], tmp_path / "w", [], write_report=False)
    settings = {"model": "m", "temperature": 0.0, "provenance": STAMP}
    record = record_failure.unreadable_record("harness", "J121-1", settings, ERROR)
    assert record["stages"] == stages
    assert controls.no_checker(record)[0]["kept"] == []


def test_the_random_filter_judges_what_is_left():
    groups = {121: {121}, 190: {190}, 0: set()}
    tests = {"J121-1": TESTS[0], "J190-1": TESTS[2]}
    hit = {"line": 2, "cwe": 0}
    also = {"line": 3, "cwe": 121}
    base = {"J121-1": {"findings": [hit, also]}, "J190-1": {"findings": []}}
    # Two findings match the same bug, so removing either one keeps the tp: F1 stays at 2/3.
    removed, scores = stats.random_filter(base, {"J121-1": {"findings": [hit]}, "J190-1": {"findings": []}},
                                          tests, groups, draws=20)
    assert removed == 1 and scores == pytest.approx([2 / 3] * 20)
    with pytest.raises(SystemExit, match="lacks"):
        stats.random_filter(base, {"J121-1": {"findings": []}, "J190-1": {"findings": [hit]}}, tests, groups)
