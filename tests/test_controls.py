"""Control conditions of harness/controls.py: the vote, the sanitizer rule and
the checker asked again, on hand-written records."""

from __future__ import annotations

import json

import pytest

from harness import controls, pipeline

ASAN = """exit 1
==8==ERROR: AddressSanitizer: heap-use-after-free on address 0x7453b3be0010
    #0 0x61cb7e75c497 in main /work/program.c:20
    #1 0x7833b4d11640  (/usr/lib/x86_64-linux-gnu/libc.so.6+0x2a640)
freed by thread T0 here:
    #0 0x7833b56553df in free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:51
    #1 0x61cb7e75c382 in square /work/program.c:7
"""


def finding(line: int, cwe: int, severity: str = "high", message: str = "") -> dict:
    return {"line": line, "cwe": cwe, "severity": severity, "message": message}


def call(agent: str, turn: int, output: str | None = None, **marks: int) -> dict:
    calls = []
    if output is not None:
        calls.append({"tool": "run_input", "arguments": {"args": [], "stdin": ""}, "output": output})
    return {"agent": agent, "turn": turn, "seconds": 1.0, "calls": calls, **marks}


def bug(line: int, **extra: str) -> dict:
    return {"line": line, "cwe": 416, "tools": [], "reason": "uaf", **extra}


def record(trace: list[dict], triage: list[dict], verifier: list[dict], checker: list[dict],
           rejected: list[dict]) -> dict:
    return {"id": "416-1", "trace": [call("triage", 1), *trace],
            "stages": {"triage": triage, "verifier": verifier, "checker": checker, "rejected": rejected,
                       "invalid_calls": 0}}


def test_vote_keeps_the_lines_of_most_passes_once_each():
    passes = [
        {"findings": [finding(7, 125, message="first"), finding(7, 125), finding(7, 787), finding(9, 22)]},
        {"findings": [finding(7, 787, message="second"), finding(12, 476, "low")]},
        {"findings": [finding(12, 476), finding(9, 89), finding(3, 125)]},
    ]
    # Line 12 has one vote left once the low-severity finding is dropped, as in the CASTLE score.
    assert controls.vote(passes) == [
        {"line": 7, "cwe": 787, "severity": "", "message": "", "votes": 2},
        {"line": 9, "cwe": 22, "severity": "", "message": "", "votes": 2},
    ]
    assert controls.vote([{"findings": []}, {"findings": []}, {"findings": [finding(7, 125)]}]) == []


@pytest.mark.parametrize(("output", "lines"), [
    (ASAN, {7, 20}),
    ("exit 1\nprogram.c:6:9: runtime error: signed integer overflow", {6}),
    ("exit 134\nprogram: program.c:11: main: Assertion `x > 5' failed.", {11}),
    ("exit 0\nreading program.c:20\n#0 program.c:21", set()),
    ("exit 1\n    #0 0x61cb7e75c497 in main /work/myprogram.c:20", set()),
])
def test_reported_lines_reads_reports_only(output, lines):
    assert controls.reported_lines([call("verifier", 1, output)]) == lines


def test_reported_lines_ignores_compiler_output():
    build = {"tool": "build_san", "arguments": {}, "output": "program.c:20:1: runtime error: not a run"}
    assert controls.reported_lines([{"calls": [build]}]) == set()


def test_the_rule_reads_the_first_round_only():
    trace = [
        call("verifier", 1, "exit 0", bug=1, round=1), call("checker", 1, bug=1, round=1),
        call("verifier", 1, ASAN, bug=1, round=2), call("checker", 1, bug=1, round=2),
        call("verifier", 1, ASAN, bug=2, round=1), call("checker", 1, bug=2, round=1),
        call("verifier", 1, ASAN, bug=3, round=1),
    ]
    rejected = [{"stage": "checker", "round": 1, "line": 7, "reason": "no bug"},
                {"stage": "verifier", "round": 1, "line": 8, "reason": pipeline.NO_ANSWER}]
    source = record(trace, [bug(20), bug(7), bug(8)], [], [bug(20)], rejected)
    stages, kept = controls.sanitizer_rule(source)
    # Bug 1 only crashed in the round the checker asked for; bug 2 stays although the checker rejected it.
    assert stages["rule"] == [bug(7)]
    dropped = []
    for item in stages["rejected"]:
        dropped.append((item["stage"], item["line"]))
    assert dropped == [("verifier", 8), ("rule", 20)]
    assert stages["invalid_calls"] == 1
    spent = []
    for one in kept:
        spent.append((one["agent"], one.get("bug"), one.get("round")))
    assert spent == [("triage", None, None), ("verifier", 1, 1), ("verifier", 2, 1), ("verifier", 3, 1)]


def test_no_checker_ignores_what_the_checker_and_the_second_round_say():
    trace = [
        call("verifier", 1, bug=1, round=1), call("checker", 1, bug=1, round=1),
        call("verifier", 1, bug=1, round=2),
        call("verifier", 1, bug=2, round=1), call("checker", 1, bug=2, round=1),
        call("verifier", 1, bug=3, round=1), call("verifier", 1, bug=4, round=1),
    ]
    rejected = [{"stage": "triage", "line": 2, "reason": "safe"},
                {"stage": "verifier", "round": 2, "line": 20, "reason": "refuted when asked again"},
                {"stage": "checker", "round": 1, "line": 7, "reason": "no bug"},
                {"stage": "verifier", "round": 1, "line": 8, "reason": "bounds are checked"},
                {"stage": "verifier", "round": 1, "line": 9, "reason": pipeline.NO_ANSWER}]
    source = record(trace, [bug(20), bug(7), bug(8), bug(9)], [bug(7)], [], rejected)
    stages, kept = controls.no_checker(source)
    assert stages["kept"] == [bug(20), bug(7)]
    dropped = []
    for item in stages["rejected"]:
        dropped.append((item["stage"], item["line"]))
    assert dropped == [("triage", 2), ("verifier", 8), ("verifier", 9)]
    assert stages["invalid_calls"] == 1
    spent = []
    for one in kept:
        spent.append((one["agent"], one.get("bug"), one.get("round")))
    assert spent == [("triage", None, None), ("verifier", 1, 1), ("verifier", 2, 1), ("verifier", 3, 1),
                     ("verifier", 4, 1)]


def test_an_unreadable_triage_answer_gives_the_rule_nothing():
    source = record([], [], [], [], [])
    source["stages"].update({"invalid": "triage", "invalid_calls": 1})
    stages, _ = controls.sanitizer_rule(source)
    assert stages["rule"] == [] and stages["invalid_calls"] == 1


def test_rounds_of_a_record_without_marks():
    trace = [call("verifier", 1), call("verifier", 2), call("checker", 1), call("verifier", 1), call("checker", 1),
             call("verifier", 1), call("checker", 1)]
    rejected = [{"stage": "checker", "round": 2, "line": 5, "reason": "still unclear"}]
    rounds = controls.bug_rounds(record(trace, [bug(5), bug(6)], [], [bug(6)], rejected))
    assert rounds == {(1, 1): trace[:3], (1, 2): trace[3:5], (2, 1): trace[5:]}
    # Three rounds for two accepted bugs: either one may be the bug sent back.
    trace = [call("verifier", 1), call("checker", 1)] * 3
    with pytest.raises(ValueError, match="cannot tell the rounds"):
        controls.bug_rounds(record(trace, [bug(5), bug(6)], [], [bug(5), bug(6)], []))


def test_the_replay_sends_the_task_the_checker_got(monkeypatch, tmp_path):
    answers = {
        "triage": ['{"bugs": [{"line": 3, "cwe": 416, "reason": "uaf"}, {"line": 5, "cwe": 476, "reason": "null"},'
                   ' {"line": 6, "cwe": 0}, {"line": 8, "cwe": 369}], "rejected": []}'],
        "verifier": ['{"verdict": "not_triggered"}', '{"verdict": "confirmed"}', '{"verdict": "refuted"}',
                     '{"verdict": "confirmed"}', '{"verdict": "not_triggered"}'],
        "checker": ['{"decision": "retry", "reason": "use an argument"}', '{"decision": "accept"}',
                    '{"decision": "maybe"}', '{"decision": "accept"}'],
    }
    tasks = []

    def fake_agent(name, task, tools, trace, temperature=None):
        if name == "checker":
            tasks.append(task)
        trace.append(call(name, 1, f"exit 0\nrun {len(trace)}" if name == "verifier" else None))
        return answers[name].pop(0)

    monkeypatch.setattr(pipeline, "run_agent", fake_agent)
    monkeypatch.setattr(controls, "run_agent", fake_agent)
    test = {"name": "t.c", "code": "\n" * 9, "compile": "gcc t.c -o t"}
    trace: list[dict] = []
    # Bug 1 is sent back then accepted, bug 2 is refuted, the answer on bug 3 is unreadable, bug 4 is accepted.
    stages = pipeline.run_program(test, [], tmp_path, trace, write_report=False)
    assert stages["invalid_calls"] == 1
    source = json.loads(json.dumps({"id": "416-1", "trace": trace, "stages": stages}))
    first_run, tasks[:] = list(tasks), []

    answers["checker"] = ['{"decision": "reject", "reason": "checked above"}', '{"decision": "accept"}',
                          '{"decision": "retry", "reason": "no report"}']
    replayed: list[dict] = []
    result = controls.replay_checker(test, source, replayed)
    assert tasks == first_run[1:]  # the last decision of each bug, on the same evidence
    kept = []
    for item in result["checker"]:
        kept.append(item["line"])
    lenient = []
    for item in result["checker-or-retry"]:
        lenient.append(item["line"])
    assert (kept, lenient) == ([6], [6, 8])
    dropped = []
    for item in result["rejected"]:
        dropped.append((item["stage"], item["line"]))
    assert dropped == [("verifier", 5), ("checker", 3), ("checker", 8)]
    assert result["invalid_calls"] == 0
    agents = []
    for one in replayed:
        agents.append(one["agent"])
    # The first decision on bug 1 stays: it caused the second round.
    assert agents == ["triage", "verifier", "checker", "verifier", "verifier", "verifier", "verifier",
                      "checker", "checker", "checker"]
