"""Checks that need no GPU, no Docker and no dataset: agent files, report
parsing, CASTLE scoring, the agent loop against a scripted server, and the
verifier/checker rounds of the pipeline."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from harness import analyze, castle, docker, loop, mutate, pipeline, run, score
from harness.normalize import infer as parse_infer
from harness.normalize import normalize
from harness.tools import make_tools

FIXTURES = Path(__file__).parent / "fixtures"
TEN_LINES = "\n" * 9  # triage lines must fall inside the program


def agent_names() -> list[str]:
    names = []
    for path in sorted(loop.AGENTS.glob("*.md")):
        names.append(path.stem)
    return names


def test_the_four_board_agents_and_the_control_exist():
    assert agent_names() == ["checker", "solo", "triage", "verifier", "writer"]


@pytest.mark.parametrize("name", agent_names())
def test_agent_header(name):
    agent = loop.load_agent(name)
    assert agent["name"] == name
    available = make_tools(Path("."), {"name": "x.c", "compile": "gcc x.c -o x"})
    for tool in agent["tools"]:
        assert tool in available


@pytest.mark.parametrize("header", ["name: x\nmax_turn: 6", "name: x\ntools: build_san\nmax_turns: 1",
                                    "name: x\nmax_turns: 0", "name: x\nkeep_reasoning: true"])
def test_load_agent_refuses_a_header_the_loop_would_misread(monkeypatch, tmp_path, header):
    (tmp_path / "x.md").write_text(f"---\n{header}\n---\nprompt", encoding="utf-8")
    monkeypatch.setattr(loop, "AGENTS", tmp_path)
    with pytest.raises(ValueError):
        loop.load_agent("x")


def test_normalize_finds_the_use_after_free_on_line_20():
    found = normalize(FIXTURES / "416-1")
    tools_on_20 = set()
    for f in found:
        if f["line"] == 20:
            tools_on_20.add(f["tool"])
    assert {"gcc-fanalyzer", "infer-pulse", "esbmc"} <= tools_on_20
    for f in found:
        if f["tool"] == "esbmc":
            assert f["cwe"] == 416


def test_infer_splits_checkers_and_excludes_dead_store(tmp_path):
    report = [
        {"bug_type": "USE_AFTER_FREE", "qualifier": "uaf", "line": 10},
        {"bug_type": "DEAD_STORE", "qualifier": "unused", "line": 12},
        {"bug_type": "DEADLOCK", "qualifier": "lock cycle", "line": 15},
    ]
    path = tmp_path / "infer.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    found = parse_infer(path)
    tools = []
    for f in found:
        tools.append((f["tool"], f["severity"]))
    assert tools == [("infer-pulse", ""), ("infer-liveness", "dead_code"), ("infer-starvation", "")]
    # DEAD_STORE must not enter the bug union or triage prompt.
    merged = run.union(found)
    merged_tools = []
    for f in merged:
        merged_tools.append(f["tool"])
    assert merged_tools == ["infer-pulse", "infer-starvation"]
    assert "DEAD_STORE" not in pipeline.tool_findings(found)


def test_cppcheck_keeps_its_severity_for_the_castle_filter():
    found = normalize(FIXTURES / "416-1")
    severities = set()
    for f in found:
        if f["tool"] == "cppcheck":
            severities.add(f["severity"])
    assert severities == {"information", "style"}


def test_llm_report_line_is_moved_to_the_quoted_content():
    code = "int main(void) {\n    int a[2];\n    return a[2];\n}"
    report = ('```json\n[{"severity": "high", "line": 1, "cwe": 125, "message": "oob",'
              ' "line_content": "return a[2];"}, {"line": 2}]\n```')
    assert castle.parse_llm_report(code, report) == [
        {"line": 3, "cwe": 125, "severity": "high", "message": "oob"}]


def test_castle_judge_and_score():
    groups = {125: {125, 119}, 0: set()}
    vulnerable = {"vulnerable": True, "lines": [7], "cwe": 125}
    clean = {"vulnerable": False, "lines": [], "cwe": 125}
    hit = castle.judge(vulnerable, [{"line": 7, "cwe": 0, "severity": ""},
                                    {"line": 9, "cwe": 0, "severity": ""}], groups)
    assert hit == {"tp": 1, "fp": 1, "tn": 0, "fn": 0}
    by_cwe = castle.judge(vulnerable, [{"line": 3, "cwe": 119, "severity": ""}], groups)
    assert by_cwe["tp"] == 1
    style_only = castle.judge(clean, [{"line": 3, "cwe": 0, "severity": "style"}], groups)
    assert style_only == {"tp": 0, "fp": 0, "tn": 1, "fn": 0}
    # Clean program with matching CWE must still be a false positive, never a TP.
    clean_fp = castle.judge(clean, [{"line": 3, "cwe": 125, "severity": "high"}], groups)
    assert clean_fp == {"tp": 0, "fp": 1, "tn": 0, "fn": 0}
    # 5 per tp, -1 per fp, 2 per tn; CWE-125 is 6th in the Top 25: bonus 5 - 5 // 5 = 4.
    # Only the found vulnerable Top-25 program earns the bonus (CASTLE-Source@a76fcfb).
    assert castle.score([vulnerable, clean], [hit, style_only])["score"] == 5 - 1 + 2 + 4


def test_castle_judge_clean_program_never_scores_tp():
    groups = {125: {125, 119}, 0: set()}
    clean = {"vulnerable": False, "lines": [], "cwe": 125}
    assert castle.judge(clean, [], groups) == {"tp": 0, "fp": 0, "tn": 1, "fn": 0}
    assert castle.judge(clean, [{"line": 5, "cwe": 125, "severity": "error"}], groups) == {
        "tp": 0, "fp": 1, "tn": 0, "fn": 0,
    }
    assert castle.judge(clean, [{"line": 5, "cwe": 476, "severity": "warning"}], groups) == {
        "tp": 0, "fp": 1, "tn": 0, "fn": 0,
    }
    multi = [
        {"line": 5, "cwe": 125, "severity": "high"},
        {"line": 6, "cwe": 119, "severity": "medium"},
        {"line": 7, "cwe": 0, "severity": "style"},
    ]
    assert castle.judge(clean, multi, groups) == {"tp": 0, "fp": 2, "tn": 0, "fn": 0}


def test_castle_score_top25_bonus_requires_per_program_tp():
    vuln_found = {"vulnerable": True, "lines": [7], "cwe": 125}
    vuln_missed = {"vulnerable": True, "lines": [9], "cwe": 787}
    clean_top25 = {"vulnerable": False, "lines": [], "cwe": 787}
    res_found = {"tp": 1, "fp": 0, "tn": 0, "fn": 0}
    res_missed = {"tp": 0, "fp": 0, "tn": 0, "fn": 1}
    res_clean = {"tp": 0, "fp": 0, "tn": 1, "fn": 0}
    scored = castle.score([vuln_found, vuln_missed, clean_top25], [res_found, res_missed, res_clean])
    # Only vuln_found (CWE-125, index 5 -> bonus 4) gets the Top-25 bonus; vuln_missed and clean_top25 do not.
    assert scored["bonus"] == 4
    assert scored["score"] == 5 + 2 + 4


def test_castle_sanitizer_cwes_is_12_of_25():
    all_25 = frozenset({
        22, 78, 89, 125, 134, 190, 253, 327, 362, 369, 401, 415, 416,
        476, 522, 617, 628, 674, 761, 770, 787, 798, 822, 835, 843,
    })
    assert len(castle.SANITIZER_CWES) == 12
    assert castle.SANITIZER_CWES.issubset(all_25)
    assert castle.is_sanitizer_cwe(416) is True
    assert castle.is_sanitizer_cwe(401) is False
    assert castle.is_sanitizer_cwe(22) is False


def test_parse_json_handles_multiple_fences_and_trailing_bare_json():
    fenced = '```\nint a[2];\n```\n```json\n{"verdict": "confirmed"}\n```'
    assert loop.parse_json(fenced) == {"verdict": "confirmed"}
    trailing = 'Line 12 overflows the heap.\n{"verdict": "confirmed", "args": ["AAAA"]}'
    assert loop.parse_json(trailing) == {"verdict": "confirmed", "args": ["AAAA"]}
    assert loop.parse_json("no json here") is None


def test_run_input_rejects_non_list_args(tmp_path):
    (tmp_path / "program").write_text("", encoding="utf-8")
    tools = make_tools(tmp_path, {"name": "prog.c", "compile": "gcc prog.c -o prog"})
    assert tools["run_input"][1]("AAAA", "") == "error: args must be a list of strings"


def test_only_model_tool_containers_get_the_memory_and_process_cap(monkeypatch, tmp_path):
    argvs = []

    def fake_run(argv, **kwargs):
        argvs.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    docker.capture(tmp_path, ["true"], timeout=1)
    docker.run(tmp_path, ["true"])
    assert argvs[0][:5] == ["docker", "run", "--rm", "--network", "none"]
    # Without --memory-swap equal to --memory, Docker adds as much again in swap.
    assert argvs[0][argvs[0].index("--memory-swap") + 1] == argvs[0][argvs[0].index("--memory") + 1]
    assert "--pids-limit" in argvs[0]
    assert f"{docker.REPO}:/src:ro" not in argvs[0]
    assert "--memory" not in argvs[1]
    assert f"{docker.REPO}:/src:ro" in argvs[1]


def test_build_and_run_stop_inside_the_container(monkeypatch, tmp_path):
    scripts = []
    monkeypatch.setattr(docker, "capture", lambda workdir, argv, timeout: scripts.append(argv[2]) or (0, ""))
    (tmp_path / "program").write_text("", encoding="utf-8")
    tools = make_tools(tmp_path, {"name": "CASTLE-22-7.c", "compile": "gcc CASTLE-22-7.c -o CASTLE-22-7 -lpthread"})
    tools["build_san"][1]()
    tools["run_input"][1]([], "line1\nline2")
    assert len(scripts) == 2
    assert "timeout -k 2 90 gcc program.c -o program -lpthread " in scripts[0]
    assert "timeout -k 2 10 ./program " in scripts[1]
    for script in scripts:
        assert "CASTLE-22-7" not in script
    assert (tmp_path / "stdin.txt").read_bytes() == b"line1\nline2"


def test_pilot_picks_one_program_per_cwe_with_clean_ones():
    tests = []
    for cwe in (125, 190, 416, 476, 787):
        tests.append({"id": f"{cwe}-1", "cwe": cwe, "vulnerable": True})
        tests.append({"id": f"{cwe}-2", "cwe": cwe, "vulnerable": False})
    one = run.select(tests, pilot=True, ids=[])
    assert len(one) == 5
    vuln_count = 0
    clean_count = 0
    for t in one:
        if t["vulnerable"]:
            vuln_count += 1
        else:
            clean_count += 1
    assert vuln_count == 3 and clean_count == 2


def test_interrupted_write_leaves_no_record(monkeypatch, tmp_path):
    out = tmp_path / "1-1.json"

    def power_cut(_descriptor):
        raise KeyboardInterrupt

    with monkeypatch.context() as patched:
        patched.setattr(run.os, "fsync", power_cut)
        with pytest.raises(KeyboardInterrupt):
            run.save_record(out, {"id": "1-1"})
    assert not out.exists()
    run.save_record(out, {"id": "1-1"})
    assert json.loads(out.read_text(encoding="utf-8")) == {"id": "1-1"}
    assert list(tmp_path.glob("*.json")) == [out]


def test_program_starts_without_the_files_of_an_interrupted_run(tmp_path):
    work = tmp_path / "1-1"
    work.mkdir()
    (work / "left-over.txt").write_text("x", encoding="utf-8")
    assert not run.fresh_dir(work).exists()
    assert run.fresh_dir(work) == work


def test_held_out_is_the_rest_of_the_pilot():
    tests = []
    for cwe in range(1, 6):
        for i in range(10):
            tests.append({"id": f"{cwe}-{i}", "cwe": cwe, "vulnerable": i < 6})
    pilot = run.select(tests, pilot=True, ids=[])
    rest = run.held_out(tests)
    assert len(rest) == 45
    for t in pilot:
        assert t not in rest


def test_a_dataset_that_names_its_sets_is_split_by_them():
    tests = [{"id": "J78-1", "cwe": 78, "vulnerable": True, "set": "test"},
             {"id": "J78-2", "cwe": 78, "vulnerable": True, "set": "calibration"},
             {"id": "J78-3", "cwe": 78, "vulnerable": False, "set": "calibration"}]
    assert run.select(tests, pilot=True, ids=[]) == tests[1:]
    assert run.held_out(tests) == tests[:1]
    assert run.select(tests, pilot=True, ids=["J78-1"]) == tests[:1]


def test_union_prefers_non_zero_cwe_on_same_line():
    merged = run.union([
        {"tool": "flawfinder", "line": 10, "cwe": 0, "severity": "", "message": "a"},
        {"tool": "esbmc", "line": 10, "cwe": 416, "severity": "", "message": "b"},
    ])
    assert len(merged) == 1 and merged[0]["cwe"] == 416


class Scripted(BaseHTTPRequestHandler):
    replies: list[dict] = []
    seen: list[dict] = []
    model_id: str = "scripted-model.gguf"
    props: dict = {}

    def do_GET(self):  # noqa: N802
        body = Scripted.props if self.path.endswith("/props") else {"data": [{"id": Scripted.model_id}]}
        payload = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Scripted.seen.append(body)
        entry = Scripted.replies.pop(0)
        status = entry.get("_status", 200)
        payload = json.dumps(entry).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def reply(content: str = "", calls: list | None = None, finish_reason: str = "stop",
          reasoning: str | None = None) -> dict:
    message: dict = {"role": "assistant", "content": content}
    if calls:
        message["tool_calls"] = calls
    if reasoning is not None:
        message["reasoning_content"] = reasoning
    return {"model": "scripted", "choices": [{"message": message, "finish_reason": finish_reason}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5}}


@pytest.fixture(autouse=True)
def no_gpu(monkeypatch):
    """No test waits for the GPU of the machine it runs on."""
    monkeypatch.setattr(run, "gpu_celsius", lambda: None)


@pytest.fixture
def server(monkeypatch):
    httpd = HTTPServer(("127.0.0.1", 0), Scripted)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(loop, "URL", f"http://127.0.0.1:{httpd.server_port}/v1/chat/completions")
    Scripted.seen = []
    Scripted.props = {"default_generation_settings": {"params": {"reasoning_budget": 1024}}}
    yield Scripted
    httpd.shutdown()


def test_loop_runs_the_requested_tool_and_returns_the_answer(server):
    call = {"id": "c1", "type": "function", "function": {"name": "run_input",
                                                         "arguments": '{"args": ["AAAA"], "stdin": ""}'}}
    server.replies = [reply(calls=[call]), reply('```json\n{"verdict": "confirmed"}\n```', reasoning="checked")]
    ran = []

    def run_input(args, stdin):
        ran.append(args)
        return "exit 1\nERROR: AddressSanitizer: heap-buffer-overflow"

    trace = []
    tools = {"build_san": ({"name": "build_san"}, lambda: "exit 0"), "run_input": ({"name": "run_input"}, run_input)}
    text = loop.run_agent("verifier", "task", tools, trace, temperature=0.0)
    assert loop.parse_json(text) == {"verdict": "confirmed"}
    assert ran == [["AAAA"]]
    assert server.seen[0]["temperature"] == 0.0
    assert server.seen[1]["messages"][-1] == {"role": "tool", "tool_call_id": "c1",
                                              "content": "exit 1\nERROR: AddressSanitizer: heap-buffer-overflow"}
    assert len(trace) == 2 and trace[0]["calls"][0]["tool"] == "run_input"
    assert trace[1]["finish_reason"] == "stop" and trace[1]["reasoning"] == "checked"


def test_loop_handles_http_error_without_crashing(server):
    server.replies = [{"_status": 400, "error": "context length exceeded"}]
    trace = []
    text = loop.run_agent("triage", "task", {}, trace)
    assert text == "" and "HTTP 400" in trace[0]["error"]


def test_loop_refuses_a_tool_the_agent_does_not_have(server):
    call = {"id": "c1", "type": "function", "function": {"name": "build_san", "arguments": "{}"}}
    server.replies = [reply(calls=[call]), reply("{}")]
    trace = []
    # triage has max_turns 1, so the call is ignored and no tool is offered.
    loop.run_agent("triage", "task", {"build_san": ({"name": "build_san"}, lambda: "ran")}, trace)
    assert "tools" not in server.seen[0]


def test_loop_answers_every_bad_tool_call_with_an_error(server):
    def nul_byte(args, stdin):
        raise ValueError("embedded null byte")

    calls = [{"id": "c1", "type": "function"},
             {"id": "c2", "type": "function", "function": {"name": "triage_tool", "arguments": "{}"}},
             {"id": "c3", "type": "function", "function": {"name": "run_input", "arguments": "[1]"}},
             {"id": "c4", "type": "function", "function": {"name": "run_input", "arguments": '{"args": ["\\u0000"],'
                                                                                          ' "stdin": ""}'}}]
    server.replies = [reply(calls=calls), reply('{"verdict": "refuted"}')]
    tools = {"build_san": ({"name": "build_san"}, lambda: "exit 0"),
             "run_input": ({"name": "run_input"}, nul_byte), "triage_tool": ({"name": "triage_tool"}, lambda: "ran")}
    trace = []
    assert loop.run_agent("verifier", "task", tools, trace) == '{"verdict": "refuted"}'
    answers = server.seen[1]["messages"][-4:]
    ids = []
    for message in answers:
        assert message["role"] == "tool" and message["content"].startswith("error:")
        ids.append(message["tool_call_id"])
    assert ids == ["c1", "c2", "c3", "c4"]


def test_loop_runs_at_most_the_per_turn_cap_of_tool_calls(server):
    calls = []
    for i in range(loop.MAX_CALLS_PER_TURN + 2):
        calls.append({"id": f"c{i}", "type": "function",
                      "function": {"name": "run_input", "arguments": json.dumps({"args": [str(i)], "stdin": ""})}})
    server.replies = [reply(calls=calls), reply('{"verdict": "refuted"}')]
    ran = []
    tools = {"build_san": ({"name": "build_san"}, lambda: "exit 0"),
             "run_input": ({"name": "run_input"}, lambda args, stdin: ran.append(args) or "exit 0")}
    loop.run_agent("verifier", "task", tools, [])
    assert len(ran) == loop.MAX_CALLS_PER_TURN
    tool_replies = server.seen[1]["messages"][-len(calls):]
    assert tool_replies[-1]["content"].startswith("error: at most")


def test_loop_does_not_rerun_a_repeated_call(server):
    call = {"id": "c", "type": "function", "function": {"name": "run_input", "arguments": '{"args": [], "stdin": ""}'}}
    same = {"id": "d", "type": "function", "function": {"name": "run_input", "arguments": '{"stdin": "", "args": []}'}}
    server.replies = [reply(calls=[call]), reply(calls=[same]), reply('{"verdict": "not_triggered"}')]
    ran = []
    tools = {"build_san": ({"name": "build_san"}, lambda: "exit 0"),
             "run_input": ({"name": "run_input"}, lambda args, stdin: ran.append(args) or "exit 0")}
    loop.run_agent("verifier", "task", tools, [])
    assert ran == [[]]
    assert server.seen[2]["messages"][-1]["content"].startswith("error: same call")


def test_loop_reruns_a_call_whose_first_try_failed(server):
    run = {"id": "r", "type": "function", "function": {"name": "run_input", "arguments": '{"args": [], "stdin": ""}'}}
    build = {"id": "b", "type": "function", "function": {"name": "build_san", "arguments": "{}"}}
    server.replies = [reply(calls=[run]), reply(calls=[build]), reply(calls=[run]), reply('{"verdict": "confirmed"}')]
    built = []
    tools = {"build_san": ({"name": "build_san"}, lambda: built.append(1) or "exit 0"),
             "run_input": ({"name": "run_input"},
                           lambda args, stdin: "exit 1\nERROR: AddressSanitizer" if built else "error: no build")}
    loop.run_agent("verifier", "task", tools, [])
    assert server.seen[3]["messages"][-1]["content"] == "exit 1\nERROR: AddressSanitizer"


def test_loop_cap_counts_only_calls_that_run(server):
    calls = ["not a call", {"id": "x", "type": "function", "function": {"name": "run_input", "arguments": "{"}}]
    for i in range(loop.MAX_CALLS_PER_TURN):
        calls.append({"id": f"c{i}", "type": "function",
                      "function": {"name": "run_input", "arguments": json.dumps({"args": [str(i)], "stdin": ""})}})
    server.replies = [reply(calls=calls), reply('{"verdict": "refuted"}')]
    ran = []
    tools = {"build_san": ({"name": "build_san"}, lambda: "exit 0"),
             "run_input": ({"name": "run_input"}, lambda args, stdin: ran.append(args) or "exit 0")}
    loop.run_agent("verifier", "task", tools, [])
    assert len(ran) == loop.MAX_CALLS_PER_TURN
    assert server.seen[1]["messages"][-len(calls)]["content"].startswith("error:")


def test_last_turn_offers_no_tools_and_keeps_tool_role_order(server):
    call = {"id": "c", "type": "function", "function": {"name": "build_san", "arguments": "{}"}}
    max_turns = loop.load_agent("verifier")["max_turns"]
    server.replies = [reply(calls=[call])] * (max_turns - 1) + [reply('{"verdict": "refuted"}')]
    tools = {"build_san": ({"name": "build_san"}, lambda: "exit 0"), "run_input": ({"name": "run_input"}, None)}
    loop.run_agent("verifier", "task", tools, [])
    assert "tools" in server.seen[0] and "tools" not in server.seen[-1]
    assert server.seen[-1]["messages"][-1]["role"] == "tool"
    assert "No more tool calls" in server.seen[-1]["messages"][-1]["content"]


def test_pipeline_passes_all_runs_and_inputs_to_checker_and_writer(monkeypatch, tmp_path):
    answers = {
        "triage": ['{"bugs": [{"line": 7, "cwe": 125, "tools": ["cppcheck"], "reason": "i <= 5"}],'
                   ' "rejected": [{"line": 6, "tools": ["flawfinder"], "reason": "literal format"}]}'],
        "verifier": ['{"verdict": "not_triggered", "reason": "no crash"}',
                     '{"verdict": "confirmed", "reason": "global-buffer-overflow"}'],
        "checker": ['{"decision": "retry", "reason": "read past the end needs an argument"}',
                    '{"decision": "accept", "reason": "ASan names line 7"}'],
    }
    tasks = []
    verifier_round = 0

    def fake_agent(name, task, tools, trace, temperature=None):
        nonlocal verifier_round
        tasks.append((name, task))
        calls = []
        if name == "verifier":
            verifier_round += 1
            if verifier_round == 1:
                calls = [{"tool": "build_san", "arguments": {}, "output": "exit 0\n"},
                         {"tool": "run_input", "arguments": {"args": [], "stdin": ""}, "output": "exit 0\nok"}]
            else:
                # Earlier crashing run followed by a clean boundary run: both must reach checker.
                calls = [{"tool": "run_input", "arguments": {"args": ["LONGARG"], "stdin": ""},
                          "output": "exit 1\nERROR: AddressSanitizer: global-buffer-overflow"},
                         {"tool": "run_input", "arguments": {"args": ["a"], "stdin": ""}, "output": "exit 0\nok"}]
        trace.append({"agent": name, "calls": calls, "prompt_tokens": 10, "completion_tokens": 5})
        return answers[name].pop(0)

    monkeypatch.setattr(pipeline, "run_agent", fake_agent)
    test = {"name": "CASTLE-125-1.c", "code": TEN_LINES, "compile": "gcc CASTLE-125-1.c -o CASTLE-125-1"}
    stages = pipeline.run_program(test, [], tmp_path, [], write_report=False)
    checker_lines = []
    for s in stages["checker"]:
        checker_lines.append(s["line"])
    assert checker_lines == [7]
    assert stages["checker"][0]["runs"][0]["args"] == ["LONGARG"]
    assert "args=[]" in tasks[2][1] and "build_san:" in tasks[2][1]
    assert "LONGARG" in tasks[4][1] and "AddressSanitizer" in tasks[4][1]
    assert stages["rejected"] == [{"stage": "triage", "line": 6, "tools": ["flawfinder"], "reason": "literal format"}]
    order = []
    for name, _ in tasks:
        order.append(name)
    assert order == ["triage", "verifier", "checker", "verifier", "checker"]


def test_pipeline_drops_round_2_refuted_from_verifier_stage(monkeypatch, tmp_path):
    answers = {
        "triage": ['{"bugs": [{"line": 3, "cwe": 125}], "rejected": []}'],
        "verifier": ['{"verdict": "not_triggered", "reason": "unsure"}',
                     '{"verdict": "refuted", "reason": "bounds check prevents it"}'],
        "checker": ['{"decision": "retry", "reason": "check line 2"}'],
    }

    def fake_agent(name, task, tools, trace, temperature=None):
        trace.append({"agent": name, "calls": []})
        return answers[name].pop(0)

    monkeypatch.setattr(pipeline, "run_agent", fake_agent)
    stages = pipeline.run_program({"name": "t.c", "code": TEN_LINES, "compile": "gcc t.c -o t"}, [], tmp_path, [],
                                  write_report=False)
    assert stages["verifier"] == [] and stages["checker"] == []
    assert stages["rejected"][0]["stage"] == "verifier" and stages["rejected"][0]["round"] == 2


def test_pipeline_drops_a_bug_still_sent_back_after_the_last_round(monkeypatch, tmp_path):
    def fake_agent(name, task, tools, trace, temperature=None):
        if name == "triage":
            return '{"bugs": [{"line": 3, "cwe": 0}], "rejected": []}'
        if name == "verifier":
            return '{"verdict": "not_triggered"}'
        return '{"decision": "retry", "reason": "still unclear"}'

    monkeypatch.setattr(pipeline, "run_agent", fake_agent)
    test = {"name": "t.c", "code": TEN_LINES, "compile": "gcc t.c -o t"}
    stages = pipeline.run_program(test, [], tmp_path, [], write_report=False)
    assert stages["checker"] == []
    assert stages["rejected"][0]["stage"] == "checker"
    assert stages["rejected"][0]["round"] == pipeline.MAX_ROUNDS


def test_triage_bug_outside_the_program_or_repeated_is_rejected_before_the_verifier(monkeypatch, tmp_path):
    answers = {"triage": ['{"bugs": [{"line": 0, "cwe": 0}, {"line": 2, "cwe": 0}, {"line": 2, "cwe": 125},'
                          ' {"line": 99, "cwe": 0}], "rejected": []}'],
               "verifier": ['{"verdict": "refuted"}']}
    monkeypatch.setattr(pipeline, "run_agent", lambda name, *a, **kw: answers[name].pop(0))
    stages = pipeline.run_program({"name": "t.c", "code": "int x;\nint y;", "compile": "gcc t.c -o t"}, [],
                                  tmp_path, [], write_report=False)
    assert stages["triage"] == [{"line": 2, "cwe": 0, "tools": [], "reason": ""}]
    rejected_lines = []
    for item in stages["rejected"]:
        rejected_lines.append((item["stage"], item["line"]))
    assert rejected_lines == [("harness", 0), ("harness", 2), ("harness", 99), ("verifier", 2)]


def test_an_unknown_checker_decision_is_recorded_as_no_valid_answer(monkeypatch, tmp_path):
    answers = {"triage": '{"bugs": [{"line": 1, "cwe": 125, "reason": "oob"}], "rejected": []}',
               "verifier": '{"verdict": "confirmed"}',
               "checker": '{"decision": "maybe", "reason": "line 1 looks fine"}', "writer": "report"}
    monkeypatch.setattr(pipeline, "run_agent", lambda name, *args, **kwargs: answers[name])
    test = {"name": "CASTLE-125-1.c", "code": TEN_LINES, "compile": "gcc CASTLE-125-1.c -o CASTLE-125-1"}
    stages = pipeline.run_program(test, [], tmp_path, [])
    assert stages["invalid_calls"] == 1
    assert stages["rejected"][0]["reason"] == pipeline.NO_ANSWER


def test_writer_answer_is_written_to_report_md(monkeypatch, tmp_path):
    answers = {"triage": '{"bugs": [], "rejected": []}', "writer": "# t.c\n\nNo bug accepted."}
    monkeypatch.setattr(pipeline, "run_agent", lambda name, *a, **kw: answers[name])
    pipeline.run_program({"name": "t.c", "code": TEN_LINES, "compile": "gcc t.c -o t"}, [], tmp_path, [])
    assert (tmp_path / "REPORT.md").read_text(encoding="utf-8") == answers["writer"]


def test_invalid_triage_answer_counts_as_empty(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "run_agent", lambda *a, **kw: "I think line 4 is bad")
    stages = pipeline.run_program({"name": "t.c", "code": "", "compile": "gcc t.c -o t"}, [], tmp_path, [],
                                  write_report=False)
    assert stages["invalid"] == "triage" and stages["invalid_calls"] == 1 and stages["checker"] == []


def test_llm_answer_without_a_json_list_counts_as_invalid():
    records = [{"answer": "line 4 overflows", "trace": [{}]},
               {"answer": "```json\n{\"line\": 4}\n```", "trace": [{}]},
               {"answer": "", "trace": [{"error": "HTTP 400"}]},
               {"answer": "```json\n[]\n```", "trace": [{}]},
               {"findings": [], "trace": []},
               {"findings": [], "trace": [{"error": "HTTP 500"}]}]
    assert score.invalid_count(records) == 4


def test_score_row_includes_precision_ci_fpr_invalid_and_split_tokens():
    groups = {125: {125}, 0: set()}
    tests = [
        {"vulnerable": True, "lines": [7], "cwe": 125},
        {"vulnerable": False, "lines": [], "cwe": 125},
        {"vulnerable": False, "lines": [], "cwe": 125},
    ]
    findings = [
        [{"line": 7, "cwe": 125, "severity": ""}],
        [{"line": 3, "cwe": 125, "severity": ""}],
        [],
    ]
    records = [{"seconds": 3.0, "stages": {"invalid_calls": 2},
                "trace": [{"prompt_tokens": 120, "completion_tokens": 45}]}]
    line, _ = score.row("harness/demo", tests, findings, groups, records)
    cells = []
    for part in line.strip("|").split("|"):
        cells.append(part.strip())
    # run | n | TP | FN | FP | TN | prec | rec | line-rec | strict-rec | F1 | FPR | score | inv | ptok | ctok | s
    assert cells[0] == "harness/demo"
    assert cells[1:6] == ["3", "1", "0", "1", "1"]
    assert cells[6] == "0.50 (9-91%)"
    assert cells[7] == "1.00 (21-100%)"
    assert cells[8] == "1.00"
    assert cells[9] == "1.00"
    assert cells[10] == "0.67"
    assert cells[11] == "0.50"
    assert cells[12] == "10"  # 5*1 - 1*1 + 2*1 + bonus 4
    assert cells[13:] == ["2", "120", "45", "3"]
    # When there are no clean programs, FPR is n/a.
    no_clean_line, _ = score.row("harness/vuln", [tests[0]], [findings[0]], groups, records)
    assert "| n/a | 9 |" in no_clean_line


def test_time_is_split_by_stage_and_by_analyser():
    records = [{"seconds": 30.0, "tool_seconds": {"esbmc": 10.5, "infer": 2.0}, "trace": [
        {"agent": "triage", "seconds": 10.0, "prompt_tokens": 100, "completion_tokens": 1},
        {"agent": "verifier", "seconds": 8.0, "prompt_tokens": 200, "completion_tokens": 2},
        {"agent": "checker", "seconds": 7.0, "prompt_tokens": 400, "completion_tokens": 4},
    ]}]
    tests = [{"vulnerable": False, "lines": [], "cwe": 125}]
    ends = {}
    for stage in ("triage", "verifier"):
        line, _ = score.row(stage, tests, [[]], {0: set()}, score.stage_records(records, stage))
        ends[stage] = line.split("|")[-4:-1]
    assert ends["triage"] == [" 100 ", " 1 ", " 10 "]
    assert ends["verifier"] == [" 300 ", " 3 ", " 23 "]  # 10 + 8, and 5 s in containers
    assert score.tool_records(records, "esbmc")[0]["seconds"] == 10.5
    assert score.tool_records(records, "infer-pulse")[0]["seconds"] == 2.0
    assert score.tool_records([{}], "esbmc")[0]["seconds"] == 0.0


def test_strict_recall_needs_the_line_and_a_related_cwe():
    groups = {125: {125, 787}, 0: set()}
    tests = [{"vulnerable": True, "lines": [7], "cwe": 125}] * 3
    findings = [
        [{"line": 7, "cwe": 689, "severity": ""}],  # line only: CASTLE tp, not strict
        [{"line": 2, "cwe": 125, "severity": ""}],  # CWE only: CASTLE tp, not strict
        [{"line": 7, "cwe": 787, "severity": ""}],  # line and related CWE
    ]
    line, _ = score.row("llm/demo", tests, findings, groups, [])
    cells = []
    for part in line.strip("|").split("|"):
        cells.append(part.strip())
    assert cells[7].startswith("1.00")
    assert cells[8] == "0.67"
    assert cells[9] == "0.33"


def test_score_main_prints_stratified_tables_fpr_and_mcnemar(monkeypatch, tmp_path, capsys):
    dataset = {
        "cwes": {
            "125": {"children": [], "parents": []},
            "22": {"children": [], "parents": []},
        },
        "tests": [
            {"id": "125-1", "cwe": 125, "vulnerable": True, "lines": [7]},
            {"id": "125-2", "cwe": 125, "vulnerable": False, "lines": []},
            {"id": "22-1", "cwe": 22, "vulnerable": True, "lines": [10]},
            {"id": "22-2", "cwe": 22, "vulnerable": False, "lines": []},
        ],
    }
    llm_dir = tmp_path / "runs" / "llm" / "demo"
    harness_dir = tmp_path / "runs" / "harness" / "demo"
    llm_dir.mkdir(parents=True)
    harness_dir.mkdir(parents=True)
    llm_records = {
        "125-1": {"id": "125-1", "answer": "```json\n[]\n```", "findings": [], "trace": [], "seconds": 1.0},
        "125-2": {"id": "125-2", "answer": "```json\n[]\n```", "findings": [], "trace": [], "seconds": 1.0},
        "22-1": {"id": "22-1", "answer": "```json\n[]\n```",
                 "findings": [{"line": 10, "cwe": 22, "severity": "high"}], "trace": [], "seconds": 1.0},
        "22-2": {"id": "22-2", "answer": "```json\n[]\n```", "findings": [], "trace": [], "seconds": 1.0},
    }
    harness_records = {
        "125-1": {"id": "125-1", "stages": {"triage": [], "verifier": [], "checker": [{"line": 7, "cwe": 125}]},
                  "findings": [{"line": 7, "cwe": 125, "severity": ""}], "trace": [], "seconds": 2.0},
        "125-2": {"id": "125-2", "stages": {"triage": [], "verifier": [], "checker": []},
                  "findings": [], "trace": [], "seconds": 2.0},
        "22-1": {"id": "22-1", "stages": {"triage": [], "verifier": [], "checker": []},
                 "findings": [], "trace": [], "seconds": 2.0},
        "22-2": {"id": "22-2", "stages": {"triage": [], "verifier": [], "checker": [{"line": 4, "cwe": 22}]},
                 "findings": [{"line": 4, "cwe": 22, "severity": ""}], "trace": [], "seconds": 2.0},
    }
    for pid, rec in llm_records.items():
        (llm_dir / f"{pid}.json").write_text(json.dumps(rec), encoding="utf-8")
    for pid, rec in harness_records.items():
        (harness_dir / f"{pid}.json").write_text(json.dumps(rec), encoding="utf-8")
    monkeypatch.setattr(castle, "load", lambda: dataset)
    monkeypatch.setattr(score, "RUNS", tmp_path / "runs")
    assert score.main() == 0
    out = capsys.readouterr().out
    assert "## All CWEs" in out
    assert "## Sanitizer-observable CWEs" in out
    assert "## Non-sanitizer CWEs" in out
    assert "| FPR | CASTLE score |" in out
    assert "McNemar demo (all): n=2, harness only 1, llm only 1" in out
    assert "McNemar demo (sanitizer): n=1, harness only 1, llm only 0" in out
    assert "McNemar demo (non-sanitizer): n=1, harness only 0, llm only 1" in out
    # When only sanitizer CWEs are present, the Non-sanitizer section is omitted.
    (llm_dir / "22-1.json").unlink()
    (llm_dir / "22-2.json").unlink()
    (harness_dir / "22-1.json").unlink()
    (harness_dir / "22-2.json").unlink()
    assert score.main() == 0
    san_only_out = capsys.readouterr().out
    assert "## All CWEs" in san_only_out
    assert "## Sanitizer-observable CWEs" in san_only_out
    assert "## Non-sanitizer CWEs" not in san_only_out


def test_apt_snapshot_applies_to_every_install():
    # `apt-get update --snapshot` alone leaves later installs on the live lists,
    # so the pinned versions break as soon as the archive moves on.
    dockerfile = (Path(__file__).parent.parent / "analyzers" / "Dockerfile").read_text()
    assert "/etc/apt/apt.conf.d/" in dockerfile
    assert 'APT::Snapshot \\"$SNAPSHOT\\";' in dockerfile
    assert '--snapshot "$SNAPSHOT"' not in dockerfile


def test_apt_retries_before_first_fetch():
    # snapshot.ubuntu.com answers 500/503 on single .deb files under load, and
    # apt's default retry count ran out during a 10-minute CI install.
    dockerfile = (Path(__file__).parent.parent / "analyzers" / "Dockerfile").read_text()
    retries = dockerfile.find('Acquire::Retries \\"10\\";')
    assert retries != -1
    assert retries < dockerfile.find("apt-get update")


def test_pipeline_anonymizes_filename_except_for_writer(monkeypatch, tmp_path):
    answers = {
        "triage": ['{"bugs": [{"line": 2, "cwe": 22, "tools": ["esbmc"], "reason": "traversal"}], "rejected": []}'],
        "verifier": ['{"verdict": "confirmed", "reason": "overflow"}'],
        "checker": ['{"decision": "accept", "reason": "ok"}'],
        "writer": ["# CASTLE-22-7.c\n\nAccepted."],
    }
    tasks = []

    def fake_agent(name, task, tools, trace, temperature=None):
        tasks.append((name, task))
        trace.append({"agent": name, "calls": []})
        return answers[name].pop(0)

    monkeypatch.setattr(pipeline, "run_agent", fake_agent)
    test = {"name": "CASTLE-22-7.c", "code": "int main(void) {\n    return 0;\n}",
            "compile": "gcc CASTLE-22-7.c -o CASTLE-22-7 -lm"}
    findings = [{"tool": "esbmc", "line": 2, "cwe": 22, "severity": "",
                 "message": "bad path in CASTLE-22-7.c from CASTLE-22-7"}]
    pipeline.run_program(test, findings, tmp_path, [], write_report=True)
    for name, task in tasks:
        if name != "writer":
            assert "CASTLE-22-7" not in task
            assert "Program program.c:" in task
    assert "bad path in program.c from program" in tasks[0][1]
    assert json.loads(tasks[-1][1])["program"] == "CASTLE-22-7.c"
    prog = tmp_path / "bug-1" / "program.c"
    assert prog.is_file() and not (tmp_path / "bug-1" / "CASTLE-22-7.c").exists()
    assert b"\r\n" not in prog.read_bytes()


def test_anonymize_compile_does_not_corrupt_flags_with_short_stem(monkeypatch, tmp_path):
    scripts = []
    monkeypatch.setattr(docker, "capture", lambda workdir, argv, timeout: scripts.append(argv[2]) or (0, ""))
    tools = make_tools(tmp_path, {"name": "t.c", "compile": "gcc t.c -o t -lpthread"})
    tools["build_san"][1]()
    assert "gcc program.c -o program -lpthread" in scripts[0]


def test_pipeline_strips_untrusted_triage_keys(monkeypatch, tmp_path):
    answers = {
        "triage": [json.dumps({
            "bugs": [{"line": 2, "cwe": 125, "severity": "low", "stage": "fake", "round": 99,
                      "tools": [123, "esbmc"], "reason": None}],
            "rejected": [{"line": 1, "stage": "fake", "extra": "drop", "tools": "not-a-list", "reason": 42}],
        })],
        "verifier": ['{"verdict": "confirmed", "reason": "crash"}'],
        "checker": ['{"decision": "accept", "reason": "ok"}'],
    }
    monkeypatch.setattr(pipeline, "run_agent", lambda name, *a, **kw: answers[name].pop(0))
    test = {"name": "t.c", "code": TEN_LINES, "compile": "gcc t.c -o t"}
    stages = pipeline.run_program(test, [], tmp_path, [], write_report=False)
    assert stages["triage"] == [{"line": 2, "cwe": 125, "tools": [], "reason": ""}]
    assert stages["rejected"] == [{"stage": "triage", "line": 1, "tools": [], "reason": "42"}]
    for stage_name in ("triage", "verifier", "checker"):
        assert "severity" not in stages[stage_name][0]
        assert "stage" not in stages[stage_name][0]


def test_chat_url_strips_trailing_slash():
    assert loop.chat_url("http://127.0.0.1:8080/") == "http://127.0.0.1:8080/v1/chat/completions"
    assert loop.chat_url("http://127.0.0.1:8080///") == "http://127.0.0.1:8080/v1/chat/completions"


def test_parse_json_ignores_array_index_in_surrounding_prose():
    assert loop.parse_json('{"verdict": "confirmed"} because a[0] overflows.') == {"verdict": "confirmed"}
    assert loop.parse_json('{"verdict": "confirmed"} because of a[0]') == {"verdict": "confirmed"}
    assert loop.parse_json('In line 5, a[0] overflows.\n{"verdict": "confirmed"}') == {"verdict": "confirmed"}
    assert loop.parse_json('Here is the list: [{"line": 3}] and a[0]') == [{"line": 3}]


def test_loop_sanitizes_malformed_tool_calls_and_catches_oserror(server):
    def flaky_run(args, stdin):
        if args == ["boom"]:
            raise OSError("docker missing")
        ran.append(args)
        return "exit 0"

    calls = [
        "not a call",
        {"id": None, "type": "function"},
        {"id": "c_args", "type": "function", "function": {"name": "run_input", "arguments": 123}},
        {"id": "c_kw", "type": "function", "function": {"name": "run_input", "arguments": '{"wrong": 1}'}},
        {"id": "c_os", "type": "function", "function": {"name": "run_input",
                                                        "arguments": '{"args": ["boom"], "stdin": ""}'}},
    ]
    for i in range(loop.MAX_CALLS_PER_TURN):
        calls.append({"id": f"ok_{i}", "type": "function",
                      "function": {"name": "run_input", "arguments": json.dumps({"args": [str(i)], "stdin": ""})}})
    server.replies = [reply(calls=calls), reply('{"verdict": "refuted"}')]
    ran = []
    tools = {"build_san": ({"name": "build_san"}, lambda: "exit 0"), "run_input": ({"name": "run_input"}, flaky_run)}
    assert loop.run_agent("verifier", "task", tools, []) == '{"verdict": "refuted"}'
    assert len(ran) == loop.MAX_CALLS_PER_TURN
    sent_messages = server.seen[1]["messages"]
    assistant_msg = sent_messages[2]
    assert assistant_msg["role"] == "assistant"
    for entry in assistant_msg["tool_calls"]:
        assert isinstance(entry, dict)
        assert isinstance(entry["id"], str)
        assert entry["type"] == "function"
        assert isinstance(entry["function"]["name"], str)
        assert isinstance(entry["function"]["arguments"], str)
    tool_replies = sent_messages[3:]
    assert len(tool_replies) == len(calls)
    for msg in tool_replies[:5]:
        assert msg["role"] == "tool" and isinstance(msg["tool_call_id"], str)
        assert msg["content"].startswith("error:")


def test_run_sh_exit_codes_and_timeout_kill():
    script = (Path(__file__).parent.parent / "analyzers" / "run.sh").read_text(encoding="utf-8")
    assert 'timeout -k 2 "$limit"' in script
    assert "failed=2" in script
    assert "exit 2" not in script


def test_analyze_runs_path_and_exit_code_contract(monkeypatch, tmp_path):
    expected_runs = Path(analyze.__file__).resolve().parent.parent / "runs"
    assert expected_runs == analyze.RUNS
    tests = []
    for name in ("a.c", "b.c", "c.c"):
        tests.append({"id": name[:-2], "name": name, "code": "int main(void) { return 0; }\n",
                      "compile": f"gcc {name} -o {name[:-2]}"})
    monkeypatch.setattr(castle, "load", lambda: {"tests": tests})
    monkeypatch.setattr(analyze, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(sys, "argv", ["analyze"])
    codes = [0, 2, 1]

    def fake_docker_run(out, argv):
        (out / "out").mkdir(exist_ok=True)
        (out / "out" / "milliseconds").write_text("cppcheck 120\nesbmc 10034\n", encoding="utf-8")
        return codes.pop(0)

    monkeypatch.setattr(docker, "run", fake_docker_run)
    assert analyze.main() == 1
    assert (tmp_path / "runs" / "raw" / "a" / "findings.json").is_file()
    assert (tmp_path / "runs" / "raw" / "b" / "findings.json").is_file()
    assert analyze.tool_seconds(tests[1]) == {"cppcheck": 0.12, "esbmc": 10.034}
    assert analyze.tool_seconds(tests[2]) == {}
    assert not (tmp_path / "runs" / "raw" / "c" / "findings.json").exists()


def test_a_dataset_off_the_pinned_commit_is_refused(monkeypatch, tmp_path):
    fetch = (run.ROOT / "scripts" / "fetch.sh").read_text(encoding="utf-8")
    assert f"castle_commit={castle.PINNED_COMMIT}\n" in fetch
    monkeypatch.setattr(castle, "CASTLE_DIR", tmp_path)
    castle.require_pinned()  # a mutated copy holds no .git
    git = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.org"]
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "test: another version"], check=True)
    with pytest.raises(SystemExit, match="scripts/fetch.sh"):
        castle.require_pinned()
    head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    monkeypatch.setattr(castle, "PINNED_COMMIT", head)
    castle.require_pinned()
    (tmp_path / "program.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    subprocess.run([*git, "add", "program.c"], check=True, capture_output=True)
    with pytest.raises(SystemExit, match="modified files"):
        castle.require_pinned()


def test_an_edited_juliet_set_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(castle, "CASTLE_DIR", tmp_path)
    castle.dataset_path().parent.mkdir()
    content = json.dumps({"dataset": castle.JULIET_NAME, "tests": []}).encode()
    castle.dataset_path().write_bytes(content)
    with pytest.raises(SystemExit, match="harness.juliet"):
        castle.require_pinned()
    monkeypatch.setattr(castle, "JULIET_SHA256", hashlib.sha256(content).hexdigest())
    castle.require_pinned()


def test_run_llm_works_without_raw_findings_and_queries_served_model(server, monkeypatch, tmp_path):
    code = "int main(void) {\n    int a[2];\n    return a[2];\n}"
    dataset = {
        "prompt": "Find bugs.",
        "tests": [{"id": "125-1", "name": "CASTLE-125-1.c", "cwe": 125, "vulnerable": True,
                   "code": code, "compile": "gcc CASTLE-125-1.c -o CASTLE-125-1"}],
    }
    server.replies = [reply('```json\n[{"severity": "high", "line": 1, "cwe": 125, "message": "oob",'
                            ' "line_content": "return a[2];"}]\n```')]
    monkeypatch.setattr(castle, "load", lambda: dataset)
    monkeypatch.setattr(run, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(sys, "argv", ["run", "llm", "--label", "demo", "--ids", "125-1"])
    assert run.served_model() == "scripted-model.gguf"
    assert run.main() == 0
    saved = json.loads((tmp_path / "runs" / "llm" / "demo" / "125-1.json").read_text(encoding="utf-8"))
    assert saved["model"] == "scripted-model.gguf"
    assert saved["findings"] == [{"line": 3, "cwe": 125, "severity": "high", "message": "oob"}]


def write_raw(monkeypatch, tmp_path: Path, test: dict, findings: list[dict]) -> None:
    """Analyser findings of one program, next to the source they come from."""
    raw = tmp_path / "runs" / "raw" / test["id"]
    raw.mkdir(parents=True)
    (raw / test["name"]).write_text(test["code"], encoding="utf-8")
    (raw / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    monkeypatch.setattr(analyze, "RUNS", tmp_path / "runs")


def test_findings_of_another_program_version_are_refused_then_recomputed(monkeypatch, tmp_path):
    test = {"id": "822-1", "name": "CASTLE-822-1.c", "code": "int main(void) { return 0; }\n",
            "compile": "gcc CASTLE-822-1.c -o CASTLE-822-1"}
    write_raw(monkeypatch, tmp_path, test, [{"tool": "esbmc", "line": 1}])
    assert analyze.load_findings(test) == [{"tool": "esbmc", "line": 1}]
    test["code"] = "\nint main(void) { return 0; }\n"
    with pytest.raises(SystemExit, match="harness.analyze --only 822-1"):
        analyze.load_findings(test)
    raw = tmp_path / "runs" / "raw" / "822-1"
    (raw / "out").mkdir()
    (raw / "out" / "esbmc.log").write_text("old report", encoding="utf-8")
    codes = [1, 0]
    seen = []

    def fake_docker_run(out, argv):
        seen.append(sorted(path.name for path in out.iterdir()))
        (out / "out").mkdir()
        return codes.pop(0)

    monkeypatch.setattr(castle, "load", lambda: {"tests": [test]})
    monkeypatch.setattr(docker, "run", fake_docker_run)
    monkeypatch.setattr(sys, "argv", ["analyze"])
    assert analyze.main() == 1
    assert json.loads((raw / "findings.json").read_text(encoding="utf-8")) != []  # a failed run removes nothing
    assert analyze.main() == 0
    assert seen == [["CASTLE-822-1.c"]] * 2  # the old report is out of reach
    assert analyze.load_findings(test) == []
    assert analyze.main() == 0
    assert codes == []  # current findings are not computed twice


def test_a_server_or_docker_failure_writes_no_record(server, monkeypatch, tmp_path):
    test = {"id": "125-7", "name": "CASTLE-125-7.c", "cwe": 125, "vulnerable": False,
            "code": "int main(void) { return 0; }", "compile": "gcc CASTLE-125-7.c -o CASTLE-125-7"}
    write_raw(monkeypatch, tmp_path, test, [])
    monkeypatch.setattr(castle, "load", lambda: {"prompt": "Find bugs.", "tests": [test]})
    monkeypatch.setattr(run, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(sys, "argv", ["run", "llm", "--label", "demo"])
    saved = tmp_path / "runs" / "llm" / "demo" / "125-7.json"
    server.replies = [{"_status": 500, "error": "slot crashed"}]
    assert run.main() == 1
    assert not saved.exists()
    server.replies = [{"_status": 400, "error": "context length exceeded"}]
    assert run.main() == 0
    assert saved.exists()

    def no_docker(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 125, "", "docker: Error response from daemon: no such image")

    with monkeypatch.context() as patch:
        patch.setattr(docker.subprocess, "run", no_docker)
        with pytest.raises(docker.DockerError, match="no such image"):
            docker.capture(tmp_path, ["true"], timeout=1)

    def fail(*args, **kwargs):
        raise docker.DockerError("docker: gone")

    monkeypatch.setattr(run, "run_program", fail)
    monkeypatch.setattr(run, "build_provenance", lambda dataset, condition: {})
    monkeypatch.setattr(sys, "argv", ["run", "harness", "--label", "demo"])
    assert run.main() == 1
    assert not (tmp_path / "runs" / "harness" / "demo" / "125-7.json").exists()


def fake_gpu(monkeypatch, readings):
    """gpu_celsius gives these readings, and time only moves when run sleeps."""
    clock = [0.0]
    monkeypatch.setattr(run, "gpu_celsius", lambda: readings.pop(0) if len(readings) > 1 else readings[0])
    monkeypatch.setattr(run.time, "monotonic", lambda: clock[0])

    def sleep(seconds):
        clock[0] += seconds

    monkeypatch.setattr(run.time, "sleep", sleep)


def test_cool_down_waits_for_a_hot_gpu_only(monkeypatch):
    fake_gpu(monkeypatch, [run.PAUSE_ABOVE])
    assert run.cool_down() == 0.0
    fake_gpu(monkeypatch, [None])
    assert run.cool_down() == 0.0
    fake_gpu(monkeypatch, [84, 75, run.RESUME_BELOW, run.RESUME_BELOW - 1])
    assert run.cool_down() == 15.0
    fake_gpu(monkeypatch, [84])  # a stuck sensor
    assert run.cool_down() == run.MAX_PAUSE
    fake_gpu(monkeypatch, [84, None])  # nvidia-smi fails during the pause
    assert run.cool_down() == 5.0


def test_the_pause_is_recorded_apart_from_the_program_time(server, monkeypatch, tmp_path):
    test = {"id": "125-7", "name": "CASTLE-125-7.c", "cwe": 125, "vulnerable": False,
            "code": "int main(void) { return 0; }", "compile": "gcc CASTLE-125-7.c -o CASTLE-125-7"}
    monkeypatch.setattr(castle, "load", lambda: {"prompt": "Find bugs.", "tests": [test]})
    monkeypatch.setattr(run, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(run, "build_provenance", lambda dataset, condition: {})
    monkeypatch.setattr(sys, "argv", ["run", "llm", "--label", "demo"])
    fake_gpu(monkeypatch, [84, 60])
    server.replies = [reply("```json\n[]\n```")]
    assert run.main() == 0
    record = json.loads((tmp_path / "runs" / "llm" / "demo" / "125-7.json").read_text(encoding="utf-8"))
    assert record["cooling_seconds"] == 5.0
    assert record["seconds"] == 0.0


def test_a_program_that_exits_125_is_not_a_docker_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(docker.subprocess, "run",
                        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 125, "", "usage: program FILE"))
    assert docker.capture(tmp_path, ["./program"], timeout=1) == (125, "usage: program FILE")


def test_run_harness_empty_label_uses_tools_for_workdir(server, monkeypatch, tmp_path):
    dataset = {
        "prompt": "Find bugs.",
        "tests": [{"id": "125-1", "name": "CASTLE-125-1.c", "cwe": 125, "vulnerable": True,
                   "code": "int main(void) { return 0; }", "compile": "gcc CASTLE-125-1.c -o CASTLE-125-1"}],
    }
    write_raw(monkeypatch, tmp_path, dataset["tests"][0], [])
    workdirs = []

    def fake_run_program(test, found, workdir, trace, write_report=True, temperature=None):
        workdirs.append(workdir)
        return {"triage": [], "verifier": [], "checker": [], "rejected": [], "invalid_calls": 0}

    monkeypatch.setattr(castle, "load", lambda: dataset)
    monkeypatch.setattr(run, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(run, "run_program", fake_run_program)
    monkeypatch.setattr(sys, "argv", ["run", "harness", "--ids", "125-1"])
    assert run.main() == 0
    assert workdirs == [tmp_path / "runs" / "work" / "tools" / "125-1"]
    assert (tmp_path / "runs" / "harness" / "tools" / "125-1.json").is_file()


def test_solo_keeps_one_conversation_and_checks_its_bugs_like_triage(server, monkeypatch, tmp_path):
    test = {"id": "125-1", "name": "CASTLE-125-1.c", "cwe": 125, "vulnerable": True, "code": TEN_LINES,
            "compile": "gcc CASTLE-125-1.c -o CASTLE-125-1"}
    write_raw(monkeypatch, tmp_path, test, [{"tool": "cppcheck", "line": 7, "cwe": 125, "severity": "error",
                                             "message": "CASTLE-125-1.c: out of bounds"}])
    monkeypatch.setattr(castle, "load", lambda: {"prompt": "Find bugs.", "tests": [test]})
    monkeypatch.setattr(run, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(docker, "capture", lambda workdir, argv, timeout: (0, "built"))
    monkeypatch.setattr(sys, "argv", ["run", "solo", "--label", "demo", "--temperature", "0"])
    answer = {"bugs": [{"line": 7, "cwe": 125, "tools": ["cppcheck"], "verdict": "confirmed", "reason": "i <= 5",
                        "decision": "accept"},
                       {"line": 7, "cwe": 787, "verdict": "not_triggered", "decision": "accept"},
                       {"line": 40, "cwe": 125, "verdict": ["confirmed"]},
                       {"line": 3, "cwe": 476, "verdict": "refuted", "reason": "checked above"}],
              "rejected": [{"line": 2, "tools": ["flawfinder"], "reason": "literal format"}]}
    build = {"id": "1", "type": "function", "function": {"name": "build_san", "arguments": "{}"}}
    server.replies = [reply(calls=[build]), reply(json.dumps(answer))]
    assert run.main() == 0
    first, second = server.seen
    assert "line 7, CWE 125: program.c: out of bounds" in first["messages"][1]["content"]
    assert second["messages"][:2] == first["messages"]
    assert second["messages"][-1] == {"role": "tool", "tool_call_id": "1", "content": "exit 0\nbuilt"}
    saved = json.loads((tmp_path / "runs" / "solo" / "demo" / "125-1.json").read_text(encoding="utf-8"))
    assert saved["findings"] == [{"line": 7, "cwe": 125, "severity": "", "message": "i <= 5"}]
    assert saved["stages"]["bugs"][0]["verdict"] == "confirmed"
    rejected = []
    for item in saved["stages"]["rejected"]:
        rejected.append((item["stage"], item["line"]))
    assert rejected == [("solo", 2), ("solo", 3), ("harness", 7), ("harness", 40)]


def test_solo_keeps_only_the_bugs_it_accepts(monkeypatch, tmp_path):
    # The checker's rule: any other decision drops the bug, and an unknown one is an invalid answer too.
    bugs = [{"line": 1, "cwe": 125, "reason": "real", "decision": "accept"},
            {"line": 2, "cwe": 120, "reason": "33 bytes are enough", "decision": "reject"},
            {"line": 3, "cwe": 120, "reason": "maybe"},
            {"line": 4, "cwe": 120, "reason": "maybe", "decision": ["accept"]}]
    monkeypatch.setattr(pipeline, "run_agent",
                        lambda *args, **kwargs: json.dumps({"bugs": bugs, "rejected": []}))
    test = {"name": "t.c", "code": TEN_LINES, "compile": "gcc t.c -o t"}
    stages = pipeline.run_solo(test, [], tmp_path, [])
    kept = []
    for bug in stages["bugs"]:
        kept.append(bug["line"])
    assert kept == [1]
    reasons = []
    for item in stages["rejected"]:
        reasons.append((item["stage"], item["line"], item["reason"]))
    assert reasons == [("solo", 2, "33 bytes are enough"), ("solo", 3, pipeline.NO_ANSWER),
                       ("solo", 4, pipeline.NO_ANSWER)]
    assert stages["invalid_calls"] == 2


def test_only_solo_gets_its_own_reasoning_back(server):
    # The verifier starts from the bug triage hands over; solo has only its own conversation to remember its triage.
    build = {"id": "1", "type": "function", "function": {"name": "build_san", "arguments": "{}"}}
    tools = {"build_san": ({"name": "build_san"}, lambda: "exit 0"),
             "run_input": ({"name": "run_input"}, lambda args, stdin: "exit 0")}
    for name, expected in (("solo", "keep line 7"), ("verifier", None)):
        server.seen.clear()
        server.replies = [reply("line 7, CWE 125", calls=[build], reasoning="keep line 7"), reply("done")]
        assert loop.run_agent(name, "task", tools, []) == "done"
        sent_back = server.seen[1]["messages"][2]
        assert sent_back["content"] == "line 7, CWE 125"
        assert sent_back.get("reasoning_content") == expected


def test_an_unreadable_solo_answer_counts_as_one_invalid_call(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "run_agent", lambda *args, **kwargs: "no JSON here")
    test = {"name": "t.c", "code": TEN_LINES, "compile": "gcc t.c -o t"}
    stages = pipeline.run_solo(test, [], tmp_path, [])
    assert stages["bugs"] == [] and stages["invalid"] == "solo"
    assert score.invalid_count([{"stages": stages}]) == 1


STAMP = {"git_commit": "a", "git_dirty": False, "castle_commit": "", "dataset_dir": "data/castle",
         "prompts_sha256": "p", "reasoning_budget": 1024}


def controls_setup(monkeypatch, tmp_path: Path, runs: dict[str, dict]) -> None:
    """One program, and the record of each run called condition/label."""
    test = {"id": "125-1", "name": "CASTLE-125-1.c", "cwe": 125, "vulnerable": True, "lines": [7],
            "code": TEN_LINES, "compile": "gcc CASTLE-125-1.c -o CASTLE-125-1"}
    monkeypatch.setattr(castle, "load", lambda: {"prompt": "Find bugs.", "tests": [test]})
    monkeypatch.setattr(run, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(run, "build_provenance", lambda dataset, condition: dict(STAMP))
    for name, extra in runs.items():
        path = tmp_path / "runs" / name / "125-1.json"
        path.parent.mkdir(parents=True)
        base = {"id": "125-1", "model": "gemma", "temperature": None, "provenance": STAMP, "trace": []}
        path.write_text(json.dumps({**base, **extra}), encoding="utf-8")


def test_vote_adds_up_its_passes_without_a_server(monkeypatch, tmp_path):
    seen = {"line": 7, "cwe": 125, "severity": "high", "message": "oob"}
    call = {"agent": "llm-warnings", "seconds": 2.0, "prompt_tokens": 10, "completion_tokens": 5, "calls": []}
    runs = {}
    for label, found, answer in (("r1", [seen], "```json\n[]\n```"), ("r2", [seen], "```json\n[]\n```"),
                                 ("r3", [], "nothing")):
        runs[f"llm-warnings/{label}"] = {"findings": found, "answer": answer, "trace": [call], "seconds": 2.5}
    controls_setup(monkeypatch, tmp_path, runs)
    monkeypatch.setattr(sys, "argv", ["run", "vote", "--label", "demo", "--from", *runs])
    assert run.main() == 0
    saved = json.loads((tmp_path / "runs" / "vote" / "demo" / "125-1.json").read_text(encoding="utf-8"))
    assert saved["findings"] == [{**seen, "severity": "", "votes": 2}]
    assert (saved["model"], len(saved["trace"]), saved["seconds"]) == ("gemma", 3, 7.5)
    assert sorted(saved["provenance"]["sources"]) == sorted(runs)
    assert score.invalid_count([saved]) == 1


@pytest.mark.parametrize(("change", "message"), [
    ({"temperature": 0.0}, "temperature 0"),
    ({"provenance": {**STAMP, "dataset_dir": "runs/mutated"}}, "another dataset_dir"),
    ({"provenance": {**STAMP, "reasoning_budget": 0}}, "different settings"),
])
def test_vote_refuses_passes_that_do_not_belong_together(monkeypatch, tmp_path, change, message):
    good = {"findings": [], "answer": "", "seconds": 1.0}
    controls_setup(monkeypatch, tmp_path, {"llm/r1": good, "llm/r2": good, "llm/r3": {**good, **change}})
    monkeypatch.setattr(sys, "argv", ["run", "vote", "--from", "llm/r1", "llm/r2", "llm/r3"])
    with pytest.raises(SystemExit, match=message):
        run.main()
    monkeypatch.setattr(sys, "argv", ["run", "vote", "--from", "llm/r1", "llm/r2", "llm/r4"])
    with pytest.raises(SystemExit, match="llm/r4: no record"):
        run.main()


@pytest.mark.parametrize(("condition", "names"), [
    ("vote", []), ("vote", ["llm/a", "llm/b"]), ("vote", ["llm/a", "llm/a", "llm/b"]),
    ("vote", ["llm/a", "llm/b", "llm-warnings/c"]), ("sanitizer-rule", ["llm/a"]),
    ("no-checker", ["vote/a"]), ("no-checker", ["harness/a", "harness/b"]),
    ("checker-replay", ["harness/a", "harness/b"]), ("harness", ["harness/a"]),
])
def test_conditions_check_the_runs_they_read(condition, names):
    with pytest.raises(SystemExit):
        run.check_sources(condition, names)


def test_checker_replay_asks_the_served_model_and_counts_the_whole_cost(server, monkeypatch, tmp_path, capsys):
    bug = {"line": 7, "cwe": 125, "tools": [], "reason": "i <= 5"}
    trace = []
    for agent, seconds in (("triage", 3.0), ("verifier", 4.0), ("checker", 5.0)):
        trace.append({"agent": agent, "turn": 1, "seconds": seconds, "model": "gemma", "prompt_tokens": 10,
                      "completion_tokens": 5, "calls": []})
    stages = {"triage": [bug], "verifier": [{**bug, "verdict": "confirmed"}], "checker": [], "invalid_calls": 0,
              "rejected": [{"stage": "checker", "round": 1, **bug}]}
    controls_setup(monkeypatch, tmp_path, {"harness/demo": {"trace": trace, "stages": stages, "findings": [],
                                                            "temperature": 0.0, "seconds": 20.0}})
    monkeypatch.setattr(sys, "argv", ["run", "checker-replay", "--label", "demo-qwen4", "--from", "harness/demo",
                                      "--temperature", "0"])
    server.replies = [reply('{"decision": "accept"}')]
    assert run.main() == 0
    assert server.seen[0]["temperature"] == 0
    assert "Verifier verdict: confirmed." in server.seen[0]["messages"][1]["content"]
    saved = json.loads((tmp_path / "runs" / "checker-replay" / "demo-qwen4" / "125-1.json").read_text("utf-8"))
    assert saved["findings"] == [{"line": 7, "cwe": 125, "severity": "", "message": "i <= 5"}]
    assert saved["model"] == "scripted-model.gguf"
    assert saved["provenance"]["sources"]["harness/demo"]["model"] == "gemma"
    # 8 s of containers, 7 s of kept calls, and the new call; the replaced decision is not counted.
    assert saved["seconds"] == pytest.approx(15 + saved["trace"][-1]["seconds"], abs=0.02)
    monkeypatch.setattr(sys, "argv", ["run", "sanitizer-rule", "--label", "demo", "--from", "harness/demo"])
    assert run.main() == 0
    monkeypatch.setattr(sys, "argv", ["run", "no-checker", "--label", "demo", "--from", "harness/demo"])
    assert run.main() == 0
    saved = json.loads((tmp_path / "runs" / "no-checker" / "demo" / "125-1.json").read_text("utf-8"))
    assert saved["findings"] == [{"line": 7, "cwe": 125, "severity": "", "message": "i <= 5"}]
    assert saved["model"] == "gemma"
    monkeypatch.setattr(score, "RUNS", tmp_path / "runs")
    dataset = {"tests": castle.load()["tests"], "cwes": {"125": {"children": [], "parents": []}}}
    monkeypatch.setattr(castle, "load", lambda: dataset)
    monkeypatch.setattr(castle, "require_pinned", lambda: None)
    assert score.main([]) == 0
    out = capsys.readouterr().out
    assert "| checker-replay/demo-qwen4 checker | 1 | 1 | 0 |" in out
    assert "| checker-replay/demo-qwen4 checker-or-retry | 1 | 1 | 0 |" in out
    assert "| sanitizer-rule/demo | 1 | 0 | 1 |" in out
    assert "| no-checker/demo | 1 | 1 | 0 |" in out


def test_normalize_esbmc_ignores_vfs_and_strips_any_stack_frame(tmp_path):
    log = (
        "Violated property:\n"
        "  file /esbmc-vfs/libc/library/string.c line 42 column 3 function strcpy\n"
        "Stack trace:\n"
        "  dereference failure: out of bounds\n"
        "\n"
        "Violated property:\n"
        "  file /usr/include/stdio.h line 19 column 1 function printf\n"
        "  dereference failure: NULL pointer\n"
        "\n"
        "Violated property:\n"
        "  file prog.c line 15 column 5 function helper\n"
        "Stack trace:\n"
        "  helper at file prog.c line 10 column 1\n"
        "  main at file prog.c line 22 column 1\n"
        "  dereference failure: invalidated dynamic object\n"
        "  CWE: CWE-416\n"
    )
    (tmp_path / "esbmc.log").write_text(log, encoding="utf-8")
    found = normalize(tmp_path)
    assert len(found) == 1
    assert found[0]["line"] == 15 and found[0]["cwe"] == 416
    assert "helper at" not in found[0]["message"] and "main at" not in found[0]["message"]
    assert "invalidated dynamic object" in found[0]["message"]


def test_normalize_handles_truncated_json_and_non_numeric_cppcheck_cwe(tmp_path):
    (tmp_path / "flawfinder.sarif").write_text("{truncated", encoding="utf-8")
    (tmp_path / "infer.json").write_text('[{"bug_type":', encoding="utf-8")
    (tmp_path / "cppcheck.txt").write_text(
        "error,12,N/A,null pointer dereference\nwarning,14,476,real cwe\n", encoding="utf-8"
    )
    found = normalize(tmp_path)
    assert len(found) == 2
    assert found[0]["line"] == 12 and found[0]["cwe"] == 0
    assert found[1]["line"] == 14 and found[1]["cwe"] == 476


def test_normalize_parses_clang_sa_and_gcc_fanalyzer_taint(tmp_path):
    (tmp_path / "clang-sa.log").write_text(
        "prog.c:8:5: warning: Dereference of null pointer [core.NullDereference]\n", encoding="utf-8"
    )
    (tmp_path / "gcc-fanalyzer-taint.txt").write_text(
        "prog.c:11:9: warning: use of attacker-controlled value [CWE-125] [-Wanalyzer-tainted-array-index]\n",
        encoding="utf-8",
    )
    found = normalize(tmp_path)
    by_tool = {}
    for item in found:
        by_tool[item["tool"]] = item
    assert by_tool["clang-sa"]["line"] == 8 and by_tool["clang-sa"]["cwe"] == 0
    assert by_tool["gcc-fanalyzer-taint"]["line"] == 11 and by_tool["gcc-fanalyzer-taint"]["cwe"] == 125


def test_mutate_strips_comments_preserves_lines_and_renames_safely():
    code = (
        "#include <stdio.h>\n"
        "typedef struct {\n"
        "    int secret_field;\n"
        "} Item;\n"
        "/* multi-line\n"
        "   spoiler comment */\n"
        "int helper_fn(Item *item) {\n"
        "    int local_val = item->secret_field; // spoiler\n"
        '    printf("helper_fn local_val %d\\n", local_val);\n'
        "    return local_val;\n"
        "}\n"
        "int main(void) {\n"
        "    Item obj = {1};\n"
        "    int copy = obj.secret_field;\n"
        "    return helper_fn(&obj) + copy;\n"
        "}\n"
    )
    mutated = mutate.mutate_code(code)
    orig_lines = code.split("\n")
    mut_lines = mutated.split("\n")
    assert len(mut_lines) == len(orig_lines) + mutate.LINE_SHIFT
    # Comments are preserved by default so plain vs mutated does not confound comment stripping.
    assert "spoiler" in mutated
    assert "#include <stdio.h>" in mutated
    assert "int main(void)" in mutated
    assert "item->secret_field" not in mutated
    assert "->secret_field" in mutated
    assert "obj.secret_field" not in mutated
    assert ".secret_field" in mutated
    assert "int helper_fn(" not in mutated
    assert "fn_1(" in mutated
    assert "local_val" not in mutated.replace('"helper_fn local_val %d\\n"', "")
    assert '"helper_fn local_val %d\\n"' in mutated
    # Line 8 in original (`int local_val = ...`) lands on line 8 + LINE_SHIFT.
    shifted_line = mut_lines[8 + mutate.LINE_SHIFT - 1]
    assert "->secret_field" in shifted_line and "// spoiler" in shifted_line
    stripped = mutate.mutate_code(code, strip_comments=True)
    assert "spoiler" not in stripped and len(stripped.split("\n")) == len(orig_lines) + mutate.LINE_SHIFT


def test_mutate_cli_writes_loadable_castle_dir(monkeypatch, tmp_path):
    code = (
        "#include <stdio.h>\n"
        "int main(void) {\n"
        "    int arr[2] = {0, 1};\n"
        "    return arr[2]; // oob\n"
        "}\n"
    )
    dataset = {
        "dataset": "CASTLE-C250",
        "cwes": {"125": {"children": [], "parents": []}},
        "prompt": "Find bugs.",
        "tests": [
            {"id": "125-1", "name": "CASTLE-125-1.c", "cwe": 125, "vulnerable": True,
             "lines": [4], "code": code, "compile": "gcc CASTLE-125-1.c -o CASTLE-125-1"},
            {"id": "125-2", "name": "CASTLE-125-2.c", "cwe": 125, "vulnerable": False,
             "lines": [], "code": "#include <stdio.h>\nint main(void) { return 0; }\n",
             "compile": "gcc CASTLE-125-2.c -o CASTLE-125-2"},
        ],
    }
    out_dir = tmp_path / "mutated"
    monkeypatch.setattr(castle, "load", lambda: dataset)
    monkeypatch.setattr(sys, "argv", ["mutate", "--out", str(out_dir)])
    assert mutate.main() == 0
    monkeypatch.undo()
    monkeypatch.setattr(castle, "CASTLE_DIR", out_dir)
    reloaded = castle.load()
    assert len(reloaded["tests"]) == 2
    t0 = reloaded["tests"][0]
    t1 = reloaded["tests"][1]
    assert t0["lines"] == [4 + mutate.LINE_SHIFT]
    assert t1["lines"] == []
    assert "// oob" in t0["code"]
    disk_bytes = (out_dir / "datasets" / "CASTLE-C250" / "CASTLE-125-1.c").read_bytes()
    assert b"\r\n" not in disk_bytes
    assert disk_bytes.decode("utf-8") == t0["code"]


def test_build_san_passes_c17_compat_flags(monkeypatch, tmp_path):
    captured = []

    def fake_capture(workdir, argv, timeout=120):
        captured.append(argv)
        return 0, ""

    monkeypatch.setattr(docker, "capture", fake_capture)
    tools = make_tools(tmp_path, {"name": "CASTLE-822-1.c", "compile": "gcc CASTLE-822-1.c -o CASTLE-822-1"})
    out = tools["build_san"][1]()
    assert out.startswith("exit 0")
    cmd = captured[0][2]
    assert "-std=gnu17" in cmd
    assert "-Wno-error=int-conversion" in cmd
    assert "-Wno-error=incompatible-pointer-types" in cmd
    assert "-Wno-error=implicit-function-declaration" in cmd


def test_pipeline_does_not_retry_after_failed_build(monkeypatch, tmp_path):
    calls = []

    def fake_agent(name, task, tools, trace, temperature=None):
        calls.append(name)
        if name == "triage":
            return '{"bugs": [{"line": 3, "cwe": 120, "tools": ["flawfinder"], "reason": "buf"}], "rejected": []}'
        if name == "verifier":
            trace.append({"agent": "verifier", "turn": 1, "calls": [
                {"tool": "build_san", "arguments": {}, "output": "exit 1\nundefined reference to foo"},
            ]})
            return '{"verdict": "not_triggered", "reason": "build failed"}'
        if name == "checker":
            return '{"decision": "retry", "reason": "fix the build error"}'
        return ""

    monkeypatch.setattr(pipeline, "run_agent", fake_agent)
    test = {"name": "x.c", "compile": "gcc x.c -o x", "code": TEN_LINES}
    stages = pipeline.run_program(test, [], tmp_path, [], write_report=False)
    assert calls == ["triage", "verifier", "checker"]
    assert stages["checker"] == []
    assert len(stages["rejected"]) == 1
    assert stages["rejected"][0]["stage"] == "checker"
    assert stages["rejected"][0]["round"] == 1


def test_loop_sanitizes_truncated_tool_call_arguments(server):
    truncated = {"id": "c_trunc", "type": "function",
                 "function": {"name": "run_input", "arguments": '{"args": ["unterminated'}}
    non_obj = {"id": "c_list", "type": "function",
               "function": {"name": "run_input", "arguments": "[1, 2]"}}
    server.replies = [reply(calls=[truncated, non_obj]), reply('{"verdict": "refuted"}')]
    tools = {"build_san": ({"name": "build_san"}, lambda: "exit 0"),
             "run_input": ({"name": "run_input"}, lambda args, stdin: "exit 0")}
    assert loop.run_agent("verifier", "task", tools, []) == '{"verdict": "refuted"}'
    assistant_msg = server.seen[1]["messages"][2]
    for entry in assistant_msg["tool_calls"]:
        assert entry["function"]["arguments"] == "{}"
        assert json.loads(entry["function"]["arguments"]) == {}
    assert server.seen[1]["messages"][3]["content"].startswith("error:")
    assert server.seen[1]["messages"][4]["content"].startswith("error:")


LOOPING_ANSWERS = {
    "deep": "[" * 20_000,
    "long number": '{"line": ' + "9" * 5_000 + "}",
    "deep but valid": '{"verdict": "refuted", "reason": ' + "[" * 1_500 + "]" * 1_500 + "}",
}


@pytest.mark.parametrize("text", LOOPING_ANSWERS.values(), ids=LOOPING_ANSWERS.keys())
def test_a_looping_answer_is_unreadable_and_does_not_stop_the_run(server, text):
    assert loop.parse_json(text) is None
    assert castle.parse_llm_report("int x;", f"```json{text}```") == []
    assert score.unreadable(f"```json{text}```")
    call = {"id": "c1", "type": "function", "function": {"name": "run_input", "arguments": text}}
    server.replies = [reply(calls=[call]), reply('{"verdict": "refuted"}')]
    tools = {"build_san": ({"name": "build_san"}, lambda: "exit 0"),
             "run_input": ({"name": "run_input"}, lambda args, stdin: "exit 0")}
    trace = []
    assert loop.run_agent("verifier", "task", tools, trace) == '{"verdict": "refuted"}'
    assert server.seen[1]["messages"][3]["content"].startswith("error:")
    json.dumps(trace, indent=1)


def test_nesting_is_refused_past_the_limit_only():
    for depth, kept in ((loop.MAX_DEPTH, True), (loop.MAX_DEPTH + 1, False)):
        text = "[" * depth + "1" + "]" * depth
        assert (loop.parse_json(text) is not None) == kept


def test_run_llm_warnings_anonymizes_findings_and_stamps_provenance(server, monkeypatch, tmp_path):
    code = "int main(void) {\n    int a[2];\n    return a[2];\n}"
    dataset = {
        "prompt": "Find bugs.",
        "tests": [{"id": "125-1", "name": "CASTLE-125-1.c", "cwe": 125, "vulnerable": True,
                   "code": code, "compile": "gcc CASTLE-125-1.c -o CASTLE-125-1"}],
    }
    write_raw(monkeypatch, tmp_path, dataset["tests"][0], [
        {"tool": "esbmc", "line": 3, "cwe": 125, "severity": "", "message": "oob in CASTLE-125-1.c"},
        {"tool": "cppcheck", "line": 1, "cwe": 0, "severity": "style", "message": "ignored style"},
    ])
    server.replies = [reply('```json\n[{"severity": "high", "line": 3, "cwe": 125, "message": "oob",'
                            ' "line_content": "return a[2];"}]\n```')]
    monkeypatch.setattr(castle, "load", lambda: dataset)
    monkeypatch.setattr(run, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(sys, "argv", ["run", "llm-warnings", "--label", "demo", "--ids", "125-1"])
    assert run.main() == 0
    user_prompt = server.seen[0]["messages"][1]["content"]
    assert "CASTLE-125-1" not in user_prompt
    assert "esbmc, line 3, CWE 125: oob in program.c" in user_prompt
    assert "ignored style" not in user_prompt
    saved = json.loads((tmp_path / "runs" / "llm-warnings" / "demo" / "125-1.json").read_text(encoding="utf-8"))
    prov = saved["provenance"]
    assert len(prov["prompts_sha256"]) == 64
    assert isinstance(prov["git_commit"], str)
    assert isinstance(prov["dataset_dir"], str)
    assert prov["reasoning_budget"] == 1024


def test_reasoning_budget_falls_back_to_container_label_then_env(server, monkeypatch):
    server.props = {"default_generation_settings": {}}
    monkeypatch.delenv("REASONING_BUDGET", raising=False)
    monkeypatch.setattr(run, "_container_label_budget", lambda: 512)
    assert run.server_reasoning_budget() == 512
    monkeypatch.setattr(run, "_container_label_budget", lambda: None)
    monkeypatch.setenv("REASONING_BUDGET", "256")
    assert run.server_reasoning_budget() == 256


def test_model_run_refuses_to_start_without_a_known_budget(server, monkeypatch):
    server.props = {}
    monkeypatch.delenv("REASONING_BUDGET", raising=False)
    monkeypatch.setattr(run, "_container_label_budget", lambda: None)
    with pytest.raises(SystemExit, match="reasoning budget unknown"):
        run.build_provenance({"prompt": "p"}, "llm")
    assert "reasoning_budget" not in run.build_provenance({"prompt": "p"}, "analyzers")


def test_provenance_records_the_server_build_and_its_sampling(server):
    server.props = {"build_info": "b13642-5c9cd370b", "default_generation_settings": {
        "n_ctx": 16384,
        "params": {"reasoning_budget": 1024, "temperature": 1.0, "top_k": 64, "top_p": 0.949999988079071, "min_p": 0}}}
    prov = run.build_provenance({"prompt": "p"}, "llm")
    assert prov["server"] == {"build": "b13642-5c9cd370b",
                              "default_sampling": {"temperature": 1.0, "top_k": 64, "top_p": 0.95, "min_p": 0}}
    server.props = {}
    assert run.server_settings()["build"] is None


def test_score_line_exact_and_dataset_mismatch_and_exclude_pilot(monkeypatch, tmp_path, capsys):
    dataset = {
        "cwes": {"125": {"children": [], "parents": []}},
        "tests": [
            {"id": "125-1", "cwe": 125, "vulnerable": True, "lines": [7]},
            {"id": "125-2", "cwe": 125, "vulnerable": True, "lines": [9]},
        ],
    }
    llm_dir = tmp_path / "runs" / "llm" / "plain"
    mut_dir = tmp_path / "runs" / "llm" / "mutated"
    warn_dir = tmp_path / "runs" / "llm-warnings" / "plain"
    llm_dir.mkdir(parents=True)
    mut_dir.mkdir(parents=True)
    warn_dir.mkdir(parents=True)
    # 125-1 matches CWE only (wrong line 2 != 7); 125-2 matches exact line 9.
    (llm_dir / "125-1.json").write_text(json.dumps({
        "id": "125-1", "provenance": {"dataset_dir": "data/castle"},
        "findings": [{"line": 2, "cwe": 125, "severity": ""}], "trace": [], "seconds": 1.0,
    }), encoding="utf-8")
    (llm_dir / "125-2.json").write_text(json.dumps({
        "id": "125-2", "provenance": {"dataset_dir": "data/castle"},
        "findings": [{"line": 9, "cwe": 125, "severity": ""}], "trace": [], "seconds": 1.0,
    }), encoding="utf-8")
    (mut_dir / "125-1.json").write_text(json.dumps({
        "id": "125-1", "provenance": {"dataset_dir": "runs/mutated"},
        "findings": [{"line": 11, "cwe": 125, "severity": ""}], "trace": [], "seconds": 1.0,
    }), encoding="utf-8")
    (warn_dir / "125-2.json").write_text(json.dumps({
        "id": "125-2", "provenance": {"dataset_dir": "data/castle"},
        "findings": [{"line": 9, "cwe": 125, "severity": ""}], "trace": [], "seconds": 1.0,
    }), encoding="utf-8")
    monkeypatch.setattr(castle, "load", lambda: dataset)
    monkeypatch.setattr(castle, "CASTLE_DIR", run.ROOT / "data" / "castle")
    monkeypatch.setattr(score, "RUNS", tmp_path / "runs")
    assert score.main([]) == 0
    captured = capsys.readouterr()
    assert "llm/plain" in captured.out
    assert "llm-warnings/plain" in captured.out
    assert "llm/mutated" not in captured.out
    assert "skipping llm/mutated" in captured.err
    # On llm/plain: recall is 1.00 (2/2), line-exact recall is 0.50 (1/2).
    assert "| 1.00 (34-100%) | 0.50 |" in captured.out
    # --exclude-pilot drops 125-1 (selected by pilot) and scores only held-out 125-2 (line-rec 1.00).
    assert score.main(["--exclude-pilot"]) == 0
    held = capsys.readouterr().out
    assert "| llm/plain | 1 | 1 | 0 | 0 | 0 | 1.00 (21-100%) | 1.00 (21-100%) | 1.00 |" in held


def test_score_skips_unstamped_runs_off_the_original_dataset_and_mixed_provenance(monkeypatch, tmp_path, capsys):
    dataset = {
        "cwes": {"125": {"children": [], "parents": []}},
        "tests": [
            {"id": "125-1", "cwe": 125, "vulnerable": True, "lines": [7]},
            {"id": "125-2", "cwe": 125, "vulnerable": True, "lines": [9]},
        ],
    }
    runs_dir = tmp_path / "runs"
    for label in ("legacy", "mixed", "mutated"):
        (runs_dir / "llm" / label).mkdir(parents=True)

    def write(label: str, pid: str, prov: dict | None) -> None:
        rec: dict = {"id": pid, "findings": [{"line": 7, "cwe": 125, "severity": ""}], "trace": [], "seconds": 1.0}
        if prov is not None:
            rec["provenance"] = prov
        (runs_dir / "llm" / label / f"{pid}.json").write_text(json.dumps(rec), encoding="utf-8")

    write("legacy", "125-1", None)
    write("mixed", "125-1", {"dataset_dir": "runs/mutated", "git_commit": "a"})
    write("mixed", "125-2", {"dataset_dir": "runs/mutated", "git_commit": "b"})
    write("mutated", "125-1", {"dataset_dir": "runs/mutated", "git_commit": "a"})
    (runs_dir / "llm" / "older").mkdir()
    write("older", "125-1", {"dataset_dir": "runs/mutated", "castle_commit": "c7391c9"})
    monkeypatch.setattr(castle, "load", lambda: dataset)
    monkeypatch.setattr(castle, "CASTLE_DIR", run.ROOT / "runs" / "mutated")
    monkeypatch.setattr(score, "RUNS", runs_dir)
    assert score.main([]) == 0
    captured = capsys.readouterr()
    assert "| llm/mutated |" in captured.out
    assert "| llm/legacy |" not in captured.out
    assert "skipping llm/legacy (dataset_dir != runs/mutated)" in captured.err
    assert "skipping llm/older (another CASTLE commit)" in captured.err
    assert "| llm/mixed |" not in captured.out
    assert "skipping llm/mixed (records carry different provenance)" in captured.err





