"""Checks that need no GPU, no Docker and no dataset: agent files, report
parsing, CASTLE scoring, the agent loop against a scripted server, and the
verifier/checker rounds of the pipeline."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from harness import analyze, castle, docker, loop, pipeline, run, score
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


def test_the_four_board_agents_exist():
    assert agent_names() == ["checker", "triage", "verifier", "writer"]


@pytest.mark.parametrize("name", agent_names())
def test_agent_header(name):
    agent = loop.load_agent(name)
    assert agent["name"] == name
    available = make_tools(Path("."), {"name": "x.c", "compile": "gcc x.c -o x"})
    for tool in agent["tools"]:
        assert tool in available


@pytest.mark.parametrize("header", ["name: x\nmax_turn: 6", "name: x\ntools: build_san\nmax_turns: 1",
                                    "name: x\nmax_turns: 0"])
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
    # 5 per tp, -1 per fp, 2 per tn; CWE-125 is 6th in the Top 25: bonus 5 - 5 // 5 = 4.
    # The clean program earns the bonus too, as in charts.ipynb (see castle.score).
    assert castle.score([vulnerable, clean], [hit, style_only])["score"] == 5 - 1 + 2 + 4 + 4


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

    def do_GET(self):  # noqa: N802
        payload = json.dumps({"data": [{"id": Scripted.model_id}]}).encode()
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


@pytest.fixture
def server(monkeypatch):
    httpd = HTTPServer(("127.0.0.1", 0), Scripted)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(loop, "URL", f"http://127.0.0.1:{httpd.server_port}/v1/chat/completions")
    Scripted.seen = []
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


def test_score_row_includes_precision_ci_invalid_and_split_tokens():
    groups = {125: {125}, 0: set()}
    tests = [{"vulnerable": True, "lines": [7], "cwe": 125}]
    findings = [[{"line": 7, "cwe": 125, "severity": ""}]]
    records = [{"seconds": 3.0, "stages": {"invalid_calls": 2},
                "trace": [{"prompt_tokens": 120, "completion_tokens": 45}]}]
    line, _ = score.row("harness/demo", tests, findings, groups, records)
    assert "1.00 (21-100%)" in line and "| 2 | 120 | 45 | 3 |" in line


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
    src_dir = tmp_path / "castle" / "datasets" / "CASTLE-C250"
    src_dir.mkdir(parents=True)
    tests = []
    for name in ("a.c", "b.c", "c.c"):
        (src_dir / name).write_text("int main(void) { return 0; }\n", encoding="utf-8")
        tests.append({"id": name[:-2], "name": name, "compile": f"gcc {name} -o {name[:-2]}"})
    monkeypatch.setattr(castle, "CASTLE_DIR", tmp_path / "castle")
    monkeypatch.setattr(castle, "load", lambda: {"tests": tests})
    monkeypatch.setattr(analyze, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(sys, "argv", ["analyze"])
    codes = [0, 2, 1]

    def fake_docker_run(out, argv):
        (out / "out").mkdir(exist_ok=True)
        return codes.pop(0)

    monkeypatch.setattr(docker, "run", fake_docker_run)
    assert analyze.main() == 1
    assert (tmp_path / "runs" / "raw" / "a" / "findings.json").is_file()
    assert (tmp_path / "runs" / "raw" / "b" / "findings.json").is_file()
    assert not (tmp_path / "runs" / "raw" / "c" / "findings.json").exists()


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


def test_run_harness_empty_label_uses_tools_for_workdir(server, monkeypatch, tmp_path):
    dataset = {
        "prompt": "Find bugs.",
        "tests": [{"id": "125-1", "name": "CASTLE-125-1.c", "cwe": 125, "vulnerable": True,
                   "code": "int main(void) { return 0; }", "compile": "gcc CASTLE-125-1.c -o CASTLE-125-1"}],
    }
    raw_dir = tmp_path / "runs" / "raw" / "125-1"
    raw_dir.mkdir(parents=True)
    (raw_dir / "findings.json").write_text("[]", encoding="utf-8")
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
