"""The harness on one program: analysers -> triage -> verifier <-> checker -> writer -> REPORT.md.

Each stage's output is kept, so one run scores the gain of every stage.
Findings rejected by triage, the verifier or the checker go to "rejected"
with the stage and the reason. Triage bugs on a line outside the program or
on a line already kept go there with stage "harness", before scoring.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from harness.castle import RELEVANT
from harness.loop import parse_json, run_agent
from harness.tools import BINARY, SOURCE, make_tools

MAX_ROUNDS = 2  # verifier -> checker passes per bug (at most 1 retry)
MAX_BUGS = 10   # cap triage candidates on one single-file program
VERDICTS = ("confirmed", "not_triggered", "refuted")
DECISIONS = ("accept", "reject", "retry")
NO_ANSWER = "no valid answer"  # the recorded reason when an agent's answer cannot be read


def numbered(code: str) -> str:
    out = []
    for i, line in enumerate(code.split("\n"), start=1):
        out.append(f"{i:4} | {line}")
    return "\n".join(out)


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def valid_triage(answer) -> bool:
    if not isinstance(answer, dict):
        return False
    for key in ("bugs", "rejected"):
        if not isinstance(answer.get(key), list):
            return False
        for item in answer[key]:
            if not isinstance(item, dict) or not is_int(item.get("line")):
                return False
    for bug in answer["bugs"]:
        if not is_int(bug.get("cwe")):
            return False
    return True


def clean_tools(value) -> list[str]:
    if not isinstance(value, list):
        return []
    for entry in value:
        if not isinstance(entry, str):
            return []
    return list(value)


def clean_reason(value) -> str:
    if value is None:
        return ""
    return str(value)


def clean_bug(item: dict) -> dict:
    return {
        "line": item["line"],
        "cwe": item["cwe"],
        "tools": clean_tools(item.get("tools")),
        "reason": clean_reason(item.get("reason")),
    }


def clean_rejected(item: dict) -> dict:
    cleaned: dict = {
        "line": item["line"],
        "tools": clean_tools(item.get("tools")),
        "reason": clean_reason(item.get("reason")),
    }
    if is_int(item.get("cwe")):
        cleaned["cwe"] = item["cwe"]
    return cleaned


def anonymize_text(text: str, name: str) -> str:
    if not name:
        return text
    text = re.sub(r"(?<![A-Za-z0-9_-])" + re.escape(name) + r"(?![A-Za-z0-9_-])", SOURCE, text)
    stem = name.removesuffix(".c")
    if stem and stem != name:
        text = re.sub(r"(?<![A-Za-z0-9_-])" + re.escape(stem) + r"(?![A-Za-z0-9_-])", BINARY, text)
    return text


def tool_findings(findings: list[dict], name: str = "") -> str:
    """The analyser findings as the triage prompt shows them, after the
    severity filter CASTLE scores with."""
    lines = []
    for f in findings:
        if f["severity"].lower() in RELEVANT:
            msg = anonymize_text(f["message"], name)[:200]
            lines.append(f"- {f['tool']}, line {f['line']}, CWE {f['cwe']}: {msg}")
    return "\n".join(lines) or "(no findings)"


def format_runs(trace: list[dict], start: int) -> tuple[str, list[dict]]:
    """Recorded build_san and run_input calls since trace[start], with inputs
    and raw outputs, so the checker and writer see what actually ran."""
    parts = []
    runs = []
    for record in trace[start:]:
        for call in record["calls"]:
            tool = call["tool"]
            if tool == "build_san":
                parts.append(f"build_san:\n{call['output']}")
            elif tool == "run_input":
                args = call["arguments"] if isinstance(call["arguments"], dict) else {}
                entry = {"args": args.get("args", []), "stdin": args.get("stdin", ""), "output": call["output"]}
                runs.append(entry)
                parts.append(f"run_input(args={json.dumps(entry['args'])}, stdin={json.dumps(entry['stdin'])}):\n"
                             f"{entry['output']}")
    if not parts:
        return "(the verifier did not call build_san or run_input)", runs
    return "\n\n".join(parts), runs


def build_failed(trace: list[dict], start: int) -> bool:
    """True when build_san ran in this round and never exited 0."""
    saw_build = False
    for record in trace[start:]:
        for call in record["calls"]:
            if call["tool"] == "build_san":
                saw_build = True
                if str(call.get("output", "")).startswith("exit 0"):
                    return False
    return saw_build


def run_program(test: dict, findings: list[dict], workdir: Path, trace: list[dict],
                write_report: bool = True, temperature: float | None = None) -> dict:
    workdir.mkdir(parents=True, exist_ok=True)
    code = numbered(test["code"])
    stages: dict = {"triage": [], "verifier": [], "checker": [], "rejected": [], "invalid_calls": 0}

    answer = parse_json(run_agent("triage", f"Program {SOURCE}:\n\n{code}\n\nFindings:\n"
                                  f"{tool_findings(findings, test['name'])}", {}, trace, temperature=temperature))
    if not valid_triage(answer):
        stages["invalid"] = "triage"
        stages["invalid_calls"] += 1
        return stages
    for item in answer["rejected"]:
        stages["rejected"].append({"stage": "triage", **clean_rejected(item)})
    bugs = []
    lines: set[int] = set()
    for raw_bug in answer["bugs"]:
        bug = clean_bug(raw_bug)
        if not 1 <= bug["line"] <= test["code"].count("\n") + 1:
            stages["rejected"].append({
                "stage": "harness", "line": bug["line"], "cwe": bug["cwe"],
                "tools": bug["tools"], "reason": "no such line in the program",
            })
        elif bug["line"] in lines:
            # One bug per line, as the analyser union counts them.
            stages["rejected"].append({
                "stage": "harness", "line": bug["line"], "cwe": bug["cwe"],
                "tools": bug["tools"], "reason": "same line as an earlier bug",
            })
        else:
            lines.add(bug["line"])
            bugs.append(bug)
    if len(bugs) > MAX_BUGS:
        stages["truncated_triage"] = len(bugs)
        bugs = bugs[:MAX_BUGS]
    stages["triage"] = bugs

    for idx, bug in enumerate(bugs, start=1):
        # Each bug runs in its own workspace so files written by one run cannot affect another.
        bug_dir = workdir / f"bug-{idx}"
        bug_dir.mkdir(parents=True, exist_ok=True)
        (bug_dir / SOURCE).write_text(test["code"], encoding="utf-8", newline="\n")
        tools = make_tools(bug_dir, test)
        objection = ""
        last_verdict: str | None = None
        for round_no in range(1, MAX_ROUNDS + 1):
            start = len(trace)
            task = (f"Program {SOURCE}:\n\n{code}\n\nSuspected bug: line {bug['line']}, "
                    f"CWE {bug['cwe']}. Triage: {bug['reason']}")
            if objection:
                task += f"\n\nThe checker rejected your previous attempt: {objection}"
            verdict = parse_json(run_agent("verifier", task, tools, trace, temperature=temperature))
            if not isinstance(verdict, dict) or verdict.get("verdict") not in VERDICTS:
                stages["invalid_calls"] += 1
                verdict = {"verdict": "invalid", "reason": NO_ANSWER}
            evidence, runs = format_runs(trace, start)
            if verdict["verdict"] in ("refuted", "invalid"):
                last_verdict = None
                stages["rejected"].append({
                    "stage": "verifier", "round": round_no, "line": bug["line"],
                    "cwe": bug["cwe"], "tools": bug["tools"], "reason": clean_reason(verdict.get("reason")),
                })
                break
            last_verdict = verdict["verdict"]
            check = parse_json(run_agent("checker", (
                f"Program {SOURCE}:\n\n{code}\n\nReported bug: line {bug['line']}, CWE {bug['cwe']}.\n"
                f"Verifier verdict: {verdict['verdict']}.\nVerifier tool calls, as recorded:\n{evidence}"),
                {}, trace, temperature=temperature))
            decision = check.get("decision") if isinstance(check, dict) else None
            if decision not in DECISIONS:
                stages["invalid_calls"] += 1
            if decision == "accept":
                stages["checker"].append({
                    "line": bug["line"], "cwe": bug["cwe"], "tools": bug["tools"], "reason": bug["reason"],
                    "verdict": verdict["verdict"], "evidence": evidence, "runs": runs,
                })
                break
            reason = clean_reason(check.get("reason")) if decision in DECISIONS else NO_ANSWER
            if decision != "retry" or round_no == MAX_ROUNDS or build_failed(trace, start):
                # A bug still sent back after the last round, or whose build failed, is dropped.
                stages["rejected"].append({
                    "stage": "checker", "round": round_no, "line": bug["line"],
                    "cwe": bug["cwe"], "tools": bug["tools"], "reason": reason,
                })
                break
            objection = reason
        if last_verdict is not None:
            stages["verifier"].append({
                "line": bug["line"], "cwe": bug["cwe"], "tools": bug["tools"],
                "reason": bug["reason"], "verdict": last_verdict,
            })

    if write_report:
        stages["report"] = run_agent("writer", json.dumps({
            "program": test["name"], "accepted": stages["checker"], "rejected": stages["rejected"],
            "counts": {"findings": len(findings), "triage": len(stages["triage"]),
                       "verifier": len(stages["verifier"]), "accepted": len(stages["checker"])},
        }, indent=1), {}, trace, temperature=temperature)
        (workdir / "REPORT.md").write_text(stages["report"], encoding="utf-8", newline="\n")
    return stages
