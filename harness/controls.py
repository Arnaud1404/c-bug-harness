"""Control conditions computed from the records of other runs.

- vote: a finding stays when most passes of one single-call condition report its line.
- sanitizer_rule: the first verifier pass of the harness, then a fixed rule instead of the checker.
- no_checker: the harness stopped after its first verifier pass.
- replay_checker: the last checker decision of each bug, asked again to the model being served.
"""

from __future__ import annotations

import re

from harness.castle import RELEVANT
from harness.loop import parse_json, run_agent
from harness.pipeline import DECISIONS, NO_ANSWER, checker_task, clean_reason, format_runs
from harness.tools import BINARY, SOURCE

# A line of the program named by a sanitizer or by a failed assertion. Only
# sanitizers print stack frames, and castle.SANITIZER_CWES counts assertion aborts as observable.
REPORTED_LINE = re.compile(
    rf"^\s*#\d+ 0x[0-9a-f]+ in .*\b{re.escape(SOURCE)}:(\d+)"
    rf"|^(?:/work/)?{re.escape(SOURCE)}:(\d+):\d+: runtime error: "
    rf"|^{BINARY}: {re.escape(SOURCE)}:(\d+): .*: Assertion `",
    re.MULTILINE,
)


def vote(passes: list[dict]) -> list[dict]:
    """One finding per line that more than half of the passes report, after the
    severity filter CASTLE scores with. Its CWE is the one most passes give,
    the earliest pass deciding a tie."""
    by_line: dict[int, list[dict[int, dict]]] = {}
    for record in passes:
        lines: dict[int, dict[int, dict]] = {}
        for finding in record["findings"]:
            if finding["severity"].lower() in RELEVANT:
                lines.setdefault(finding["line"], {}).setdefault(finding["cwe"], finding)
        for line, by_cwe in lines.items():
            by_line.setdefault(line, []).append(by_cwe)
    kept = []
    for line, voters in sorted(by_line.items()):
        if 2 * len(voters) <= len(passes):
            continue
        support: dict[int, int] = {}
        messages: dict[int, str] = {}
        for by_cwe in voters:
            for cwe, finding in by_cwe.items():
                support[cwe] = support.get(cwe, 0) + 1
                messages.setdefault(cwe, finding["message"])
        cwe = max(support, key=support.__getitem__)  # the first one inserted wins a tie
        kept.append({"line": line, "cwe": cwe, "severity": "", "message": messages[cwe], "votes": len(voters)})
    return kept


def bug_rounds(record: dict) -> dict[tuple[int, int], list[dict]]:
    """The verifier and checker calls of a harness record, by bug (its place
    in triage, from 1) and round. Records older than the "bug" and "round"
    marks are read in order, with the number of rounds of each rejected bug."""
    rounds: dict[tuple[int, int], list[dict]] = {}
    segments: list[list[dict]] = []
    for call in record["trace"]:
        if call["agent"] not in ("verifier", "checker"):
            continue
        if "bug" in call:
            rounds.setdefault((call["bug"], call["round"]), []).append(call)
        elif call["agent"] == "verifier" and call["turn"] == 1:
            segments.append([call])
        else:
            segments[-1].append(call)
    if not segments:
        return rounds
    known = {}
    for item in record["stages"]["rejected"]:
        if "round" in item:
            known[item["line"]] = item["round"]
    accepted = len(record["stages"]["checker"])
    left = len(segments) - sum(known.values())
    # Each accepted bug took 1 or 2 rounds, and only the total is known.
    if left not in (accepted, 2 * accepted):
        raise ValueError(f"{record['id']}: cannot tell the rounds of the accepted bugs apart")
    per_accepted = left // accepted if accepted else 0
    position = 0
    for index, bug in enumerate(record["stages"]["triage"], start=1):
        for round_no in range(1, known.get(bug["line"], per_accepted) + 1):
            rounds[(index, round_no)] = segments[position]
            position += 1
    return rounds


def reported_lines(calls: list[dict]) -> set[int]:
    """The program lines that the sanitizers name in the recorded runs."""
    lines = set()
    for call in calls:
        for used in call["calls"]:
            if used["tool"] != "run_input":
                continue
            for match in REPORTED_LINE.finditer(used["output"]):
                lines.add(int(match.group(1) or match.group(2) or match.group(3)))
    return lines


def first_round(record: dict) -> tuple[dict, list[dict], list[tuple[dict, list[dict]]]]:
    """What triage and the first verifier pass leave, before the checker says
    anything: the stages, the trace, and each bug still standing with its
    verifier calls. The second round is left out, because the checker asks for it."""
    source = record["stages"]
    stages: dict = {"triage": source["triage"], "rejected": [], "invalid_calls": 0}
    if "invalid" in source:
        stages["invalid"] = source["invalid"]
        stages["invalid_calls"] = 1
    dropped = set()
    for item in source["rejected"]:
        if item["stage"] == "checker" or item.get("round", 1) != 1:
            continue
        stages["rejected"].append(item)
        if item["stage"] == "verifier":
            dropped.add(item["line"])
            if item["reason"] == NO_ANSWER:
                stages["invalid_calls"] += 1
    trace = []
    for call in record["trace"]:
        if call["agent"] == "triage":
            trace.append(call)
    rounds = bug_rounds(record)
    standing = []
    for index, bug in enumerate(source["triage"], start=1):
        calls = []
        for call in rounds[(index, 1)]:
            if call["agent"] == "verifier":
                calls.append(call)
        trace.extend(calls)
        if bug["line"] not in dropped:
            standing.append((bug, calls))
    return stages, trace, standing


def no_checker(record: dict) -> tuple[dict, list[dict]]:
    """Stages and trace of the harness stopped after the first verifier pass:
    a bug stays unless the verifier refuted it or gave no readable answer."""
    stages, trace, standing = first_round(record)
    stages["kept"] = []
    for bug, _ in standing:
        stages["kept"].append(bug)
    return stages, trace


def sanitizer_rule(record: dict) -> tuple[dict, list[dict]]:
    """Stages and trace of the rule: a bug that the verifier did not refute in
    round 1 stays when a sanitizer report of that round names its line."""
    stages, trace, standing = first_round(record)
    stages["rule"] = []
    for bug, calls in standing:
        if bug["line"] in reported_lines(calls):
            stages["rule"].append(bug)
        else:
            stages["rejected"].append({"stage": "rule", "line": bug["line"], "cwe": bug["cwe"],
                                       "tools": bug["tools"], "reason": "no sanitizer report names the line"})
    return stages, trace


def replay_checker(test: dict, record: dict, trace: list[dict], temperature: float | None = None) -> dict:
    """Asks the served model for the last checker decision of each bug, on the
    evidence the harness recorded. trace receives the calls of the harness
    without the replaced decisions, then the new ones. There is no further
    round, so only "accept" keeps a bug; "checker-or-retry" also holds the
    bugs sent back."""
    source = record["stages"]
    stages: dict = {"triage": source["triage"], "verifier": source["verifier"], "checker": [],
                    "checker-or-retry": [], "rejected": [], "invalid_calls": source["invalid_calls"]}
    if "invalid" in source:
        stages["invalid"] = source["invalid"]
    for item in source["rejected"]:
        if item["stage"] != "checker":
            stages["rejected"].append(item)
        elif item["reason"] == NO_ANSWER:
            stages["invalid_calls"] -= 1
    verdicts = {}
    for bug in source["verifier"]:
        verdicts[bug["line"]] = bug["verdict"]
    rounds = bug_rounds(record)
    last: dict[int, int] = {}
    for index, round_no in rounds:
        last[index] = max(round_no, last.get(index, 0))
    replayed = []
    replaced = set()
    for index, bug in enumerate(source["triage"], start=1):
        if bug["line"] not in verdicts:
            continue  # the verifier refuted it, so the checker did not decide
        calls = rounds[(index, last[index])]
        for call in calls:
            if call["agent"] == "checker":
                replaced.add(id(call))
        replayed.append((bug, format_runs(calls, 0)[0]))
    for call in record["trace"]:
        if call["agent"] != "writer" and id(call) not in replaced:
            trace.append(call)
    for bug, evidence in replayed:
        verdict = verdicts[bug["line"]]
        answer = parse_json(run_agent("checker", checker_task(test["code"], bug, verdict, evidence), {}, trace,
                                      temperature=temperature))
        decision = answer.get("decision") if isinstance(answer, dict) else None
        if decision not in DECISIONS:
            stages["invalid_calls"] += 1
        held = {"line": bug["line"], "cwe": bug["cwe"], "tools": bug["tools"], "reason": bug["reason"],
                "verdict": verdict, "evidence": evidence, "decision": decision}
        if decision in ("accept", "retry"):
            stages["checker-or-retry"].append(held)
        if decision == "accept":
            stages["checker"].append(held)
        else:
            reason = clean_reason(answer.get("reason")) if decision in DECISIONS else NO_ANSWER
            stages["rejected"].append({"stage": "checker", "line": bug["line"], "cwe": bug["cwe"],
                                       "tools": bug["tools"], "decision": decision, "reason": reason})
    return stages
