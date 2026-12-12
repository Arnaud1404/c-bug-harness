"""Runs one condition on CASTLE programs and writes runs/<condition>/<label>/<id>.json.

  python -m harness.run analyzers
  python -m harness.run llm     --label qwen3.5-9b [--temperature 0] [--pilot | --ids 125-1 ...]
  python -m harness.run harness --label qwen3.5-9b [--temperature 0] [--pilot] [--no-report]

A program already written is skipped, so a stopped run resumes.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request

from harness import castle, loop
from harness.analyze import RUNS
from harness.pipeline import run_program


def select(tests: list[dict], pilot: bool, ids: list[str]) -> list[dict]:
    """Explicit IDs, or the pilot: one program per CWE, vulnerable for 3 CWEs
    out of 5 and clean for the other 2, so 25 CWEs give 15 and 10 as in the
    full set."""
    if ids:
        chosen = []
        for t in tests:
            if t["id"] in ids:
                chosen.append(t)
        return chosen
    if not pilot:
        return tests
    by_cwe: dict[int, list[dict]] = {}
    for t in tests:
        by_cwe.setdefault(t["cwe"], []).append(t)
    chosen = []
    for idx, cwe_tests in enumerate(by_cwe.values()):
        want_vuln = idx % 5 < 3
        for t in cwe_tests:
            if t["vulnerable"] == want_vuln:
                chosen.append(t)
                break
        else:
            chosen.append(cwe_tests[0])
    return chosen


def served_model() -> str:
    """The GGUF the server actually loaded, whatever label the run was given."""
    with urllib.request.urlopen(loop.URL.replace("/chat/completions", "/models"), timeout=30) as response:
        return json.load(response)["data"][0]["id"]


def union(findings: list[dict]) -> list[dict]:
    """One finding per line across all analysers, so seven runs agreeing on a
    line count once, as CASTLE's tool combinations do. Prefers a finding with
    a non-zero CWE when tools collide on the same line."""
    by_line: dict[int, dict] = {}
    for f in findings:
        if f["severity"].lower() not in castle.RELEVANT:
            continue
        existing = by_line.get(f["line"])
        if existing is None or (existing["cwe"] == 0 and f["cwe"] != 0):
            by_line[f["line"]] = f
    return list(by_line.values())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("condition", choices=["analyzers", "llm", "harness"])
    parser.add_argument("--label", default="")
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--ids", nargs="*", default=[])
    parser.add_argument("--no-report", action="store_true")
    parser.add_argument("--temperature", type=float, default=None)
    args = parser.parse_args()
    dataset = castle.load()
    tests = select(dataset["tests"], args.pilot, args.ids)
    label = args.label or "tools"
    out_dir = RUNS / args.condition / label
    out_dir.mkdir(parents=True, exist_ok=True)
    model = served_model() if args.condition != "analyzers" else None

    for test in tests:
        out = out_dir / f"{test['id']}.json"
        if out.exists():
            continue
        found = []
        if args.condition != "llm":
            found = json.loads((RUNS / "raw" / test["id"] / "findings.json").read_text(encoding="utf-8"))
        record: dict = {"id": test["id"], "model": model, "temperature": args.temperature, "trace": []}
        start = time.monotonic()
        if args.condition == "analyzers":
            record["findings"] = union(found)
            record["per_tool"] = found
        elif args.condition == "llm":
            # CASTLE's own LLM run: its prompt as system message, the code fenced.
            message = loop.call_model("llm", 1, [{"role": "system", "content": dataset["prompt"]},
                                                 {"role": "user", "content": f"```{test['code']}\n```"}],
                                      None, record["trace"], args.temperature)
            record["answer"] = (message.get("content") or "") if message else ""
            record["findings"] = castle.parse_llm_report(test["code"], record["answer"])
        else:
            stages = run_program(test, found, RUNS / "work" / label / test["id"],
                                 record["trace"], write_report=not args.no_report, temperature=args.temperature)
            record["stages"] = stages
            record["findings"] = []
            for bug in stages["checker"]:
                record["findings"].append({"line": bug["line"], "cwe": bug["cwe"], "severity": "",
                                           "message": bug.get("reason", "")})
        record["seconds"] = round(time.monotonic() - start, 2)
        out.write_text(json.dumps(record, indent=1), encoding="utf-8")
        tokens = 0
        for r in record["trace"]:
            tokens += r["prompt_tokens"] + r["completion_tokens"]
        print(f"{test['id']}: {len(record['findings'])} findings, {tokens} tokens, {record['seconds']} s",
              flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
