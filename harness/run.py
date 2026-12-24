"""Runs one condition on CASTLE programs and writes runs/<condition>/<label>/<id>.json.

  python -m harness.run analyzers
  python -m harness.run llm          --label qwen3.5-9b [--temperature 0] [--pilot | --ids 125-1 ...]
  python -m harness.run llm-warnings --label qwen3.5-9b [--temperature 0] [--pilot]
  python -m harness.run harness      --label qwen3.5-9b [--temperature 0] [--pilot] [--no-report]
  python -m harness.run solo         --label qwen3.5-9b [--temperature 0] [--pilot]

A program already written is skipped, so a stopped run resumes. A program
hit by a server error or a Docker failure is not written: the same command
runs it again. Between programs, a hot GPU gets a pause that no recorded time
includes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from harness import castle, docker, loop
from harness.analyze import RUNS, load_findings, tool_seconds
from harness.pipeline import run_program, run_solo, tool_findings

ROOT = Path(__file__).resolve().parent.parent

# A laptop GPU under load for long slows down near 87 C, and the whole machine with it.
PAUSE_ABOVE = 78   # degrees Celsius
RESUME_BELOW = 65
MAX_PAUSE = 300    # seconds, so a warm room or a stuck sensor cannot hang the run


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


def _git_output(cwd: Path, *argv: str) -> str:
    try:
        done = subprocess.run(["git", *argv], cwd=cwd, capture_output=True, text=True, check=True, timeout=10)
        return done.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _dataset_label(castle_dir: Path) -> str:
    try:
        return castle_dir.resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        return castle_dir.as_posix()


def prompts_sha256(dataset_prompt: str) -> str:
    digest = hashlib.sha256()
    digest.update(dataset_prompt.encode("utf-8"))
    if loop.AGENTS.is_dir():
        for path in sorted(loop.AGENTS.glob("*.md")):
            digest.update(path.name.encode("utf-8"))
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
    return digest.hexdigest()


SERVER_CONTAINER = "llama"


def _int_or_none(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _server_props() -> tuple[dict, dict]:
    """llama-server's /props and its default sampling parameters, which sit
    in default_generation_settings or in its "params", depending on the build."""
    try:
        props_url = loop.URL.replace("/v1/chat/completions", "/props")
        with urllib.request.urlopen(props_url, timeout=5) as response:
            props = json.load(response)
    except (OSError, urllib.error.URLError, ValueError):
        return {}, {}
    if not isinstance(props, dict):
        return {}, {}
    settings = props.get("default_generation_settings")
    if not isinstance(settings, dict):
        return props, {}
    params = settings.get("params")
    if isinstance(params, dict):
        return props, {**settings, **params}
    return props, settings


def _props_budget() -> int | None:
    return _int_or_none(_server_props()[1].get("reasoning_budget"))


def server_settings() -> dict:
    """What /props says of the server: its build, and the sampling a run
    without --temperature gets."""
    props, params = _server_props()
    sampling = {}
    for key in ("temperature", "top_k", "top_p", "min_p"):
        value = params.get(key)
        sampling[key] = round(value, 4) if isinstance(value, float) else value
    return {"build": props.get("build_info"), "default_sampling": sampling}


def _container_label_budget() -> int | None:
    """scripts/serve.sh labels the container with the --reasoning-budget it passed."""
    try:
        done = subprocess.run(
            ["docker", "inspect", "--format", '{{index .Config.Labels "reasoning_budget"}}', SERVER_CONTAINER],
            capture_output=True, text=True, check=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return _int_or_none(done.stdout.strip())


def server_reasoning_budget() -> int | None:
    """The budget the server runs with: /props, then the serve.sh container
    label, then REASONING_BUDGET for a server started some other way."""
    budget = _props_budget()
    if budget is None:
        budget = _container_label_budget()
    if budget is None:
        budget = _int_or_none(os.environ.get("REASONING_BUDGET"))
    return budget


def build_provenance(dataset: dict, condition: str) -> dict:
    castle_dir = castle.CASTLE_DIR
    prov: dict = {
        "git_commit": _git_output(ROOT, "rev-parse", "HEAD"),
        "git_dirty": bool(_git_output(ROOT, "status", "--porcelain")),
        "castle_commit": _git_output(castle_dir, "rev-parse", "HEAD") if (castle_dir / ".git").exists() else "",
        "dataset_dir": _dataset_label(castle_dir),
        "prompts_sha256": prompts_sha256(dataset.get("prompt", "")),
    }
    if condition != "analyzers":
        budget = server_reasoning_budget()
        if budget is None:
            # A run record without its budget cannot show which setting produced it.
            raise SystemExit("reasoning budget unknown: start the server with scripts/serve.sh "
                             "or set REASONING_BUDGET to the value it was started with")
        prov["reasoning_budget"] = budget
        prov["server"] = server_settings()
    return prov


def gpu_celsius() -> int | None:
    """The temperature of the hottest GPU, or None without nvidia-smi."""
    try:
        done = subprocess.run(["nvidia-smi", "--query-gpu=temperature.gpu", "--format=csv,noheader,nounits"],
                              capture_output=True, text=True, check=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    hottest = None
    for line in done.stdout.splitlines():
        value = _int_or_none(line.strip())
        if value is not None and (hottest is None or value > hottest):
            hottest = value
    return hottest


def cool_down() -> float:
    """Waits for a hot GPU to cool, and returns the seconds spent."""
    celsius = gpu_celsius()
    if celsius is None or celsius <= PAUSE_ABOVE:
        return 0.0
    start = time.monotonic()
    while celsius is not None and celsius >= RESUME_BELOW and time.monotonic() - start < MAX_PAUSE:
        time.sleep(5)
        celsius = gpu_celsius()
    return round(time.monotonic() - start, 1)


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


def server_failure(trace: list[dict]) -> str:
    """The first HTTP 5xx of a trace. A 4xx, such as a prompt over the context
    size, would come back on every run and stays a result."""
    for call in trace:
        if call.get("error", "").startswith("HTTP 5"):
            return call["error"]
    return ""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("condition", choices=["analyzers", "llm", "llm-warnings", "harness", "solo"])
    parser.add_argument("--label", default="")
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--ids", nargs="*", default=[])
    parser.add_argument("--no-report", action="store_true")
    parser.add_argument("--temperature", type=float, default=None)
    args = parser.parse_args()
    castle.require_pinned()
    dataset = castle.load()
    tests = select(dataset["tests"], args.pilot, args.ids)
    label = args.label or "tools"
    out_dir = RUNS / args.condition / label
    out_dir.mkdir(parents=True, exist_ok=True)
    model = served_model() if args.condition != "analyzers" else None
    provenance = build_provenance(dataset, args.condition)
    failed = 0

    for test in tests:
        out = out_dir / f"{test['id']}.json"
        if out.exists():
            continue
        found = []
        if args.condition != "llm":
            found = load_findings(test)
        record: dict = {
            "id": test["id"], "model": model, "temperature": args.temperature,
            "provenance": provenance, "trace": [],
        }
        if args.condition != "analyzers":
            record["cooling_seconds"] = cool_down()
        start = time.monotonic()
        if args.condition == "analyzers":
            record["findings"] = union(found)
            record["per_tool"] = found
            record["tool_seconds"] = tool_seconds(test)
        elif args.condition == "llm":
            # CASTLE's own LLM run: its prompt as system message, the code fenced.
            message = loop.call_model("llm", 1, [{"role": "system", "content": dataset["prompt"]},
                                                 {"role": "user", "content": f"```{test['code']}\n```"}],
                                      None, record["trace"], args.temperature)
            record["answer"] = (message.get("content") or "") if message else ""
            record["findings"] = castle.parse_llm_report(test["code"], record["answer"])
        elif args.condition == "llm-warnings":
            # Single-call control: same CASTLE prompt + anonymized analyzer warnings, no agent loop or sandbox.
            user_msg = (
                f"```{test['code']}\n```\n\n"
                f"Static analyzer findings (may include false positives):\n"
                f"{tool_findings(found, test['name'])}"
            )
            message = loop.call_model("llm-warnings", 1, [{"role": "system", "content": dataset["prompt"]},
                                                          {"role": "user", "content": user_msg}],
                                      None, record["trace"], args.temperature)
            record["answer"] = (message.get("content") or "") if message else ""
            record["findings"] = castle.parse_llm_report(test["code"], record["answer"])
        else:
            try:
                if args.condition == "solo":
                    stages = run_solo(test, found, RUNS / "work" / "solo" / label / test["id"], record["trace"],
                                      temperature=args.temperature)
                else:
                    stages = run_program(test, found, RUNS / "work" / label / test["id"], record["trace"],
                                         write_report=not args.no_report, temperature=args.temperature)
            except docker.DockerError as exc:
                print(f"{test['id']}: not written, {exc}", file=sys.stderr, flush=True)
                failed += 1
                continue
            record["stages"] = stages
            record["findings"] = []
            for bug in stages["bugs" if args.condition == "solo" else "checker"]:
                record["findings"].append({"line": bug["line"], "cwe": bug["cwe"], "severity": "",
                                           "message": bug.get("reason", "")})
        error = server_failure(record["trace"])
        if error:
            print(f"{test['id']}: not written, {error}", file=sys.stderr, flush=True)
            failed += 1
            continue
        record["seconds"] = round(time.monotonic() - start, 2)
        if args.condition == "analyzers":
            # The tools ran earlier, in harness.analyze.
            record["seconds"] = round(sum(record["tool_seconds"].values()), 2)
        out.write_text(json.dumps(record, indent=1), encoding="utf-8")
        tokens = 0
        for r in record["trace"]:
            tokens += r["prompt_tokens"] + r["completion_tokens"]
        print(f"{test['id']}: {len(record['findings'])} findings, {tokens} tokens, {record['seconds']} s",
              flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
