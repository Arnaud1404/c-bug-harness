"""The agent loop: one agent, one task, until it answers or runs out of turns.

1. The harness sends the agent's prompt (agents/<name>.md) and the task.
2. The model answers with text, or asks for one of its tools.
3. The harness runs the tool itself, in the analyser image, and sends back
   the real output. The model never runs anything directly.
4. Repeat until the model answers without a tool call. The last allowed turn
   offers no tools, so the model has to answer.

Rules the code enforces whatever the model says: an unknown header key stops
the run before the first call; at most MAX_CALLS_PER_TURN tool calls run per
turn; a call identical to an earlier one that gave real output is not rerun;
a malformed call gets an error reply instead of crashing the run.

The model server is any OpenAI-compatible endpoint (llama-server here).
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path


def chat_url(base: str) -> str:
    return base.rstrip("/") + "/v1/chat/completions"


URL = chat_url(os.environ.get("HARNESS_URL", "http://127.0.0.1:8080"))
AGENTS = Path(__file__).resolve().parent.parent / "agents"
MAX_TOKENS = 8192
# max_turns bounds the turns, this bounds the containers one turn can start.
MAX_CALLS_PER_TURN = 3
# A real answer nests 3 levels. json reads far more than it can write back into a record.
MAX_DEPTH = 50
FENCED_BLOCK = re.compile(r"```(?:json)?\s*([\s\S]*?)```")


def chat(messages: list[dict], tools: list[dict] | None = None,
         temperature: float | None = None) -> dict:
    body: dict = {"messages": messages, "max_tokens": MAX_TOKENS}
    if tools:
        body["tools"] = tools
    if temperature is not None:
        body["temperature"] = temperature
    request = urllib.request.Request(URL, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
    start = time.monotonic()
    # The first request of a run waits for the model to load into VRAM.
    with urllib.request.urlopen(request, timeout=1800) as response:
        reply = json.load(response)
    reply["seconds"] = round(time.monotonic() - start, 2)
    return reply


def call_model(agent: str, turn: int, messages: list[dict], tools: list[dict] | None,
               trace: list[dict], temperature: float | None = None) -> dict | None:
    """One model call, recorded in trace with its time, tokens and model.
    Returns the reply message, or None when the server answers an HTTP error."""
    try:
        reply = chat(messages, tools, temperature=temperature)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        trace.append({"agent": agent, "turn": turn, "seconds": 0.0, "model": None,
                      "temperature": temperature, "prompt_tokens": 0, "completion_tokens": 0,
                      "error": f"HTTP {exc.code}: {detail}", "calls": []})
        return None
    choice = reply["choices"][0]
    message = choice["message"]
    usage = reply.get("usage") or {}
    record = {"agent": agent, "turn": turn, "seconds": reply["seconds"], "model": reply.get("model"),
              "temperature": temperature, "finish_reason": choice.get("finish_reason"),
              "prompt_tokens": usage.get("prompt_tokens", 0),
              "completion_tokens": usage.get("completion_tokens", 0), "calls": []}
    reasoning = message.get("reasoning_content")
    if reasoning:
        record["reasoning"] = reasoning
    trace.append(record)
    return message


def load_agent(name: str) -> dict:
    """agents/<name>.md: a header of `key: value` lines between --- fences,
    then the prompt."""
    text = (AGENTS / f"{name}.md").read_text(encoding="utf-8")
    _, header, prompt = text.split("---\n", 2)
    agent = {"prompt": prompt.strip(), "tools": [], "max_turns": 1, "keep_reasoning": "no"}
    for raw in header.strip().splitlines():
        key, value = raw.split(":", 1)
        key = key.strip()
        # A typo such as "max_turn" would otherwise leave the default of 1 turn.
        if key not in ("name", "tools", "max_turns", "keep_reasoning"):
            raise ValueError(f"{name}.md: unknown header key {key!r}")
        agent[key] = value.strip()
    if isinstance(agent["tools"], str):
        tools_list = []
        for t in agent["tools"].split(","):
            if t.strip():
                tools_list.append(t.strip())
        agent["tools"] = tools_list
    if agent["keep_reasoning"] not in ("yes", "no"):
        raise ValueError(f"{name}.md: keep_reasoning is yes or no")
    agent["keep_reasoning"] = agent["keep_reasoning"] == "yes"
    agent["max_turns"] = int(agent["max_turns"])
    if agent["max_turns"] < (2 if agent["tools"] else 1):
        raise ValueError(f"{name}.md: max_turns {agent['max_turns']} leaves no turn to answer")
    return agent


def too_deep(value: object) -> bool:
    """True when lists and objects nest more than MAX_DEPTH levels."""
    level = [value]
    for _ in range(MAX_DEPTH + 1):
        inner: list = []
        for item in level:
            if isinstance(item, dict):
                inner.extend(item.values())
            elif isinstance(item, list):
                inner.extend(item)
        if not inner:
            return False
        level = inner
    return True


def parse_json(text: str):
    """The JSON answer, or None when it cannot be read. json also raises
    RecursionError on deep nesting and a plain ValueError on a very long
    number, which a looping model can write."""
    try:
        answer = find_json(text)
    except (ValueError, RecursionError):
        return None
    return None if too_deep(answer) else answer


def find_json(text: str):
    """Last valid fenced block, bare JSON, or first JSON object/array embedded
    in prose; None when nothing parses."""
    blocks = FENCED_BLOCK.findall(text)
    for block in reversed(blocks):
        try:
            return json.loads(block.strip())
        except json.JSONDecodeError:
            pass
    stripped = text.strip()
    if stripped:
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass
    decoder = json.JSONDecoder()
    empty_obj = None
    first_list = None
    idx = 0
    while idx < len(text):
        if text[idx] not in "{[":
            idx += 1
            continue
        try:
            value, end = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            idx += 1
            continue
        idx = end
        if isinstance(value, dict):
            if value:
                return value
            if empty_obj is None:
                empty_obj = value
        elif isinstance(value, list) and first_list is None:
            first_list = value
    if empty_obj is not None:
        return empty_obj
    return first_list


def sanitize_tool_calls(calls: list) -> tuple[list[dict], list[tuple[str, str | None, object]]]:
    """Normalizes untrusted tool_calls entries before echoing them back to
    strict Jinja chat templates, and parses their JSON arguments."""
    sanitized: list[dict] = []
    parsed: list[tuple[str, str | None, object]] = []
    for call in calls:
        call_id = ""
        fn = None
        if isinstance(call, dict):
            raw_id = call.get("id")
            if isinstance(raw_id, str):
                call_id = raw_id
            elif raw_id is not None:
                call_id = str(raw_id)
            fn = call.get("function")
        raw_name = fn.get("name") if isinstance(fn, dict) else None
        tool = raw_name if isinstance(raw_name, str) and raw_name else None
        raw_args = fn.get("arguments") if isinstance(fn, dict) else None
        try:
            if tool and (raw_args is None or isinstance(raw_args, str)):
                arguments = json.loads(raw_args or "{}")
            else:
                arguments = None
        except (ValueError, RecursionError):
            arguments = None
        if too_deep(arguments):
            arguments = None
        # Strict Jinja templates (llama-server) fail with HTTP 500 on truncated/non-object JSON arguments.
        safe_args_text = json.dumps(arguments) if isinstance(arguments, dict) else "{}"
        sanitized.append({
            "id": call_id,
            "type": "function",
            "function": {"name": tool or "", "arguments": safe_args_text},
        })
        parsed.append((call_id, tool, arguments))
    return sanitized, parsed


def run_agent(name: str, task: str, tools: dict[str, tuple[dict, Callable[..., str]]],
              trace: list[dict], temperature: float | None = None) -> str:
    """Runs agent `name` on `task` and returns its final text. tools maps a
    tool name to (OpenAI function spec, Python function); the agent only
    gets the ones its header lists. Every model call is appended to trace."""
    agent = load_agent(name)
    specs = []
    for tool in agent["tools"]:
        specs.append({"type": "function", "function": tools[tool][0]})
    messages: list[dict] = [{"role": "system", "content": agent["prompt"]}, {"role": "user", "content": task}]
    done: set[str] = set()
    for turn in range(1, agent["max_turns"] + 1):
        last = turn == agent["max_turns"]
        if last and specs:
            notice = "No more tool calls. Give your final JSON answer now."
            if messages[-1]["role"] == "tool":
                # Keep tool -> assistant order for strict Jinja chat templates.
                messages[-1]["content"] = f"{messages[-1]['content']}\n\n[{notice}]"
            else:
                messages.append({"role": "user", "content": notice})
        message = call_model(name, turn, messages, None if last else specs, trace, temperature)
        if message is None:
            return ""
        calls = message.get("tool_calls") or []
        record = trace[-1]
        if not isinstance(calls, list) or not calls or last:
            return message.get("content") or ""
        sanitized_calls, parsed_calls = sanitize_tool_calls(calls)
        sent_back = {"role": "assistant", "content": message.get("content") or "", "tool_calls": sanitized_calls}
        if agent["keep_reasoning"] and isinstance(message.get("reasoning_content"), str):
            sent_back["reasoning_content"] = message["reasoning_content"]
        messages.append(sent_back)
        ran = 0
        for call_id, tool, arguments in parsed_calls:
            # Model output is untrusted: every call gets one tool reply, and a bad call gets an error, never a crash.
            key = json.dumps([tool, arguments], sort_keys=True)
            if tool not in agent["tools"] or not isinstance(arguments, dict):
                output = f"error: no tool {tool} with those arguments"
            elif key in done:
                # Small models loop on one call; a rerun would spend a container and a turn for the same output.
                output = "error: same call as an earlier one, its output is above; change the input or answer"
            elif ran >= MAX_CALLS_PER_TURN:
                output = f"error: at most {MAX_CALLS_PER_TURN} tool calls per turn, this one was not run"
            else:
                try:
                    output = tools[tool][1](**arguments)
                except (TypeError, ValueError, OSError) as exc:
                    output = f"error: {exc}"
                else:
                    ran += 1
                    # A failed try (no build yet, a timeout) may succeed later, so only real output blocks a rerun.
                    if not output.startswith(("error:", "exit 124")):
                        done.add(key)
            record["calls"].append({"tool": tool, "arguments": arguments, "output": output})
            messages.append({"role": "tool", "tool_call_id": call_id, "content": output})
    return ""
