"""The verifier's two tools. Each runs in the analyser image, without network,
on the program's workspace; the model only sees what they return."""

from __future__ import annotations

import os
import shlex
from collections.abc import Callable
from pathlib import Path

from harness import docker

SOURCE = "program.c"
BINARY = "program"
# CASTLE-C250 targets C17; GCC 16 defaults to C23 and promotes these warnings to errors.
COMPAT_FLAGS = (
    "-std=gnu17 -Wno-error=implicit-function-declaration "
    "-Wno-error=int-conversion -Wno-error=incompatible-pointer-types"
)
SANITIZE = f"{COMPAT_FLAGS} -g -fno-omit-frame-pointer -fsanitize=address,undefined"
# LeakSanitizer needs SYS_PTRACE under default Docker seccomp; disabled by
# default so clean exits do not abort with an LSan ptrace error.
ASAN_OPTIONS = os.environ.get("HARNESS_ASAN_OPTIONS", "detect_leaks=0:abort_on_error=0")
UBSAN_OPTIONS = os.environ.get("HARNESS_UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
RUN_TIMEOUT = 10

BUILD_SPEC = {
    "name": "build_san",
    "description": "Compile the program with AddressSanitizer and UndefinedBehaviorSanitizer. "
                   "Returns the exit code and the compiler output.",
    "parameters": {"type": "object", "properties": {}},
}
RUN_SPEC = {
    "name": "run_input",
    "description": "Run the sanitizer build once with these command-line arguments and this "
                   f"standard input, for at most {RUN_TIMEOUT} seconds. Returns the exit code and the "
                   "output, including any sanitizer report. Call build_san first.",
    "parameters": {
        "type": "object",
        "properties": {
            "args": {"type": "array", "items": {"type": "string"}},
            "stdin": {"type": "string"},
        },
        "required": ["args", "stdin"],
    },
}


def anonymize_compile(compile_cmd: str, name: str) -> str:
    stem = name.removesuffix(".c")
    tokens = []
    for token in shlex.split(compile_cmd):
        if token == name:
            tokens.append(SOURCE)
        elif token == stem:
            tokens.append(BINARY)
        else:
            tokens.append(token)
    return shlex.join(tokens)


def make_tools(workdir: Path, test: dict) -> dict[str, tuple[dict, Callable[..., str]]]:
    compile_cmd = anonymize_compile(test["compile"], test["name"])

    def build_san() -> str:
        # The inner timeout stops the container itself; the outer one only kills the docker client.
        argv = ["sh", "-c", f"cd /work && timeout -k 2 90 {compile_cmd} {SANITIZE}"]
        code, out = docker.capture(workdir, argv, timeout=120)
        return f"exit {code}\n{out}"

    def run_input(args: list, stdin: str) -> str:
        if not isinstance(args, list):
            return "error: args must be a list of strings"
        if not (workdir / BINARY).exists():
            return "error: no build, call build_san first"
        # The arguments reach "$@" as separate argv entries, never through a shell parse.
        # The input reaches the container through a pipe, never through a path that the program could
        # have turned into a link to a host file. The copy keeps it a seekable file for the program.
        # No exec before timeout: the shell reports a program killed by a signal as exit 128+N.
        script = (f'cd /work && cat > stdin.txt && ASAN_OPTIONS="{ASAN_OPTIONS}" UBSAN_OPTIONS="{UBSAN_OPTIONS}" '
                  f'timeout -k 2 {RUN_TIMEOUT} ./{BINARY} "$@" < stdin.txt')
        argv = ["sh", "-c", script, "_"]
        for arg in args:
            argv.append(str(arg))
        # Only the compiler writes to the host folder: what the program writes stays in the container.
        code, out = docker.capture(workdir, argv, timeout=RUN_TIMEOUT + 30, stdin=str(stdin).encode("utf-8"),
                                   files=[SOURCE, BINARY])
        return f"exit {code}\n{out}"

    return {"build_san": (BUILD_SPEC, build_san), "run_input": (RUN_SPEC, run_input)}
