"""One way to run a command in the analyser image: the program's workspace at
/work, no network. Analyser runs also mount the repository read-only at /src;
model tool calls omit /src and get a memory and process cap."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

IMAGE = os.environ.get("ANALYZERS_IMAGE", "c-bug-harness-analyzers")
REPO = Path(__file__).resolve().parent.parent
# The model picks the inputs of untrusted C. ASan reserves its shadow memory
# without touching it, so the cap applies to what the program really uses.
TOOL_LIMITS = ["--memory", "2g", "--memory-swap", "2g", "--pids-limit", "256"]


# What the docker client prints when no container ran.
DOCKER_FAILURE = re.compile(r"^(docker: |error during connect|Cannot connect to the Docker daemon)", re.MULTILINE)


class DockerError(RuntimeError):
    """Docker failed, not the command it was given."""


def command(workdir: Path, argv: list[str], limits: list[str] | None = None,
            mount_repo: bool = True) -> list[str]:
    cmd = ["docker", "run", "--rm", "--network", "none", *(limits or [])]
    if mount_repo:
        cmd += ["-v", f"{REPO}:/src:ro"]
    cmd += ["-v", f"{workdir.resolve()}:/work"]
    # Docker Desktop maps file ownership itself; on Linux the files must stay ours.
    if hasattr(os, "getuid"):
        cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
    return cmd + [IMAGE] + argv


def run(workdir: Path, argv: list[str]) -> int:
    return subprocess.run(command(workdir, argv), check=False).returncode


def capture(workdir: Path, argv: list[str], timeout: int) -> tuple[int, str]:
    """Exit code and merged output, cut to 4000 characters for the model."""
    try:
        done = subprocess.run(command(workdir, argv, TOOL_LIMITS, mount_repo=False),
                              capture_output=True, text=True,
                              errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout} s"
    if done.returncode in (1, 125) and DOCKER_FAILURE.search(done.stderr):
        raise DockerError(done.stderr.strip()[:300])
    out = done.stdout + done.stderr
    if len(out) > 4000:
        out = out[:2000] + "\n[... cut ...]\n" + out[-2000:]
    return done.returncode, out
