"""One way to run a command in the analyser image: the program's workspace at
/work, no network. Analyser runs also mount the repository read-only at /src;
model tool calls omit /src and get memory, process and disk caps."""

from __future__ import annotations

import os
import re
import subprocess
import threading
from pathlib import Path
from typing import BinaryIO, TextIO

IMAGE = os.environ.get("ANALYZERS_IMAGE", "c-bug-harness-analyzers")
REPO = Path(__file__).resolve().parent.parent
# The model picks the inputs of untrusted C. ASan reserves its shadow memory
# without touching it, so the cap applies to what the program really uses.
TOOL_LIMITS = ["--memory", "2g", "--memory-swap", "2g", "--pids-limit", "256",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               # What a program prints also goes to a log file on disk by default.
               "--read-only", "--log-driver", "none"]
# Bounds what a container can write, whatever the storage driver. gcc needs /tmp.
SCRATCH = "rw,exec,mode=1777,size=64m"
CUT = 4000


# What the docker client prints when no container ran.
DOCKER_FAILURE = re.compile(r"^(docker: |error during connect|Cannot connect to the Docker daemon)", re.MULTILINE)


class DockerError(RuntimeError):
    """Docker failed, not the command it was given."""


def command(workdir: Path, argv: list[str], limits: list[str] | None = None,
            mount_repo: bool = True, files: list[str] | None = None) -> list[str]:
    """With files, /work is a scratch folder holding only these files of workdir,
    read-only. Otherwise /work is workdir itself."""
    cmd = ["docker", "run", "--rm", "--network", "none", *(limits or [])]
    if mount_repo:
        cmd += ["-v", f"{REPO}:/src:ro"]
    if files is None:
        cmd += ["-v", f"{workdir.resolve()}:/work"]
    else:
        cmd += ["--tmpfs", f"/work:{SCRATCH}"]
        for name in files:
            cmd += ["-v", f"{workdir.resolve() / name}:/work/{name}:ro"]
    # Docker Desktop maps file ownership itself; on Linux the files must stay ours.
    if hasattr(os, "getuid"):
        cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
    return cmd + [IMAGE] + argv


def run(workdir: Path, argv: list[str]) -> int:
    return subprocess.run(command(workdir, argv), check=False).returncode


def read_ends(stream: TextIO, kept: list[str]) -> None:
    """Reads the stream to its end and keeps the first and last CUT characters:
    enough to cut the merged output, without holding what a print loop writes."""
    head = stream.read(CUT)
    tail = ""
    while chunk := stream.read(65536):
        tail = (tail + chunk)[-CUT:]
    kept.append(head + tail)


def feed(pipe: BinaryIO, data: bytes) -> None:
    try:
        with pipe:
            pipe.write(data)
    except OSError:
        pass  # the container ended without reading it all


def capture(workdir: Path, argv: list[str], timeout: int, stdin: bytes | None = None,
            files: list[str] | None = None) -> tuple[int, str]:
    """Exit code and merged output, cut to 4000 characters for the model."""
    limits = [*TOOL_LIMITS, "--tmpfs", f"/tmp:{SCRATCH}"]
    if stdin is not None:
        limits.append("-i")
    stdout: list[str] = []
    stderr: list[str] = []
    timed_out = False
    with subprocess.Popen(command(workdir, argv, limits, mount_repo=False, files=files),
                          stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace") as proc:
        # One thread per pipe: a full pipe nobody reads would block the program.
        threads = [threading.Thread(target=read_ends, args=(proc.stdout, stdout)),
                   threading.Thread(target=read_ends, args=(proc.stderr, stderr))]
        if stdin is not None:
            # The bytes as given: the text layer would write \r\n on Windows.
            threads.append(threading.Thread(target=feed, args=(proc.stdin.buffer, stdin)))
        for thread in threads:
            thread.start()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            proc.kill()  # does nothing once the process has ended
            for thread in threads:
                thread.join()
    if timed_out:
        return 124, f"timed out after {timeout} s"
    if proc.returncode in (1, 125) and DOCKER_FAILURE.search(stderr[0]):
        raise DockerError(stderr[0].strip()[:300])
    out = stdout[0] + stderr[0]
    if len(out) > CUT:
        out = out[:CUT // 2] + "\n[... cut ...]\n" + out[-(CUT // 2):]
    return proc.returncode, out
