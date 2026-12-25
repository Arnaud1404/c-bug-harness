"""The sandbox around the model's tool calls, without Docker: docker.command
is replaced by a local Python process, so the pipes are real."""

from __future__ import annotations

import subprocess
import sys
import tracemalloc

import pytest

from harness import docker
from harness.tools import make_tools


def container_runs(monkeypatch, script: str) -> list[list[str]]:
    """Runs this Python script in place of the container. Returns the list
    that receives each docker command line."""
    real = docker.command
    seen = []

    def fake(*args, **kwargs):
        seen.append(real(*args, **kwargs))
        return [sys.executable, "-c", script]

    monkeypatch.setattr(docker, "command", fake)
    return seen


def old_reply(stdout: str, stderr: str) -> str:
    out = stdout + stderr
    if len(out) > 4000:
        out = out[:2000] + "\n[... cut ...]\n" + out[-2000:]
    return out


def test_a_print_loop_does_not_fill_the_memory(monkeypatch, tmp_path):
    container_runs(monkeypatch, "import sys\nfor i in range(400): sys.stdout.write('x' * 99_999 + '\\n')\nsys.exit(3)")
    tracemalloc.start()
    try:
        code, out = docker.capture(tmp_path, ["true"], timeout=60)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert code == 3
    assert out == old_reply("x" * 5000, "x" * 1999 + "\n")
    assert peak < 5_000_000


@pytest.mark.parametrize(("printed", "errors"), [
    (0, 0), (4000, 0), (4001, 0), (0, 4001), (2500, 1500), (2500, 1501), (100, 9000), (9000, 100),
    (4000, 4000), (4001, 4001), (70_000, 70_000), (8001, 0), (0, 8001),
])
def test_the_model_reads_the_same_cut_output(monkeypatch, tmp_path, printed, errors):
    numbers = "('%06d ' * 20000) % tuple(range(20000))"
    container_runs(monkeypatch, f"import sys\nt = {numbers}\n"
                                f"sys.stdout.write(t[:{printed}])\nsys.stderr.write(t[-{errors} or len(t):])")
    text = ("%06d " * 20000) % tuple(range(20000))
    assert docker.capture(tmp_path, ["true"], timeout=60) == (
        0, old_reply(text[:printed], text[-errors or len(text):]))


def test_a_timeout_stops_a_process_that_still_prints(monkeypatch, tmp_path):
    container_runs(monkeypatch, "while True: print('x' * 1000)")
    assert docker.capture(tmp_path, ["true"], timeout=1) == (124, "timed out after 1 s")


def test_an_interrupted_capture_leaves_no_process(monkeypatch, tmp_path):
    container_runs(monkeypatch, "import time\ntime.sleep(60)")
    started = []
    real = subprocess.Popen.wait

    def interrupted(self, timeout=None):
        if not started:
            started.append(self)
            raise KeyboardInterrupt
        return real(self, timeout)

    monkeypatch.setattr(subprocess.Popen, "wait", interrupted)
    with pytest.raises(KeyboardInterrupt):
        docker.capture(tmp_path, ["true"], timeout=60)
    assert started[0].poll() is not None


def test_only_a_docker_message_makes_a_docker_failure(monkeypatch, tmp_path):
    message = "docker: Error response from daemon: no such image"
    container_runs(monkeypatch, f"import sys\nsys.stderr.write({message!r})\nsys.exit(125)")
    with pytest.raises(docker.DockerError, match="no such image"):
        docker.capture(tmp_path, ["true"], timeout=60)
    monkeypatch.undo()
    container_runs(monkeypatch, "import sys\nsys.stderr.write('usage: program FILE')\nsys.exit(125)")
    assert docker.capture(tmp_path, ["./program"], timeout=60) == (125, "usage: program FILE")


def test_standard_input_goes_through_a_pipe(monkeypatch, tmp_path):
    (tmp_path / "program").write_text("", encoding="utf-8")
    # A tested program could have made this a link to any file of the host.
    (tmp_path / "stdin.txt").write_text("host file", encoding="utf-8")
    seen = container_runs(monkeypatch, "import sys\nprint(ascii(sys.stdin.buffer.read()))")
    run_input = make_tools(tmp_path, {"name": "p.c", "compile": "gcc p.c -o p"})["run_input"][1]
    assert run_input([], "line1\nline2\r\n\x00é") == "exit 0\n" + ascii("line1\nline2\r\n\x00é".encode()) + "\n"
    assert (tmp_path / "stdin.txt").read_text(encoding="utf-8") == "host file"
    assert "-i" in seen[0]
    assert "cat > stdin.txt && " in seen[0][-2]
    assert "exec " not in seen[0][-2]  # as process 1, timeout would turn exit 134 into exit 6
    with pytest.raises(UnicodeEncodeError):  # the loop turns it into an error reply
        run_input([], "\ud800")
    assert len(seen) == 1


def test_a_process_that_never_reads_its_input_ends(monkeypatch, tmp_path):
    container_runs(monkeypatch, "import sys\nsys.exit(4)")
    assert docker.capture(tmp_path, ["true"], timeout=60, stdin=b"x" * 5_000_000) == (4, "")
    container_runs(monkeypatch, "import time\ntime.sleep(60)")
    assert docker.capture(tmp_path, ["true"], timeout=1, stdin=b"x" * 5_000_000)[0] == 124


def test_the_tested_program_gets_no_disk_without_a_size_cap(monkeypatch, tmp_path):
    (tmp_path / "program").write_text("", encoding="utf-8")
    seen = container_runs(monkeypatch, "")
    tools = make_tools(tmp_path, {"name": "p.c", "compile": "gcc p.c -o p"})
    tools["build_san"][1]()
    tools["run_input"][1]([], "")
    build, ran = seen
    host = str(tmp_path.resolve())
    for argv in seen:
        assert "--read-only" in argv
        assert argv[argv.index("--log-driver") + 1] == "none"  # Docker keeps a copy of the output on disk
        assert argv[argv.index("--cap-drop") + 1] == "ALL"
        assert argv[argv.index("--security-opt") + 1] == "no-new-privileges"
    assert f"{host}:/work" in build  # gcc leaves the binary there
    mounts = []
    for i, arg in enumerate(ran):
        if arg == "-v":
            mounts.append(ran[i + 1])
        if arg == "--tmpfs":
            assert "size=64m" in ran[i + 1]
            mounts.append(ran[i + 1].split(":")[0])
    assert len(mounts) == 4
    assert {"/tmp", "/work"} < set(mounts)
    for mount in mounts:
        assert not mount.startswith(host) or mount.endswith((":/work/program.c:ro", ":/work/program:ro"))
