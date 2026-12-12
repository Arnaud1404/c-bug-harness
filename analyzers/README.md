# analyzers/

The image `c-bug-harness-analyzers` holds seven static analysis runs for the CASTLE comparison. `run.sh` runs them on one C file and keeps the raw reports. Nothing here parses or scores a finding.

```bash
make analyzers-image                       # cppcheck builds from source
make docker-analyzers                      # builds, then runs test.sh in the image
docker run --rm -v "$PWD:/src" c-bug-harness-analyzers \
    ./analyzers/run.sh FILE.c OUT/ "gcc FILE.c -o FILE -lsqlite3"
```

The third argument is the program's build command, copied from the `compile` field of `CASTLE-C250.json`. It defaults to `gcc NAME.c -o NAME`. `OUT/status` holds one `tool exit-code` line per run, and `OUT/compile` the command used. On Git Bash for Windows, prefix the `docker run` command with `MSYS_NO_PATHCONV=1` so mount paths are not rewritten.

## Versions

Each tool is pinned to a stable release. The base is Ubuntu 26.10 (apt snapshot `20261212T000000Z` fallback), the only Ubuntu release that ships GCC 16.2.

| Tool | Version | Source |
|---|---|---|
| flawfinder | 2.0.20 | PyPI, `requirements.txt` |
| cppcheck | 2.22.0 | GitHub source tarball, built with the match compiler |
| Clang static analyzer (scan-build) | 23.1.6 | LLVM release tarball, clang and scan-build only |
| GCC `-fanalyzer` | 16.2.0 | Ubuntu 26.10 `gcc-16`, linked as `gcc` and `cc` |
| Infer | 1.3.0 | GitHub release (bundles its own clang 21) |
| ESBMC | 8.8 | GitHub release |

Downloads are checked by SHA-256 in the Dockerfile. Ubuntu has no current cppcheck package: cppcheck 2.21 was the alternative. `versions.sh` prints the versions from inside the image.

CASTLE published its figures with older releases (ESBMC 7.8, and Ubuntu 24.04 packages for the others). With these versions, its Table 3 is a reference point, not something this image reproduces.

## Flags, and where they come from

Where CASTLE ran a tool, `run.sh` copies the flags from its wrapper in [CASTLE-Source](https://github.com/CASTLE-Benchmark/CASTLE-Source) (`wrappers/<tool>/`). That keeps our per-tool numbers comparable with the paper's. The other tools use the defaults written below.

- cppcheck: `--enable=all --language=c --quiet --template={severity},{line},{cwe},{message}`, as in CASTLE. CASTLE's parser then drops the `information` and `style` lines, and scoring and triage in `harness/castle.py` and `harness/pipeline.py` do the same.
- Clang: `scan-build --keep-going --use-cc=gcc` around the build command, with `gcc` replaced by `$CC`. scan-build only analyses what goes through `$CC`, and CASTLE's commands call `gcc` by name, so a plain `scan-build --keep-going gcc ...` analyses nothing.
- GCC: the build command plus `-Wall -Wextra -fanalyzer`, as in CASTLE. A second run, `gcc-fanalyzer-taint`, adds `-fanalyzer-checker=taint`, which CASTLE did not use and GCC leaves off by default.
- ESBMC: `--overflow --no-unwinding-assertions --memory-leak-check --timeout 10 --multi-property --show-stacktrace`, from CASTLE's `run.py`. The wrapper's readme gives `--unwind 1 --timeout 100` instead. `run.py` is what produced the reports, so that is the version used here.
- flawfinder: `--sarif --quiet`. CASTLE has no wrapper for it.
- Infer: `--pulse --liveness --starvation` on the build command with `-c` appended, because Infer's link step cannot find the objects it captured. Not in CASTLE.

Every run gets 120 s (`ANALYZER_TIMEOUT`). A timeout, a missing binary or a signal makes `run.sh` exit 2, and a setup error exits 1. Other exit codes are recorded as they are, because each tool uses them differently.

## Build-time libraries

Of the 250 CASTLE programs, 20 link against OpenSSL, 12 against SQLite, 9 against the MySQL client and 5 against curl. The image installs their headers, so the tools that compile the file do not stop on a missing include.

## Smoke test

`test.sh` runs everything on `samples/heap_oob.c`, a heap write one past the end on line 12. It requires all seven runs to finish, Infer to write a report, and ESBMC to flag line 12. On that file cppcheck also flags line 12, and flawfinder, Clang, GCC and Infer report nothing.
