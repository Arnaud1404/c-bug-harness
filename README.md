# c-bug-harness

Can a small AI model that runs on a laptop find more bugs in C code when it works inside a harness? Here, a harness is a set of steps, tools and checks around the model. The model stays fixed, so any gain comes from the harness. The design follows a whiteboard drawn with the course tutor. The report, in French, is `report/rapport.tex`, and the papers it draws on are in `docs/related-work.md`.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "arial, sans-serif", "primaryTextColor": "#000000", "textColor": "#000000", "titleColor": "#000000", "lineColor": "#8c8c8c", "edgeLabelBackground": "#ffffff", "clusterBkg": "#f2f2f2", "clusterBorder": "#555555"}}}%%
flowchart TB
    dataset["<b>CASTLE-C250</b><br/>150 vulnerable<br/>100 clean"]
    analysers["<b>Analysers</b><br/>6 tools, 7 runs"]
    llm["<b>Model alone</b><br/>CASTLE prompt"]
    subgraph agents ["Model plus harness"]
        direction LR
        triage["triage"] --> verifier["verifier"]
        verifier -- verdict --> checker["checker"]
        checker -- retry --> verifier
        checker -- accept --> writer["writer"] --> report["REPORT.md"]
    end
    scoring["<b>Scoring</b><br/>CASTLE score<br/>bugs, false positives<br/>time, tokens"]
    dataset --> analysers & llm
    analysers -- findings --> agents
    analysers -- "analysers alone" --> scoring
    llm --> scoring
    agents --> scoring

    classDef panel fill:#f2f2f2,stroke:#555555,stroke-width:2px,color:#000000
    classDef item fill:#ffffff,stroke:#444444,stroke-width:1.5px,stroke-dasharray:5 4,color:#000000
    classDef good fill:#d9f2dc,stroke:#444444,stroke-width:1.5px,color:#000000
    class dataset,analysers,llm,scoring panel
    class triage,verifier,checker,writer item
    class report good
    style agents fill:#f2f2f2,stroke:#555555,stroke-width:2px,color:#000000
    linkStyle default stroke:#8c8c8c,stroke-width:1.5px,color:#000000
```

The verifier's tools run in a container with no network, no capabilities, 2 GB of memory, 256 processes and capped disk space. Every agent can reject a bug, and the run keeps the stage and the reason.

## What is measured

- **Test set**: CASTLE, a public benchmark of 250 small C programs. 150 have a known bug on a known line, and 100 have no bug.
- **Models**: Gemma 4 E4B (4-bit `Q4_0`, 4.59 GB) runs locally through llama.cpp on an 8 GB laptop GPU, pinned by SHA-256 in `models.lock`. Qwen3.5 9B was dropped after the 25-program calibration (slow, with invalid calls, measurements not archived). A second model, Qwen4 35B-A3B (`UD-IQ4_XS`), replays the decisions of the checker, and runs alone and in every role of the harness in a later addition.
- **Model alone**: the model reads the code with CASTLE's own prompt and lists the bugs it sees.
- **Model plus warnings (`llm-warnings`)**: single-call control giving the model the same CASTLE prompt plus anonymized, severity-filtered static analyser findings, without the agent loop or sandbox.
- **Model plus harness**: the analysers run first, then four agents work in turn.
  1. Triage groups the analyser warnings and keeps the ones that look real.
  2. The verifier compiles the program with AddressSanitizer and UndefinedBehaviorSanitizer and runs it with inputs it picks, to show the bug happening.
  3. The checker reads what really ran and accepts the bug, rejects it, or sends it back to the verifier once.
  4. The writer turns the accepted bugs into `REPORT.md`.
- **Controls for the separate roles** (rules in `docs/role-separation-plan.md`):
  - `solo`: one agent with the findings, tools and rules of the harness, in one conversation.
  - `vote`: the lines that most passes of a single-call condition report.
  - `checker-replay`: the last checker decision of each bug, asked again to another model on the recorded evidence.
  - `sanitizer-rule`: a fixed rule on the first verifier runs instead of the checker, without a model.
  - `no-checker`: the harness stopped after its first verifier pass, without a model.
- **Analysers alone**: the 6 analysers with no model, as the reference.
- **Scores**: precision, recall, line-exact recall (`line-rec`), recall needing both the line and a related CWE (`strict-rec`, CASTLE accepts either), F1, false-positive rate (FPR) on clean programs, CASTLE score (which ignores low-severity findings, as the original does), time, tokens, and invalid answers, reported overall and split into sanitizer-observable (12 CWEs) vs non-sanitizer (13 CWEs) buckets. Scores are computed after triage, after the verifier and after the checker, so one run gives the gain of each agent. Every model run record stamps git commit, CASTLE commit, dataset directory, prompt SHA-256, and server reasoning budget (null in the v2 pilot records, whose server ran the `scripts/serve.sh` default of 1024, and `harness/run.py` now reads it from the container label and refuses to start without it; the 25 v2 analyser records predate provenance stamping). The records the report cites are tracked under `runs/` with `runs/SHA256SUMS`.

Out of scope: real-world code bases, fixing bugs, training a model, and paid cloud models (the report gives dated runs of Claude Sonnet 5.6 as a reference, outside the comparison).

## Results

On the 225 programs kept out of the pilot, one pass at temperature 0, except the vote (three passes at temperature 1). The primary result, fixed before the runs, is the precision gap between the harness and the model alone on the 108 programs of the 12 sanitizer-observable CWEs: 0.52 to 0.86, so +0.34 with a 95% interval of +0.16 to +0.49, for the same recall (0.66).

| All 225 programs | TP | FP | Precision | Recall | F1 | Tokens per bug found |
|---|---|---|---|---|---|---|
| ESBMC alone | 45 | 6 | 0.88 | 0.33 | 0.48 | none |
| Model alone | 83 | 77 | 0.52 | 0.61 | 0.56 | 3,997 |
| Model plus warnings | 85 | 103 | 0.45 | 0.63 | 0.53 | 5,131 |
| Harness | 59 | 18 | 0.77 | 0.44 | 0.56 | 25,538 |
| Single agent, same tools and rules (`solo`) | 85 | 80 | 0.52 | 0.63 | 0.57 | 21,610 |
| Vote over three passes of model plus warnings (`vote`) | 74 | 45 | 0.62 | 0.55 | 0.58 | 17,759 |
| Harness with Qwen4 as checker (`checker-replay`) | 66 | 8 | 0.89 | 0.49 | 0.63 | 22,216 |
| Qwen4 alone | 124 | 234 | 0.35 | 0.92 | 0.50 | 2,826 |
| Harness with Qwen4 in every role | 109 | 71 | 0.61 | 0.81 | 0.69 | 22,716 |

- Separate roles make the harness more precise than one agent (+0.25, interval +0.15 to +0.34), but it finds fewer bugs, and the F1 gap stays open (-0.01, interval -0.11 to +0.08).
- Triage brings most of the primary gain. With Gemma as checker, 17 of the 31 bugs it drops were real.
- On the sanitizer-observable CWEs, the vote reaches 0.83 precision and 0.68 recall without tools or roles. The gap with the harness is open (+0.03, interval -0.06 to +0.13), so the primary gain cannot be credited to the harness itself.
- On all CWEs, the harness is more precise than the vote (+0.14, interval +0.04 to +0.25) but finds fewer bugs (59 against 74), and the F1 gap is open.
- With Qwen4 35B-A3B in every role, the harness raises precision on the sanitizer-observable CWEs from 0.49 to 0.82 (+0.33, interval +0.19 to +0.48) with the same 64 bugs, and F1 on all CWEs from 0.50 to 0.69. This run was added after the other results were known, so the primary result does not change.

## Safety

The model never runs anything itself. `harness/loop.py` runs every tool in a container with no network and sends the real output back. The loop enforces its rules in code: at most 3 tool calls per turn, no rerun of a call that already gave real output, an error reply for a malformed call, and a 2 GB memory and 256-process cap on each tool container.

`harness/docker.py` bounds what the tested program can write. Its container has a read-only root and runs without capabilities. `/work` and `/tmp` are 64 MB in-memory folders, new for each run, so a file written by one run is not there in the next. Only the compiler writes to the host folder. Standard input goes through a pipe, and the harness keeps the first and last 4,000 characters of each output stream while it reads the rest. The analyser runs of `harness/analyze.py` compile the dataset without running it, and have none of these caps. The published runs predate the disk, output and privilege caps: they had only the network, memory and process limits.

## Run

```bash
make test lint                    # runs without GPU, Docker or dataset
make docker-analyzers             # builds the analyser image, runs analyzers/test.sh
scripts/fetch.sh                  # CASTLE + Gemma, or the files of models.lock given by name
python -m harness.analyze         # analysers on all 250 programs -> runs/raw/
python -m harness.run analyzers
scripts/serve.sh gemma4-e4b        # PORT=8091 to change the port, then HARNESS_URL=http://127.0.0.1:8091
python -m harness.run llm          --label gemma4-e4b-t0 --temperature 0 --pilot
python -m harness.run llm-warnings --label gemma4-e4b-t0 --temperature 0 --pilot
python -m harness.run harness      --label gemma4-e4b-t0 --temperature 0 --pilot
python -m harness.run solo         --label gemma4-e4b-t0 --temperature 0 --pilot
python -m harness.run vote --label gemma4-e4b --from llm-warnings/LABEL-r1 llm-warnings/LABEL-r2 llm-warnings/LABEL-r3 --pilot
python -m harness.run sanitizer-rule --label gemma4-e4b-t0 --from harness/gemma4-e4b-t0 --pilot
python -m harness.run no-checker --label gemma4-e4b-t0 --from harness/gemma4-e4b-t0 --pilot
LLAMA_SERVER=/path/to/llama-server scripts/serve-qwen4.sh   # instead of serve.sh, in another terminal
REASONING_BUDGET=1024 python -m harness.run checker-replay --label qwen4-t0 --from harness/gemma4-e4b-t0 --temperature 0 --pilot
python -m harness.mutate --out runs/mutated --pilot
CASTLE_DIR=runs/mutated python -m harness.run llm --label gemma4-e4b-mut --temperature 0 --pilot
python -m harness.score [--exclude-pilot]
python -m harness.stats --llm gemma4-e4b-t0 --harness gemma4-e4b-t0 [--pilot | --exclude-pilot]
python -m harness.stats --repeats llm/LABEL-r1 llm/LABEL-r2 llm/LABEL-r3
python -m harness.stats --compare solo/gemma4-e4b-t0 harness/gemma4-e4b-t0 [--pilot | --exclude-pilot]
python -m harness.stats --random-filter no-checker/gemma4-e4b-t0 harness/gemma4-e4b-t0 [--pilot | --exclude-pilot]
python scripts/heldout_details.py # the other figures of the report on the 225 programs
python scripts/second_reading.py table # the categories given to the false positives of A, C, D and E
scripts/fetch-juliet.sh           # Juliet 1.3.1 (671 MB) and CWE 4.16 -> data/juliet/
python -m harness.juliet          # 310 single-file programs -> data/juliet/converted/
CASTLE_DIR=data/juliet/converted python -m harness.analyze
python scripts/simulate_checker_power.py # what the size of the Juliet test can show
CASTLE_DIR=data/juliet/converted python scripts/no_checker_details.py # secondary results of that test, once its runs exist
python scripts/check_proposal.py  # the report cites only tracked files and the numbers in the code
```

`--pilot` runs 25 programs, one per CWE, 15 vulnerable and 10 clean. `--exclude-pilot` runs the 225 others. With `CASTLE_DIR=data/juliet/converted`, they run the 50 calibration programs and the 260 test programs of `docs/no-checker-plan.md`. Between programs, a model run waits while the GPU is hot (above 78 °C, until it is below 65 °C, 5 minutes at most), and records that wait apart from the program's time. Omit `--temperature` to compare the `llama-server` defaults with temperature 0. The harness writes each program's report to `runs/work/<label>/<id>/REPORT.md`. On Git Bash for Windows, prefix direct `docker run` commands with `MSYS_NO_PATHCONV=1` so mount paths are not rewritten. The Python commands and `Makefile` do not need it.

## Where to look

- `agents/`: the four prompts of the harness, and `solo.md` for the control. A header gives each agent its tools and turn limit.
- `harness/loop.py` runs one agent, `harness/pipeline.py` chains them, `harness/tools.py` holds the two verifier tools.
- `harness/controls.py`: the conditions computed from the records of other runs.
- `harness/score.py` prints the tables, `harness/stats.py` the precision gap interval, the stage that loses each bug, the cost per bug found, the spread between runs and the gaps between two runs.
- `harness/castle.py`: the CASTLE answer parser and score, ported from CASTLE-Source.
- `harness/juliet.py`: writes the programs of `docs/no-checker-plan.md` from the archives pinned in `datasets.lock`, in the CASTLE format.
- `harness/mutate.py`: writes a semantics-preserving renamed and line-shifted copy of CASTLE for contamination checks.
- `analyzers/`: the analyser image, with versions and flags in `analyzers/README.md`.

## Status and limits

- Tested: `tests/` (164 tests, no GPU) covers the loop, the caps of the tool containers, truncated tool-call sanitization, provenance stamping, verifier/checker rounds, scoring, statistics, mutation, and the Juliet conversion. `analyzers/test.sh` passes in the image, and all 250 CASTLE v1.3 (`0f11051`) original and mutated programs compile under GCC 16.2 and Clang 23.1.6 with ASan/UBSan.
- Pilot completed on 25 programs (1 per CWE) with Gemma 4 E4B on `protocol-v3-freeze` (`254a445`): analysers, `llm`, `llm-warnings`, `harness` (1 invalid answer), mutated `llm`, and 3 `llm` passes at default sampling. The agents, prompts and turn limits are those of `protocol-v2-freeze` (`e93b013`), whose records are kept. Qwen3.5 9B was dropped after a first calibration (v1).
- The 225 held-out programs ran on `protocol-v4-freeze` (`0435e28`): analysers, `llm`, `llm-warnings`, `harness`, `solo`, `checker-replay` and `sanitizer-rule`, one pass each. The three passes of `vote` ran last, after the other results were known, on `36e1196`, with the code and prompts of the freeze.
- The analysis of the 225 held-out programs was fixed before their model runs, in `docs/analysis-plan.md`, with its deviations at the end.
- Qwen4 alone and the harness with Qwen4 in every role ran on the 25 pilot and 225 held-out programs on `protocol-v5-freeze` (`c86d149`), one pass each. Results at the end of `docs/analysis-plan.md`.
- Scoring fixes two bugs from the original `CASTLE-Source` notebook: commit `a76fcfb` fixed the Top-25 bonus so it applies only to found programs, and `harness/castle.py` also guards `validate_findings` so findings on clean programs never score `tp=1`. CASTLE scores here are therefore not directly comparable to the original notebook.
- The harness without its checker (`no-checker`) ran on 260 Juliet programs on `protocol-v5-freeze` (`c86d149`). Its F1 gap with the full harness includes 0 (+0.030, -0.035 to +0.120), so the test does not settle whether the checker is worth keeping. With Qwen4 as checker on the same records, an exploratory replay, the F1 gaps with Gemma as checker (+0.048, -0.013 to +0.127) and with no checker (+0.018, -0.043 to +0.068) include 0 too. Results in `docs/no-checker-plan.md`. The records are not published yet, and the blind reading of its false positives is not done.
- 250 small single-file programs do not give a detection rate on real code. The main results hold for Gemma 4 E4B at this quantisation, and those of Qwen4 rest on one pass of a model that may have seen CASTLE.
