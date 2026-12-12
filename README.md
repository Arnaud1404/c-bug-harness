# c-bug-harness

Can a small AI model that runs on a laptop find more bugs in C code when it works inside a harness? Here, a harness is a set of steps, tools and checks around the model. The model stays fixed, so any gain comes from the harness. The design follows a whiteboard drawn with the course tutor. The full plan, in French, is `proposal/proposition.tex`, and the papers it draws on are in `docs/related-work.md`.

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

The verifier's tools run in a container with no network, 2 GB of memory and 256 processes. Every agent can reject a bug, and the run keeps the stage and the reason.

## What is measured

- **Test set**: CASTLE, a public benchmark of 250 small C programs. 150 have a known bug on a known line, and 100 have no bug.
- **Models**: Qwen3.5 9B and Gemma 4 E4B, run one at a time through llama.cpp on a laptop GPU with 8 GB of memory. The files are pinned by SHA-256 in `models.lock`.
- **Model alone**: the model reads the code with CASTLE's own prompt and lists the bugs it sees.
- **Model plus harness**: the analysers run first, then four agents work in turn.
  1. Triage groups the analyser warnings and keeps the ones that look real.
  2. The verifier compiles the program with AddressSanitizer and UndefinedBehaviorSanitizer and runs it with inputs it picks, to show the bug happening.
  3. The checker reads what really ran and accepts the bug, rejects it, or sends it back to the verifier once.
  4. The writer turns the accepted bugs into `REPORT.md`.
- **Analysers alone**: the 6 analysers with no model, as the reference.
- **Scores**: precision, recall, F1, false-positive rate (FPR) on clean programs, CASTLE score, time, tokens, and invalid answers, reported overall and split into sanitizer-observable (12 CWEs) vs non-sanitizer (13 CWEs) buckets. Scores are computed after triage, after the verifier and after the checker, so one run gives the gain of each agent.

Out of scope: real-world code bases, fixing bugs, training a model, and paid cloud models.

## Safety

The model never runs anything itself. `harness/loop.py` runs every tool in a container with no network and sends the real output back. The loop enforces its rules in code: at most 3 tool calls per turn, no rerun of a call that already gave real output, an error reply for a malformed call, and a 2 GB memory and 256-process cap on each tool container.

## Run

```bash
make test lint                    # runs without GPU, Docker or dataset
make docker-analyzers             # builds the analyser image, runs analyzers/test.sh
scripts/fetch.sh                  # CASTLE + model files
python -m harness.analyze         # analysers on all 250 programs -> runs/raw/
python -m harness.run analyzers
scripts/serve.sh qwen3.5-9b
python -m harness.run llm     --label qwen3.5-9b-t0 --temperature 0 --pilot
python -m harness.run harness --label qwen3.5-9b-t0 --temperature 0 --pilot
python -m harness.mutate --out runs/mutated --pilot
CASTLE_DIR=runs/mutated python -m harness.run llm --label qwen3.5-9b-mut --temperature 0 --pilot
python -m harness.score
python scripts/check_proposal.py  # the proposal cites only tracked files and the numbers in the code
```

`--pilot` runs 25 programs, one per CWE, 15 vulnerable and 10 clean. Omit `--temperature` to compare the `llama-server` defaults with temperature 0. The harness writes each program's report to `runs/work/<label>/<id>/REPORT.md`. On Git Bash for Windows, prefix direct `docker run` commands with `MSYS_NO_PATHCONV=1` so mount paths are not rewritten. The Python commands and `Makefile` do not need it.

## Where to look

- `agents/`: the four prompts. A header gives each agent its tools and turn limit.
- `harness/loop.py` runs one agent, `harness/pipeline.py` chains them, `harness/tools.py` holds the two verifier tools.
- `harness/castle.py`: the CASTLE answer parser and score, ported from CASTLE-Source.
- `harness/mutate.py`: writes a semantics-preserving renamed and line-shifted copy of CASTLE for contamination checks.
- `analyzers/`: the analyser image, with versions and flags in `analyzers/README.md`.

## Status and limits

- Tested: `tests/test_harness.py` runs the loop against a scripted server and covers the verifier and checker rounds. `analyzers/test.sh` passes in the image, and the two verifier tools ran on a real CASTLE program.
- Not run yet: `scripts/serve.sh`, any model run, and the analyser pass over the 250 programs.
- Scoring fixes two bugs from the original `CASTLE-Source` notebook: commit `a76fcfb` fixed the Top-25 bonus so it applies only to found programs, and `harness/castle.py` also guards `validate_findings` so findings on clean programs never score `tp=1`. CASTLE scores here are therefore not directly comparable to the original notebook.
- 250 small single-file programs do not give a detection rate on real code, and the results hold only for these two models at this quantisation.
