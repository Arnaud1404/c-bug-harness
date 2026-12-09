# c-bug-harness

Can a small AI model that runs on a laptop find more bugs in C code when it works inside a harness? Here, a harness is a set of steps, tools and checks around the model. The model stays fixed, so any gain comes from the harness. The design follows a whiteboard drawn with the course tutor. The full plan, in French, is `proposal/proposition.tex`, and the papers it draws on are in `docs/related-work.md`.

```mermaid
flowchart LR
    subgraph frame ["c-bug-harness"]
        direction LR
        subgraph dataset ["CASTLE-C250"]
            direction TB
            programs["250 single-file C programs<br/>25 CWEs, 10 each"]
            split["150 vulnerable, bug line known<br/>100 clean"]
            programs ~~~ split
        end
        subgraph analysers ["Analysers"]
            direction TB
            image["7 tools, 8 runs<br/>analyzers/run.sh"]
            findings["one list of findings<br/>harness/normalize.py"]
            image --> findings
        end
        subgraph alone ["Model alone"]
            llm["CASTLE prompt<br/>no tool"]
        end
        subgraph agents ["Model plus harness"]
            direction TB
            triage["triage<br/>1 turn"]
            verifier["verifier<br/>6 turns max"]
            tools["build_san, run_input<br/>container, no network<br/>2 GB, 256 processes"]
            checker["checker<br/>1 turn"]
            writer["writer<br/>1 turn"]
            report["REPORT.md"]
            rejected["rejected<br/>stage and reason"]
            triage --> verifier
            verifier <--> tools
            verifier -- "verdict, recorded runs" --> checker
            checker -- "retry, once" --> verifier
            checker -- accept --> writer --> report
            triage -.-> rejected
            verifier -.-> rejected
            checker -.-> rejected
        end
        subgraph scoring ["Scoring"]
            direction TB
            castle["CASTLE score<br/>TP +5, TN +2, FP -1<br/>Top 25 bonus"]
            measures["bugs found, false positives<br/>time, tokens, invalid answers"]
            castle ~~~ measures
        end
        dataset --> analysers
        dataset --> alone
        analysers -- findings --> agents
        alone --> scoring
        analysers -- "analysers alone" --> scoring
        agents -- "after triage, verifier, checker" --> scoring
    end

    classDef item fill:#ffffff,stroke:#444444,stroke-width:1.5px,stroke-dasharray:5 4,color:#000000
    classDef sandbox fill:#e3ecf7,stroke:#444444,stroke-width:1.5px,color:#000000
    classDef good fill:#d9f2dc,stroke:#444444,stroke-width:1.5px,color:#000000
    classDef bad fill:#f8d7d7,stroke:#444444,stroke-width:1.5px,color:#000000
    class programs,split,image,findings,triage,verifier,checker,writer,llm,castle,measures item
    class tools sandbox
    class report good
    class rejected bad
    style frame fill:#ffffff,stroke:#000000,stroke-width:2px,stroke-dasharray:9 6
    style dataset fill:#f2f2f2,stroke:#555555,stroke-width:3px
    style analysers fill:#f2f2f2,stroke:#555555,stroke-width:3px
    style alone fill:#f2f2f2,stroke:#555555,stroke-width:3px
    style agents fill:#f2f2f2,stroke:#555555,stroke-width:3px
    style scoring fill:#f2f2f2,stroke:#555555,stroke-width:3px
```

## What is measured

- **Test set**: CASTLE, a public benchmark of 250 small C programs. 150 have a known bug on a known line, and 100 have no bug.
- **Models**: Qwen3.5 9B and Gemma 4 E4B, run one at a time through llama.cpp on a laptop GPU with 8 GB of memory. The files are pinned by SHA-256 in `models.lock`.
- **Model alone**: the model reads the code with CASTLE's own prompt and lists the bugs it sees.
- **Model plus harness**: the analysers run first, then four agents work in turn.
  1. Triage groups the analyser warnings and keeps the ones that look real.
  2. The verifier compiles the program with AddressSanitizer and UndefinedBehaviorSanitizer and runs it with inputs it picks, to show the bug happening.
  3. The checker reads what really ran and accepts the bug, rejects it, or sends it back to the verifier once.
  4. The writer turns the accepted bugs into `REPORT.md`.
- **Analysers alone**: the 7 analysers with no model, as the reference.
- **Scores**: bugs found, false positives, time, tokens, answers the harness cannot read, and the CASTLE score. The score is computed after triage, after the verifier and after the checker, so one run gives the gain of each agent.

Out of scope: real-world code bases, fixing bugs, training a model, and paid cloud models.

## Safety

The model never runs anything itself. `harness/loop.py` runs every tool in a container with no network and sends the real output back. The loop enforces its rules in code: at most 3 tool calls per turn, no rerun of a call that already gave real output, an error reply for a malformed call, and a 2 GB memory and 256-process cap on each tool container.

## Run

```bash
make test lint                    # runs without GPU, Docker or dataset
make docker-analyzers             # builds the analyser image (6.7 GB), runs analyzers/test.sh
scripts/fetch.sh                  # CASTLE + model files
python -m harness.analyze         # analysers on all 250 programs -> runs/raw/
python -m harness.run analyzers
scripts/serve.sh qwen3.5-9b
python -m harness.run llm     --label qwen3.5-9b-t0 --temperature 0 --pilot
python -m harness.run harness --label qwen3.5-9b-t0 --temperature 0 --pilot
python -m harness.score
python scripts/check_proposal.py  # the proposal cites only tracked files and the numbers in the code
```

`--pilot` runs 25 programs, one per CWE, 15 vulnerable and 10 clean. Omit `--temperature` to compare the `llama-server` defaults with temperature 0. The harness writes each program's report to `runs/work/<label>/<id>/REPORT.md`. On Git Bash for Windows, prefix the Python commands with `MSYS_NO_PATHCONV=1` so Docker receives the mount paths unchanged.

## Where to look

- `agents/`: the four prompts. A header gives each agent its tools and turn limit.
- `harness/loop.py` runs one agent, `harness/pipeline.py` chains them, `harness/tools.py` holds the two verifier tools.
- `harness/castle.py`: the CASTLE answer parser and score, ported from CASTLE-Source.
- `analyzers/`: the analyser image, with versions and flags in `analyzers/README.md`.

## Status and limits

- Tested: `tests/test_harness.py` runs the loop against a scripted server and covers the verifier and checker rounds. `analyzers/test.sh` passes in the image, and the two verifier tools ran on a real CASTLE program.
- Not run yet: `scripts/serve.sh`, any model run, and the analyser pass over the 250 programs.
- The CASTLE score keeps one quirk of the original notebook: after the first true positive, every Top 25 program earns its bonus, found or not (see `harness/castle.score`).
- 250 small single-file programs do not give a detection rate on real code, and the results hold only for these two models at this quantisation.
