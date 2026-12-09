# c-bug-harness in one page

## The question

Can a small AI model that runs on a laptop find bugs in C code better when it works inside a harness? Here, a harness is a set of steps, tools and checks around the model.

## What is in scope

- **Test set**: CASTLE, a public benchmark of 250 small C programs. There are 25 bug types with 10 programs each. 150 programs have a known bug on a known line, and 100 have no bug.
- **Models**: two free models, Qwen3.5 9B and Gemma 4 E4B. They run on one laptop GPU with 8 GB of memory, through llama.cpp.
- **Three ways to look for bugs**, each scored the same way:
  1. Analysers alone: 7 classic bug-finding tools, with no AI. This is the baseline.
  2. Model alone: the model reads the code and lists the bugs it sees.
  3. Model plus harness: the analysers run first, then four AI agents work in turn.
- **The four agents** (prompts in `agents/`):
  1. Triage groups the analyser warnings and keeps the ones that look real.
  2. The verifier compiles the program with memory checkers and runs it with inputs it picks, to show the bug happening.
  3. The checker reads what really ran and accepts the bug, rejects it, or sends it back to the verifier once.
  4. The writer turns the accepted bugs into a short report.
- **What gets measured**: bugs found, false positives (reported bugs that are not real), the CASTLE score, time, tokens, and how often the model gives an answer the harness cannot read.

## What is out of scope

- Real-world projects or large code bases. The 250 programs are small, single files.
- Fixing bugs. The harness only finds them and shows evidence.
- Training or fine-tuning a model.
- Paid cloud models. A Gemini run may come later, after the local runs show how many tokens one run costs.

## Safety

The model never runs anything itself. The harness runs every tool in a container with no network and sends the real output back to the model. The code also limits what the model can ask for: 3 tool calls per turn, no repeat of a call that already worked, and 2 GB of memory per container.

## Where it stands

- Done: the analyser image, report parsing, the CASTLE score, the agent loop, the four agents, and tests that run without a GPU.
- Not done: no model has run yet. Next is a pilot on 25 programs (one per bug type), then all 250.

## Where to look

- `README.md`: architecture diagram, commands and limits.
- `proposal/proposition.tex`: the full plan, in French, for the course tutor.
- `harness/`: the Python code. `loop.py` runs one agent, and `pipeline.py` chains the agents.
