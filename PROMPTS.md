# Prompts

The prompts that shaped this repository, from the Claude Code sessions. They are reworded for clarity and are not verbatim. The analyser image predates this repository: its commits come from c-secure-build and keep their dates.

**Involvement:** the harness design comes from a whiteboard drawn with my tutor, Emmanuel Fleury. Claude Code wrote the initial harness code, agent prompts and revised proposal; I chose the scope and the models. I then reviewed the harness and proposal line by line with Antigravity and fixed the checker evidence path, Infer checker split, stratified pilot selection, sanitizer runtime options, JSON parsing, scoring intervals and temperature control.

## From the whiteboard to a repository

- **Prompt:** Revise the proposal, whose first version did not explain the agent loop. The tutor asks for one dedicated agent per task, as on the whiteboard, close to an LLM council. Check that the setup matches.
- **Prompt:** Check that every file the proposal relies on is tracked in the repository. The tutor pointed out that the agent loop had no `.md` prompt files.
- **Whiteboard:** CASTLE, tools, triage, verifier, checker, editor/writer, `REPORT.md`, a box for rejected findings, and the models Qwen3.5:9b and Gemma4:e4b. My notes: running the first four stages is enough to start, the tutor leaves the position of the agent loop open, possibly between verifier and checker, and the diagram should follow CASTLE's style.
- **Prompt:** Run the models locally first to measure real token usage, then consider Gemini 4 Hydrogen. Keep the whole setup easy to reproduce on one machine, possibly with our own Python loop.
- **Prompt:** Assess whether this work belongs in c-secure-build, which only runs a few checkers on a small shell with planted bugs, or needs its own repository.
  - **Result:** this repository.
- **Prompt:** Write the updated proposal in its own repository, without implementing it yet.
  - **Result:** the model runs were stopped at that point, and only the code the proposal cites was kept.
- **Prompt:** Find solid research on agentic pipelines, especially for C code. Document the papers worth drawing on, with quotes.
  - **Result:** `docs/related-work.md`.

## Strict loop rules

- **Prompt:** Review the Numerics project and enforce strict rules in the agent loop, with the smallest change that achieves it.
  - **Result:** Claude Code moved the loop's conventions into code with a test each: header check, 3 tool calls per turn, no rerun of an identical call, error replies for malformed calls, memory and process caps on tool containers, triage lines bounded to the program and one bug per line.
  - The same pass found that unparsed answers of the model-alone condition were not counted as invalid, and fixed it. A code review then found holes in these rules, fixed in the same branch.
- **Prompt:** Remove all dates from the documents.
  - **Result:** dates were taken out of the proposal and the docs. Commit dates stay in the git history.

## Spec check and cleanup

- **Prompt:** Check the repository against the tutor's specification, remove unused code, and turn the one-page summary into the README, with a diagram in the style of CASTLE.
  - **Result:** the writer's report was only kept in the run JSON, so the harness now writes `REPORT.md`, as on the whiteboard.
  - Claude Code removed the unused Antigravity smoke test and the unused per-CWE counts above 1, and merged the two copies of the model call code.
  - The README has a Mermaid diagram laid out like the CASTLE framework figure.

## Analyser image CI

- **Prompt:** The analyser image job fails on 503 errors from snapshot.ubuntu.com. Check that the snapshot server responds, rerun the job and monitor it.
  - **Result:** the 503 was gone, but the job then failed on missing pinned versions. Reproduced locally: `apt-get update --snapshot` only applied the snapshot to that update, so every install resolved against the live archive and broke when the archive moved on. The snapshot now goes in the apt config, with a test.
- **Prompt:** Check the calendar for pending maintenance on this project and carry it out.
  - **Result:** the calendar held the rerun of this job, which had failed again on 500/503 answers for single `.deb` files, after apt's default retries ran out. apt now retries each file 10 times, with a test.
- **Prompt:** Remove Frama-C if it complicates the build. The image must stay light and easy for others to reproduce.
  - **Result:** Frama-C was the only analyser built from source with opam, which made every image build take most of an hour. Claude Code removed it from the image, the scripts, the parser and the proposal: 6 tools and 7 runs remain.
