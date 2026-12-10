# Prompts

These are the prompts that shaped this repository, taken from the Claude Code session. Quotes are trimmed and edited for spelling and tone, and the meaning is unchanged. The analyser image predates this repository: its commits come from c-secure-build and keep their dates.

**Involvement:** the harness design comes from a whiteboard drawn with my tutor, Emmanuel Fleury. Claude Code wrote the initial harness code, agent prompts and revised proposal; I chose the scope and the models. I then reviewed the harness and proposal line by line with Antigravity and fixed the checker evidence path, Infer checker split, stratified pilot selection, sanitizer runtime options, JSON parsing, scoring intervals and temperature control.

## From the whiteboard to a repository

- "Fleury detected the AI slop because I didn't clarify the boucle agentique. He wants dedicated skills with separate agents for dedicated tasks, like this picture, and close to an LLM council in the idea. Review the proposition and make sure everything is set up correctly. Semgrep is a bit sloppy, he knows people from Infer, he's not familiar with CodeQL."
- "Also make sure everything is actually in the repo. He flagged me when the agentic loop didn't contain any .md files."
- The whiteboard: CASTLE, tools, triage, verifier, checker, editor/writer, `REPORT.md`, a box for rejected findings, and the models Qwen3.5:9b and Gemma4:e4b. The note: "If we can run the first 4 it's fine. The actual agentic loop, Fleury said we can put it where it's best, maybe between verifier and checker. Inspire yourself from CASTLE's way of doing schematics."
- On the models: "Local to test actual token usage, then we check Gemini 4 Hydrogen." On the loop: "Make it all reproducible simply, even on a local machine, so maybe own Python loop."
- "What does c-secure-build have to do with all that? We only have a few checkers, running on a small shell with planted bugs. Judge if it's worth having a separate repo for that." This led to this repository.
- "Do not implement the actual proposition, just make an updated version in its own repo." The model runs were stopped at that point. Only the code the proposal cites was kept.
- "Find good research about making such agentic pipelines, especially on C code", then "just document which ones are worth taking inspiration from for the build, quote them". This produced `docs/related-work.md`.

## Strict loop rules

- "Check numerics, implement strict rules about the agentic loop, make sure everything is OK", with the smallest change that does the job. Claude Code moved the loop's conventions into code with a test each: header check, 3 tool calls per turn, no rerun of an identical call, error replies for malformed calls, memory and process caps on tool containers, triage lines bounded to the program and one bug per line. The same pass found that unparsed answers of the model-alone condition were not counted as invalid, and fixed it. A code review then found holes in these rules, fixed in the same branch.
- "Remove dates entirely." Dates were taken out of the proposal and the docs. Commit dates stay in the git history.

## Spec check and cleanup

- "Check c bug harness, make sure it follows Fleury's spec, strip all unnecessary code, make the TLDR the README, include a CASTLE-style diagram in it." Against the whiteboard, the writer's report was only kept in the run JSON, so the harness now writes `REPORT.md`. Claude Code removed the unused Antigravity smoke test and the unused per-CWE counts above 1, and merged the two copies of the model call code. The one-page summary became the README, with a Mermaid diagram laid out like the CASTLE framework figure.

## Analyser image CI

- "The analyzer image job fails on 503 errors from snapshot.ubuntu.com. Check the snapshot answers, rerun the failed job, watch it." The 503 was gone, but the job then failed on pinned versions missing. Reproduced locally: `apt-get update --snapshot` only applied the snapshot to that update, so every install resolved against the live archive and broke when the archive moved on. The snapshot now goes in the apt config, with a test.
- "Check agenda for things worth fixing now, go full auto." The calendar held the rerun of this job. The rerun had already failed again on 500/503 answers for single .deb files, after apt's default retries ran out. apt now retries each file 10 times, with a test.
- "Remove Frama-C if it's too complicated, keep it lightweight and simple for others to reproduce." Frama-C was the only analyser built from source with opam, which made every image build take most of an hour. Claude Code removed it from the image, the scripts, the parser and the proposal: 6 tools and 7 runs remain.
