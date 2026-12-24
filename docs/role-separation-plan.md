# Plan: does separating the roles help?

Written on 24 December 2026, before the code of the new conditions, then completed the same day with their exact rules. No model has run them yet. The published evidence is in `docs/related-work.md`, "Separate roles or one agent".

## What is missing

No condition isolates the roles today. `llm` and `llm-warnings` are single calls without tools. `harness` adds tools, turns, tokens and roles at once: on the pilot, 6 times the prompt tokens of `llm-warnings` and 3 times its completion tokens.

Hypothesis: separate roles help a small model. In the closest controlled study (Luyten et al., December 2026), several agents never beat the same workflow in one context on recent models, and win only on two older or weaker ones, in long document searches. Gemma 4 E4B is far smaller than the models tested there, but CASTLE programs are short, so that gain may not appear. Two studies on small models, on general and financial tasks, favour a vote or one agent with tools (Ferreira et al., Wang and Brorsson). No study found answers the question for bug detection in C, so a null or negative result is possible and will be reported.

## Conditions

GPU time is estimated from the pilot for the 225 held-out programs, cooling pauses excluded.

| | Condition | What it isolates | GPU |
|---|---|---|---|
| A | `llm`: Gemma 4 E4B alone | reference | 0.4 h |
| B | `llm-warnings`: one call with the analyser warnings | the warnings | 0.5 h |
| C | `harness`: the current loop, unchanged | | 1.8 h |
| D | `solo`: one agent, one conversation, with the warnings, tools and rules of C | C against D: the separate roles | about 2 h |
| E | `vote`: B three times at default sampling, majority per line | C against E: the whole harness or compute alone | 1.5 h |
| F | C with Qwen4 35B-A3B as checker | F against C: another reviewer, also a larger one | about 0.7 h |
| G | First verifier pass of C, then a fixed rule instead of the checker: keep a bug only if a sanitizer report names its line | G against C: the checker or a rule without a model | none |

- D gets its reasoning back at each turn, which the chat template of Gemma renders (checked on the server before the pilot). In C each role receives the conclusions of the previous one, so without this D would also lose its memory, and C against D would not isolate the roles.
- D reviews its own bugs, and the code keeps only those it marks `accept`, as it does with the checker of C. This was added after the second pilot pass, where D listed lines whose own reason called them safe.
- D has 12 turns, and the same 3 tool calls per turn as C. All its tool outputs share one context of 16,384 tokens. A conversation that overflows it counts as an unreadable answer, and the number of these is reported.
- E drops low-severity findings first, as the CASTLE score does. Each pass then has one vote per line, and a line needs 2 of the 3. Its CWE is the one most passes give, the first pass deciding a tie. Two passes that place one bug on neighbouring lines do not add up.
- G reads the runs of the verifier: any stack frame or error line of a sanitizer report, or a failed assertion, must name the exact line. A bug that the verifier refuted in the first pass stays out.
- G was tried on the v3 pilot records while it was coded: on the 12 sanitizer-observable programs it keeps 5 of the 6 bugs that C finds, without its false positive. The rule was not changed after that. The vote was tried on the 3 sampled passes of A (F1 0.79, against 0.71, 0.77 and 0.83 for the passes), and was not changed either.
- G is computed from the records of C, on the CWEs that sanitizers can observe. The other CWEs have no report to read. It stops at the first pass, because the second one exists only when the checker asks for it.
- F changes the model and its size together, so a gain would not show that diversity is the cause.
- Only C against D targets the roles. E has no tools and runs at default sampling, while C runs at temperature 0.
- Three passes of B produce about as many completion tokens as C. The turn limit of D is set on the pilot to come close to it, but it is a ceiling: D may answer earlier. Its real tokens are reported, and the comparison is not called matched if they differ. Prompt tokens are not matched: E reads about half as many as C. They are reported with the number of calls.
- F replays the last checker decision of each bug on the evidence recorded in C, so the two models never share the 8 GB of the GPU. Only `accept` keeps a bug. The result with `retry` counted as `accept` is reported too.

## Steps

1. Done: `solo`, `vote`, `checker-replay` and `sanitizer-rule` in `harness/run.py`, tested against the scripted server. The stock Qwen4 files are pinned in `models.lock`.
2. Check that the chat template of Gemma renders the reasoning sent back to D. Run D, E and F on the 25 pilot programs, and fix the turn limit of D.
3. Read the pilot false positives by hand, to see how many are real weaknesses that CASTLE does not label.
4. Amend `docs/analysis-plan.md`, with a date, before any Gemma run on the 225 programs: C against D on F1 and precision, all CWEs, bootstrap by CWE. The primary result already fixed there does not change. Tag `protocol-v4-freeze`.
5. Run the 225 programs, in several sessions.
6. Write the results and the conclusion of the report.

## Limits known in advance

- One pass is not enough for a small effect: in the simulations of `docs/analysis-plan.md`, a true precision gap of 0.10 excludes 0 in 22 to 39% of cases, a gap of 0.20 in 60 to 86%.
- The analyser scores and two Claude Sonnet runs on the 225 programs were read before this plan.
- The roles of C were tuned on the pilot, `solo` will be tuned less. Both use the same rules, copied from the three prompts, to limit that advantage.
