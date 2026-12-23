# Plan: does separating the roles help?

Written on 24 December 2026, before the code of the new conditions. The published evidence is in `docs/related-work.md`, "Separate roles or one agent".

## What is missing

No condition isolates the roles today. `llm` and `llm-warnings` are single calls without tools. `harness` adds tools, turns, tokens and roles at once: on the pilot, 6 times the prompt tokens of `llm-warnings` and 3 times its completion tokens.

Hypothesis: separate roles help a small model that has to sort many false warnings with little context. No paper read supports this directly. The closest experiment (Tran and Kiela, distractor sentences added to an intact context) keeps the single agent ahead. A null or negative result is therefore a likely outcome and will be reported.

## Conditions

GPU time is estimated from the pilot for the 225 held-out programs, cooling pauses excluded.

| | Condition | What it isolates | GPU |
|---|---|---|---|
| A | `llm`: Gemma 4 E4B alone | reference | 0.4 h |
| B | `llm-warnings`: one call with the analyser warnings | the warnings | 0.5 h |
| C | `harness`: the current loop, unchanged | | 1.8 h |
| D | `solo`: one agent, one conversation, with the warnings, tools and rules of C | C against D: the separate roles | about 2 h |
| E | `vote`: B three times at default sampling, majority per line | C against E: the whole harness or compute alone | 1.5 h |
| F | C with Qwen4 35B-A3B as checker | F against C: another reviewer | about 0.7 h |

- Only C against D targets the roles. E has no tools and runs at default sampling, while C runs at temperature 0.
- Three passes of B produce about as many completion tokens as C. The turn limit of D is set on the pilot to reach the same amount. Prompt tokens are not matched: E reads about half as many as C. They are reported with the number of calls.
- F replays the last checker decision of each bug on the evidence recorded in C, so the two models never share the 8 GB of the GPU. Only `accept` keeps a bug. The result with `retry` counted as `accept` is reported too.

## Steps

1. Build `solo`, `vote` and the checker replay, with tests against the scripted server. Pin the stock Qwen4 file in `models.lock`.
2. Run D, E and F on the 25 pilot programs, and fix the turn limit of D.
3. Read the pilot false positives by hand, to see how many are real weaknesses that CASTLE does not label.
4. Amend `docs/analysis-plan.md`, with a date, before any Gemma run on the 225 programs: C against D on F1 and precision, all CWEs, bootstrap by CWE. The primary result already fixed there does not change. Tag `protocol-v4-freeze`.
5. Run the 225 programs, in several sessions.
6. Write the results and the conclusion of the report.

## Limits known in advance

- One pass is not enough for a small effect: in the simulations of `docs/analysis-plan.md`, a true precision gap of 0.10 excludes 0 in 22 to 39% of cases, a gap of 0.20 in 60 to 86%.
- The analyser scores and two Claude Sonnet runs on the 225 programs were read before this plan.
- The roles of C were tuned on the pilot, `solo` will be tuned less. Both use the same rules, copied from the three prompts, to limit that advantage.
