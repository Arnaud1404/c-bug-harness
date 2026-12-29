# Analysis plan for the 225 held-out programs

Written on 23 December 2026, before any model run on these programs. The analysers ran on them the same day, and their findings were not read. A later change goes in a dated section at the end, with its reason.

## Runs

- Model: Gemma 4 E4B `Q4_0`, served by `scripts/serve.sh` at the tag `protocol-v3-freeze` (set after the pilot is rerun on that server), temperature 0, reasoning budget 1024.
- Conditions: `llm`, `llm-warnings` and `harness`, one pass each, on the 225 programs outside the pilot.
- Agents, prompts and turn limits are those of `protocol-v2-freeze`. No change to them after the first held-out record.
- An answer the pipeline cannot read stays in the results as an empty answer. A program runs again only when the server or Docker failed: `harness.run` writes no record then.

## Primary result

Precision of the harness (checker stage) minus precision of the model alone, on the 108 programs of the 12 sanitizer-observable CWEs (65 vulnerable, 43 clean).

- Interval: 95% percentile bootstrap that draws whole CWEs, 10,000 draws, seed 0 (`harness/stats.py`).
- The gap counts as shown when the interval excludes 0. Otherwise the report says that the data leaves the question open, which does not mean the conditions are equal.
- Recall is reported next to it, with McNemar's exact test: a gain in precision paid by fewer bugs found is described as such.

## What the size of the test allows

`scripts/simulate_power.py` estimates how often the interval would exclude 0, in three cases: programs fail independently, the programs of a CWE fail together, or the harness and the model alone also fail on different CWEs.

| True gap | 1 pass: independent | same in a CWE | own per condition | 3 passes: independent | same in a CWE | own per condition |
|---|---|---|---|---|---|---|
| 0.00 (false alarm) | 10% | 11% | 12% | 9% | 11% | 10% |
| 0.10 | 39% | 36% | 22% | 77% | 75% | 25% |
| 0.15 | 66% | 60% | 35% | 96% | 96% | 45% |
| 0.20 | 86% | 83% | 60% | 100% | 99% | 64% |
| 0.25 | 96% | 92% | 72% | 100% | 100% | 87% |

- One pass shows a gap of 0.20 in 60 to 86% of the simulations. A gap of 0.10 will probably stay open.
- More passes help little in the third case, because the 12 CWEs are then the limit. The pilot is too small to tell which case holds.
- With 12 CWEs the interval is too narrow: it excludes 0 in 10 to 12% of the simulations without any gap, instead of 5%. The report repeats this next to the result.
- Assumed: a recall of 0.75 for both conditions, a precision of 0.65 for the model alone. The run-to-run share is a rough estimate from 14 programs.
- The pilot showed a gap of 0.38 on 12 programs, with an interval of 0.00 to 0.67, on the former server.

## Secondary results, without a claim of significance

- The same gap on the 13 other CWEs and on all 25, F1, line-exact and strict recall, FPR.
- `llm-warnings` against the model alone and against the harness.
- ESBMC alone against the harness: same programs, no model.
- The stage that loses each bug, the causes of rejection, and the cost per true positive.

## Decided after the results

- Three passes of both conditions at the default sampling, if the interval includes 0 and the observed gap is at least 0.10. They would be pooled together, without the pass above, and reported apart from the primary result.

## Change of 23 December 2026: cloud model reference

- Claude Sonnet 5.6 ran once on the 225 programs with the prompt of the model alone, from 21:37 to 21:42, and its results were read, by CWE included. Reason: to give a point of comparison outside the study.
- No Gemma run on these programs had started. The runs, the primary result and the frozen agents above do not change, and Sonnet enters none of the comparisons.
- `harness/run.py` now pauses between programs while the GPU is hot. The pause is recorded apart from the program's time and changes no request to the model.

## Addition of 23 December 2026: Sonnet as a warning filter

Written before the run. On the pilot, the harness did not help Claude Sonnet 5.6 (F1 0.58 to 0.59 over 3 passes, against 0.56 to 0.61 alone), because triage added bugs that no analyser reported. Without them, the F1 was 0.79 to 0.81, a rule found after seeing those results. This run tests it on other programs.

- Run: `agents/triage.md` unchanged, one Sonnet call per program, one pass on the 225 programs, effort medium. No verifier, no checker.
- Rule: a bug counts when its `tools` list is not empty in the answer. Nothing else is filtered.
- Main comparison: F1 against the Sonnet pass of 23 December on the same programs, alone and with the CASTLE prompt. Interval: 95% bootstrap over the 25 CWEs, 10,000 draws, seed 0.
- Next to it: precision, recall, the same triage without the rule, and the analysers alone. This reads the analyser scores on these programs before any Gemma run there, and changes nothing in the Gemma runs or their primary result.
- An unreadable answer counts as no finding. A failed call runs again.

## Change of 24 December 2026: controls for the separate roles

Written after the pilot of the controls (`docs/role-separation-plan.md`) and before any Gemma run on the 225 programs. The primary result does not change.

- Runs, at the tag `protocol-v4-freeze`, one pass each unless stated: A `llm`, B `llm-warnings`, C `harness`, D `solo`, E `vote` over three sampled passes of B, F `checker-replay` with Qwen4 35B-A3B on the records of C, G `sanitizer-rule` on the records of C. A, B, C, D and F run at temperature 0. The prompts of A, B and C are still those of `protocol-v2-freeze`. C runs without the final report, as on the pilot.
- Main secondary result: C against D, on F1 and precision, all 25 CWEs, 95% bootstrap over the CWEs, 10,000 draws, seed 0 (`harness.stats --compare`). An interval that includes 0 leaves the question open.
- Next to it, without a claim of significance: C against E (the harness or compute alone), F and G against C (the checker), and B, D and E against A. Each comes with its calls and tokens.
- D was revised twice on the pilot, then frozen. Its limit stays at 12 turns, and no program took more than 4.

| Pilot pass of D | Change | TP | FP | F1 |
|---|---|---|---|---|
| 1 | | 11 | 14 | 0.55 |
| 2 | asked to run the program before it answers | 13 | 17 | 0.58 |
| 3 | the code keeps only the bugs it marks `accept` | 11 | 10 | 0.61 |

- Pilot results of the others, on the same 25 programs: C 9 TP, 1 FP, F1 0.72. E 10 TP, 1 FP, 0.77. F 9 TP, 1 FP, 0.72. G 5 TP, 0 FP, 0.50.
- Tokens are not matched: on the pilot, D wrote 1,951 completion tokens per program, C 3,095 and E 3,045.
- Order, for one night on a laptop: A, C, D, the three passes of E, B, then F. Generation stops at 11:00. E, B and F start only if they should end before that, from the time A took and, for F, from the pilot. A condition without its 225 records is reported as not run, and its partial records are not scored.
- Nothing is scored before generation ends.
- The fans stay in silent mode, which lowers the GPU clock: the seconds are not compared with earlier runs.
- By hand, 3 of the 9 pilot false positives of A, B and C point at a real defect that CASTLE does not label: uninitialised bytes printed in 798-1, a leak when `realloc` fails in 770-7, a logic error in 617-1. The scores keep them as false positives.

## Deviations of 24 December 2026

Written after the results.

- E (`vote`) is not run that night (it ran later, see the last section). Its three passes were estimated from the time of A, measured before the GPU clock was capped for noise. At the real pace, 17.5 s per program, they would have ended after 11:00. The first pass was stopped after a few programs, before any scoring, and its records are neither scored nor published.
- F (`checker-replay`) ran after the other conditions were scored, from 09:26 to 10:11. Its time had been overestimated, so it was first skipped. Its model, prompt and settings were those of the freeze, and its 225 records were written before 11:00.
- The three extra passes planned for an open primary result are not needed: the interval excludes 0.
- Added after the results, and presented as such: the gaps between stages, the primary gap without each CWE in turn, and F against the harness stopped after the verifier. `scripts/heldout_details.py` prints them.
- The false positives were read by Claude, not blind to the condition and without a second reader: all 18 of C, and 15 each for A and D drawn with seed 0. The scores do not change. A finding counts as the labelled bug only when it names the defect: for D, 787-3 only says that `getenv` returns untrusted input, without the overflow that follows.

| Finding read as | C (18) | A (15) | D (15) |
|---|---|---|---|
| real defect that CASTLE does not label | 327-10, 617-7, 770-5, 798-9 | 327-8, 476-6 (twice) | |
| labelled bug, on another line | 674-6, 787-5, 822-5, 822-6 | 415-3, 822-6 | |
| not a defect of the program | 10 | 10 | 15 |

- Run under sanitizers to check: 617-7 aborts on the input `3000000000`, because it defines `NDEBUG` after including `assert.h`, 770-5 loops on a failing `accept`, and 476-6 overflows the stack on `999999999`.
- ESBMC has 6 false positives on these programs. The report gave 4 before, from a count that merged its findings on one line.

## Late run of the vote, 24 December 2026

Written before its first record, and after the results of all the other conditions were known.

- E (`vote`) now runs on the 225 programs: three new passes of B, labels `gemma4-e4b-v4-heldout-v1` to `v3`, at default sampling. The model, server, prompts, warnings and vote rule are those of `protocol-v4-freeze`.
- The 5 records of the pass stopped in the morning stay out.
- The comparisons are those already planned: C against E, and E against A, without a claim of significance. The primary result does not change.
- The result is reported whatever it is. An incomplete pass is reported as not run.
- The GPU clock is no longer capped, so seconds are not compared with the other conditions.

Result, written after the run (12:18 to 14:07, commit `36e1196`, 225 records per pass, nothing scored before the end):

| E on the 225 programs | TP | FP | Precision | Recall | F1 |
|---|---|---|---|---|---|
| all CWEs | 74 | 45 | 0.62 | 0.55 | 0.58 |
| sanitizer-observable | 44 | 9 | 0.83 | 0.68 | 0.75 |

| Gap | CWEs | Precision | F1 |
|---|---|---|---|
| C minus E | all | +0.14 (+0.04 to +0.25) | -0.03 (-0.14 to +0.08) |
| C minus E | sanitizer-observable | +0.03 (-0.06 to +0.13) | 0.00 (-0.12 to +0.13) |
| E minus A | all | +0.10 (-0.02 to +0.22) | +0.02 (-0.07 to +0.11) |
| E minus A | sanitizer-observable | +0.31 (+0.16 to +0.45) | +0.16 (+0.04 to +0.28) |

## Second reading of the false positives, 24 December 2026

Written after all the results. No score changes.

- Scope: all 220 false positives of A, C, D and E on the 225 programs, recounted with `castle.judge` (77, 18, 80 and 45). The first reading covered 48 of them.
- Method: `scripts/second_reading.py` shuffles the programs with a fixed seed and hides the program id, the label, the severity, the votes and the condition. Each finding was first read as real or not, then compared with the label. The verdicts were committed before the conditions were opened.
- Not independent: Claude did both readings. Before the second one it had seen the category totals of the first, and three of its examples: the request `3000000000`, `accept` without `bind`, and the `getenv` finding of D. The program ids were masked.
- Blinding is partial: the message of 16 false positives of D cites a sanitizer, an analyser or a confirmation, and no message of A, C or E does. Two programs also carry their CASTLE number in a comment.

| Finding read as | A (77) | C (18) | D (80) | E (45) |
|---|---|---|---|---|
| real defect that CASTLE does not label | 13 | 4 | 2 | 3 |
| labelled bug, on another line | 9 | 4 | 2 | 6 |
| not a defect of the program | 55 | 10 | 76 | 36 |

- Agreement: the same category for the 48 findings read twice (18 of C, 15 of A, 15 of D), so there is no disagreement to list. With one reader, this shows that the reading is stable, not that it is right.
- The sample of D held none of its 4 real findings (327-3, 770-5, 822-5, 822-6).
- The true positives were not read again. Counting the real findings above as correct would raise the four precisions, but the opposite correction, on true positives accepted for the line or the CWE alone, is unknown.
- Debatable, and read as real: 327-3 (D), because `ciphertext` overflows by one byte from 1,017 characters on while the message calls its size sufficient, and 822-10 (A), because a silent client blocks the server, which can also be seen as a design limit.
- The 6 findings on key files that are too short (4 on 327-8 and 1 on 798-9 for A, 1 on 327-10 for C) depend on the stack: `sscanf` of the image reads up to the next zero byte, past the buffer when it holds none. A separate test crashes on a protected page, but the programs themselves showed no overflow, only a key made of uninitialised bytes.
- Reproduced in the analyser image without network, among others: a file named `x;id` runs `id` in 22-9, one request holds the server of 617-7 for 5 s, and 362-8 deadlocks in 2 runs of 12 when another process sends `SIGUSR1` in a loop.
- `docs/second-reading.tsv` holds each verdict with its reason. `python scripts/second_reading.py table` and `agreement` print the figures above.

Decision rules, fixed before the first finding was read:

1. Real: the mechanism of the message exists in the program as written, and some input, environment or scheduling triggers it with a consequence (undefined behaviour, crash, disclosure, bypass, wrong result).
2. A wrong CWE with a correct message is real. A right CWE with a false mechanism is not.
3. The message must name the defect. "Untrusted input" or "dangerous if modified" is not enough.
4. An allocation used without a check is real.
5. An ignored return value is real only when an invalid value is then used.
6. `atoi` without validation is real only when the value does harm in this program.
7. A block still allocated when `main` returns is not a defect. A leak on a repeated path is.
8. A message that is half true is judged on its main claim.
9. A race or a file attack is real when a second party can act in the setting of the program.
10. Hardening advice is not a defect. A secret in the code or broken cryptography in use is.
11. A real finding is the labelled bug only when it names that bug.

## Addition of 28 December 2026: Qwen4 in every role

Written before any Qwen4 call in these conditions. It is exploratory: the results of all the conditions above are known, the primary result does not change, and no claim comes from this run.

- **Question**: does the harness also help a larger model? F used Qwen4 only as checker, so it cannot separate another reviewer from a better model.
- **Conditions**, on the 225 programs, one pass each at temperature 0: Aq `llm` and Cq `harness` without the final report, with Qwen4 35B-A3B (`UD-IQ4_XS`) in every role. Reasoning budget 1,024, server flags of `scripts/serve-qwen4.sh`, code and prompts of `protocol-v5-freeze`, same analyser findings as C.
- **Pilot first**, on the 25 pilot programs. The run stops if more than 2 of them have an unreadable answer or an invalid call, in either condition. No score of the pilot is used, and nothing is tuned on it.
- **Main gap, the same as the primary result**: precision of Cq minus Aq on the 108 programs of the sanitizer-observable CWEs, with recall next to it. Bootstrap over the CWEs, 10,000 draws, seed 0.
- **Next to it**: the same gap and F1 on all CWEs, Aq minus A, Cq minus C, and Cq minus F. All are printed whatever they are.
- **Reporting**: nothing is scored before the last record. A condition without its 225 records is reported as not run. Unreadable answers count as no finding, and their number is given.
- **Limits known in advance**: the prompts were tuned with Gemma. Qwen4 changes the model and its size together. CASTLE is public since March 2025, so Qwen4 may have seen it. One pass does not measure the variation between runs.
- **Quiet run**: the processor and the GPU are capped and the server is frozen when it warms up, so seconds are not compared. A slow processor could cut off a tested program after its 10 s. The number of tool runs that time out is printed for C and Cq.

### Result, written after the run

| Condition | CWEs | TP | FP | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Aq | all | 124 | 234 | 0.35 | 0.92 | 0.50 |
| Cq after triage | all | 110 | 91 | 0.55 | 0.81 | 0.65 |
| Cq after verifier | all | 110 | 88 | 0.56 | 0.81 | 0.66 |
| Cq | all | 109 | 71 | 0.61 | 0.81 | 0.69 |
| Aq | sanitizer-observable | 64 | 67 | 0.49 | 0.98 | 0.65 |
| Cq after triage | sanitizer-observable | 64 | 17 | 0.79 | 0.98 | 0.88 |
| Cq after verifier | sanitizer-observable | 64 | 16 | 0.80 | 0.98 | 0.88 |
| Cq | sanitizer-observable | 64 | 14 | 0.82 | 0.98 | 0.90 |
| Aq | others | 60 | 167 | 0.26 | 0.86 | 0.40 |
| Cq | others | 45 | 57 | 0.44 | 0.64 | 0.52 |

Gaps with 95% intervals (bootstrap over the CWEs, 10,000 draws, seed 0). Gained and lost count the bugs found by one side only.

| Gap | CWEs | Precision | F1 | Gained | Lost | McNemar p |
|---|---|---|---|---|---|---|
| Cq minus Aq | sanitizer-observable | +0.33 (+0.19 to +0.48) | +0.24 (+0.14 to +0.35) | 0 | 0 | 1.000 |
| Cq minus Aq | all | +0.26 (+0.15 to +0.39) | +0.19 (+0.08 to +0.30) | 3 | 18 | 0.001 |
| Cq minus Aq | others | +0.18 (+0.04 to +0.36) | +0.12 (-0.03 to +0.29) | 3 | 18 | 0.001 |
| Aq minus A | sanitizer-observable | -0.04 (-0.14 to +0.07) | +0.07 (-0.05 to +0.20) | 21 | 0 | < 0.001 |
| Aq minus A | all | -0.17 (-0.25 to -0.09) | -0.06 (-0.15 to +0.04) | 43 | 2 | < 0.001 |
| Cq minus C | sanitizer-observable | -0.04 (-0.12 to +0.07) | +0.15 (+0.05 to +0.26) | 21 | 0 | < 0.001 |
| Cq minus C | all | -0.16 (-0.26 to -0.04) | +0.14 (+0.03 to +0.25) | 51 | 1 | < 0.001 |
| Cq minus F | sanitizer-observable | -0.08 (-0.18 to +0.02) | +0.13 (+0.06 to +0.22) | 21 | 0 | < 0.001 |
| Cq minus F | all | -0.29 (-0.41 to -0.15) | +0.06 (-0.03 to +0.16) | 44 | 1 | < 0.001 |

- **Course of the run**: from 28 December 01:30 to 29 December 12:43, stopped and resumed several times (planned stop times, pauses, and one crash of the model server at 16:12 on 28 December, GPU out of memory, with 398 of 500 records done). Written records were kept, and a program in progress was run again from the start. The processor and GPU speed changed during the run. During the pilot one request timed out and that program was run again. One start stopped after the pilot because of a wrong path in the check script, not because of an answer. The check then passed. All 500 records carry the commit of `protocol-v5-freeze`, the same prompts and the same server build. Nothing was scored before the last record.
- **Checks**: the 25-program pilot had no unreadable answer. The 225 programs had no unreadable answer and no invalid call in either condition. The 10 s limit cut 18 tool runs on 8 programs for Cq, and 11 runs on 9 programs for C.
- **Where the bugs are lost** (all CWEs, Cq): of the 26 missed, triage loses 25, the verifier 0 and the checker 1.
- **Cost**: generated tokens per program are 1,009 for Aq and 2,596 for Cq, and calls per program 1.0 and 5.6. Tokens read and generated per bug found are 2,826 and 22,716, so 8 times more. Durations are not compared.
- **Reading**: the harness also makes a larger model more precise, by about the same amount on the sanitizer-observable CWEs as with Gemma (+0.33 against +0.34), with no bug lost there. Unlike with Gemma, F1 on all CWEs also goes up. 0.69 is the highest F1 of a local model on the 225 programs. The cloud filter has 0.68 on the same programs, and no test compares them. Most of the gain already comes at triage (one call with the analyser warnings), and no interval was computed for the later steps.
- **Limits**: the prompts were tuned with Gemma. Qwen4 changes the model and its size together. CASTLE is public since March 2025, so Qwen4 may have seen it. One pass, and the false positives were not read. The 71 false positives of Cq are 4 times those of C. No vote and no single agent ran with Qwen4, so nothing shows that the gain comes from the separate roles.
