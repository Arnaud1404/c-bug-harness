# Plan: the harness without its checker, on new programs

Written on 24 December 2026, before any code of the condition and before any model run on these programs. The dataset, the order of the comparisons and the sample size were chosen by Arnaud Gomes the same day. A later change goes in a dated section at the end, with its reason.

## Question

The report ends on an analysis made after the results: stopped after the verifier, the harness has almost the same F1 (0.62) as with Qwen4 as checker (0.63), with more false positives. All 250 CASTLE programs have been used, so this needs other programs. The vote is the baseline that a harness should beat.

What the published records give on the 225 held-out CASTLE programs, computed after the fact:

| Condition | TP | FP | Precision | Recall | F1 |
|---|---|---|---|---|---|
| N: harness without checker | 76 | 33 | 0.70 | 0.56 | 0.62 |
| C: full harness, Gemma as checker | 59 | 18 | 0.77 | 0.44 | 0.56 |
| E: vote over three passes with warnings | 74 | 45 | 0.62 | 0.55 | 0.58 |

- N minus C on F1: +0.07 (interval 0.00 to +0.15). On precision: -0.07 (-0.12 to -0.01).
- N minus E on F1: +0.04 (-0.04 to +0.13).
- The gain over C comes mostly from the CWEs that sanitizers cannot observe (+0.14, against +0.03 on the others). The new test therefore keeps both kinds.

## Conditions

- **C**: `harness --no-report`, temperature 0, with the agents, prompts, limits, model and server of `protocol-v4-freeze`.
- **N**: computed from the records of C, without a model call. It keeps every triage bug that the verifier did not refute, or answer unreadably, in round 1. Round 2 is left out because the checker asks for it, so N is not the `verifier` stage of the records (they differ on 1 of the 225 programs).
- **E**: `vote` over three new passes of `llm-warnings` at default sampling, rule unchanged.
- C, N and E read the same analyser findings. The checker replay with Qwen4 is not part of this test.

## Dataset: Juliet C/C++ 1.3.1

| Fact | Value | Read in |
|---|---|---|
| Source | [NIST SARD test suite 116](https://samate.nist.gov/SARD/test-suites/116), 11 August 2022, 671 MB | suite page |
| Pin | SHA-256 `331b288f17ea95076d76e7bcc1d0e307f9e78241b16e744340213c8e2986919a`, checked on the download | suite page, archive |
| Size | 64,099 C and C++ cases, each with a bad and a good version in one file | suite page, archive |
| Licence | public domain. The statement is on the page of [version 1.3](https://samate.nist.gov/SARD/test-suites/112), which 1.3.1 corrects in 28 cases | suite pages |
| Labels | CWE and line in a SARIF manifest per case, from the template that generated the code | archive |
| Known label errors | 28 cases corrected in 1.3.1, and some CWE-122 cases whose buffer is on the stack | suite page, [Klieber et al.](https://arxiv.org/abs/2607.09979v1) |
| CWEs of CASTLE | 11 of the 25 usable, and 7 more that CASTLE lists as their parents or children | archive, `CASTLE-C250.json` |

Feasibility was measured on 24 December 2026 with a throwaway converter, in the analyser image, without network. It split 140 cases of 32 CWEs into 140 bad and 140 good programs.

- All 280 build with the flags of the verifier.
- That converter kept the `rand()` sources (10 of the 140 cases), which the rules below leave out.
- 63 of the 140 bad programs give a sanitizer report on one of three generic inputs, 60 of them without any input.
- 138 of the 140 good programs give none. The other 2 are CWE-843, which is left out.
- On 6 converted programs, the seven analyser runs all finished, in 3 to 12 s per program.
- Converted programs have 45 to 238 lines, median 68, against 7 to 164 and a median of 29 for CASTLE.

### Contamination

- Juliet 1.3 dates from 2017 and Gemma 4 has a [training cutoff of January 2025](https://ai.google.dev/gemma/docs/core/model_card_4), so the model has probably seen it. The model card does not list its code sources.
- Renaming is not enough. [Klieber et al.](https://arxiv.org/abs/2607.09979v1) (Section 6) strip comments and telling names, and o4-mini still finds the exact functional variant of 68% of the programs. The smaller gpt-oss-20b does so for 10%.
- C, N and E use the same model, so this affects all three. It can still shrink a gap by making the programs easy, and it rules out any claim about an absolute detection rate.
- The same study finds that agreement between runs is enough on Juliet. The vote may therefore be close to its ceiling, which the calibration checks.

### Datasets not used

| Dataset | Pin | Size and licence | Labels | CWEs shared with CASTLE | Compiles alone, sanitizers |
|---|---|---|---|---|---|
| NIST C suite v2, [100](https://samate.nist.gov/SARD/test-suites/100) bad and [101](https://samate.nist.gov/SARD/test-suites/101) good | SHA-256 `423f20e8...`, `19b7059d...` on the pages, checked | 102 bad and 102 good, licence stated in some files only | CWE and line. 6 good programs give a sanitizer report | 46 of the 102 bad programs | 187 of 204 build, 71 full pairs. 56 bad programs give a report |
| [Taxonomy of buffer overflows](https://samate.nist.gov/SARD/test-suites/89) | SHA-256 `79ab9203...` on the page, checked | 1,164 programs, 291 clean, no licence on the page | CWE and line | None directly: overflows only | One file each, not measured |
| [Toyota ITC](https://github.com/regehr/itc-benchmarks) | commit `7bfb56a` | About 600 marked defects in C, BSD | Line in a comment, type of defect, no CWE | Not mapped | No: one `main` for all files |
| [FormAI-v2](https://github.com/FormAI-Dataset/FormAI-dataset) | commit `0056a74` | 331,000 programs, MIT | Line, given by ESBMC | Not measured | Yes by its README, sanitizers not measured |
| [SV-COMP](https://gitlab.com/sosy-lab/benchmarking/sv-benchmarks) | tag `svcomp26`, commit `7efe28d` | Licence per directory | One verdict per property, no line | No CWE | Not measured |
| [Codeflaws](https://github.com/codeflaws/codeflaws) | commit `aefae75` | 3,902 defects in contest programs, MIT | Buggy and accepted versions, no CWE or line in its README | No CWE | Not measured |

- NIST C suite v2 is hand-written, but 71 pairs show only a very large gap. It is the best second check later.
- The taxonomy holds one kind of bug, so one cluster for the bootstrap.
- Toyota ITC puts many defects in each file, so each function would have to be extracted.
- The labels of FormAI-v2 come from ESBMC, one of the analysers that feed triage and the vote. Its README describes no fixed version of the programs.
- SV-COMP and Codeflaws would need lines and CWEs added by hand.
- Contamination: all of these except part of SV-COMP were public before the cutoff of Gemma 4. The tag `svcomp26` is from February 2026, but most of its programs may be older. Nothing was measured on Gemma.

No public set of small C programs that compile alone, with labelled bugs and clean versions, was found after the cutoff of January 2025, apart from CASTLE (March 2025). The search used Gemini on 24 December 2026, so a set may have been missed.

## Programs

- **CWEs (26)**: 78, 134, 190, 253, 369, 401, 415, 416, 476, 617 and 835 are in CASTLE. 121, 122, 124, 126, 127, 400 and 680 are parents or children of a CASTLE CWE. 191, 194, 195, 197, 252, 457, 590 and 690 are new, chosen by hand: conversions, unchecked returns, uninitialised or misused memory. Juliet CWEs about code quality, such as unused variables or constant conditions, are left out.
- **Eligible cases**: one C file, at least 3 functional variants in the CWE. Left out: Windows and `wchar_t` variants, input from a socket, a file, the environment or `rand()` (the verifier can only give arguments and standard input), and flow variant 12, whose path is random. This leaves 10,492 cases. CWE-680 has 3 variants. Among the other CWEs that CASTLE uses or lists as parents or children, only CWE-666 reaches 3, and its cases all open a socket.
- **Test set (260)**: 6 bad and 4 good programs per CWE, the 60/40 split of CASTLE, drawn with seed 0. Each program comes from a new functional variant while there are any left, then from another flow variant. No case gives both its versions, except in CWE-835, which has 6 cases in all.
- **Calibration set (50)**: 1 bad and 1 good program for each CWE except 835, from one functional variant that then leaves the test set.
- **Conversion**: the other version is deleted from the source and not only disabled by a macro. Comments go, names that contain the CWE, `good`, `bad` or a source and sink code are replaced, strings included, and the few support functions used are copied into the file. The label line follows its statement. A label on a comment, as in some CWE-401 cases, moves to the next line of code.
- A good version often holds several correct functions, one per way to fix the bug. In the feasibility test, good programs were longer than their bad version in 136 of 140 cases (median 86 lines against 60), which hints at the label and leaves more room for false positives. The converter keeps one of these functions, drawn with seed 0. This step is not tested yet.
- Two programs with the same converted text cannot both be drawn.

## Primary result

F1 with the CASTLE rule (`castle.judge`), on the 260 programs. 95% percentile bootstrap over the 26 CWEs, 10,000 draws, seed 0 (`harness.stats`). The order is fixed:

1. **N minus C.** Interval above 0: removing the checker improves the F1 of this harness on new programs. Below 0: the checker is worth keeping. Including 0: the question stays open.
2. **N minus E**, tested only if step 1 is above 0. Interval above 0: the harness without checker beats the vote. Below 0: the vote is better. Including 0: the data do not show that the harness is worth more than three calls.

- If step 1 is not above 0, N minus E is printed without a claim.
- The fixed order keeps the error rate of the two claims at that of one test.
- An open interval does not mean that the conditions are equal.
- Precision and recall are printed next to each F1. A better F1 with more false positives is described as such.
- The result is reported whatever it is, with no extra pass or program added to close an open interval.

Secondary, without a claim: the same gaps on precision, the CWEs of CASTLE and their relatives against the 8 new ones, the CWEs whose bugs sanitizers can report against the others, each gap without one CWE in turn, line-exact recall, C against E, and calls and tokens per condition.

## What the size allows

Method: that of `scripts/simulate_power.py`, on F1. Simulated programs are drawn from the paired results of N, C and E on the 225 CASTLE programs. In "same in a CWE", each simulated CWE copies one of CASTLE. In "independent", programs come from any CWE. Larger gaps are made by correcting a share of the answers of N. 600 simulations of 26 CWEs with 10 programs, 400 bootstrap draws each.

| True gap with C | True gap with E | Step 1 shown | N minus E shown alone | Both steps shown |
|---|---|---|---|---|
| +0.07 (seen on CASTLE) | +0.04 (seen on CASTLE) | 43 to 85% | 17 to 23% | 9 to 20% |
| +0.10 | +0.08 | 78 to 99% | 36 to 58% | 31 to 57% |
| +0.14 | +0.11 | 96 to 100% | 66 to 88% | 64 to 88% |

- The first figure is "same in a CWE", the second "independent".
- Step 1 has a fair chance of an answer. If the gap with the vote is what CASTLE showed, step 2 will probably stay open.
- Without any true gap, 300 simulations exclude 0 in 6 to 12% of cases and not 5%. The report must repeat this.
- With 520 programs, a gap of 0.12 with the vote is shown in 76 to 98% of cases, against 66 to 89%, for twice the time.
- The simulation assumes that Juliet behaves like CASTLE, which the calibration can only check roughly.

## GPU time

From the seconds in the records, for C and the three passes of E. N costs nothing more.

| | Seconds per program | Test (260) | Calibration (50) | Total |
|---|---|---|---|---|
| Full clock (C from the v3 pilot, E from its late run) | 32 + 29 | 4.4 h | 0.8 h | 5.3 h |
| Capped clock (C and one pass of `llm-warnings` from the held-out night) | 44 + 47 | 6.6 h | 1.3 h | 7.9 h |

- The clock is read from the pace of the records: 99 and 118 tokens per second at full clock, 64 and 66 when capped.
- The capped estimate of E is three times its one capped pass, because the vote itself ran at full clock.
- Cooling pauses are not included. Longer programs or more triage bugs than on CASTLE would add time: the calibration gives the real pace.
- The analysers run before, on the CPU: about 15 to 60 minutes for the 310 programs, one at a time.

## Steps

1. Write and test the code below, then tag it. No prompt, limit or rule changes.
2. Run the analysers, then C and E on the calibration set.
3. Go on only if all four hold: every program builds, F1 is at most 0.90 for both N and E, fewer than 10% of the answers of each condition are unreadable, and the projected time fits the night. Otherwise stop, record why here, and choose again. Nothing is tuned on the calibration set.
4. Run C, then the three passes of E, on the 260 programs. Nothing is scored before the last record. A condition without its 260 records is reported as not run.
5. Read by hand all false positives of N, blind to the program's label, up to 30 drawn with seed 0. The scores do not change.

## To write before the run

- **Converter** from the pinned archive to the JSON format of CASTLE, with its tests: `main` and support code, label lines, no telling word left, the draw, and IDs that cannot match a CASTLE ID in `runs/raw/`.
- **Prompt**: the converted set carries the `prompt` field of CASTLE unchanged, because `llm-warnings` reads it.
- **Pin**: the archive checksum in the fetch script, and a checksum of the converted set that `castle.require_pinned` verifies. Today it accepts any directory without `.git`.
- **CWE relations**: 15 of the 26 CWEs are not in the `cwes` table of CASTLE, and `castle.judge` fails without them. Their parents and children come from one pinned MITRE release, by the rule of CASTLE, and are fixed before the calibration.
- **Sanitizer-observable CWEs**: a list for the new CWEs, for the secondary split only.
- **Selection**: `--pilot` and `--exclude-pilot` pick one program per CWE by the CASTLE rule. The runs, scores and statistics need the calibration and test sets above.
- **`no-checker`** in `harness/controls.py` and `harness/run.py`, on the model of `sanitizer-rule`, with a test on a bug refuted in round 2.
- **Power script**: the simulation above, committed with the code.

`harness.stats --compare` already prints the F1 and precision gaps with their intervals.

## Limits known in advance

- The 26 CWEs are not fully independent: 5 are buffer errors and 6 are integer errors. The interval may be too narrow.
- Juliet programs come from templates. A result there says little about real C code.
- 60 of 63 observable bugs crash without any input, so the verifier has less to do than on CASTLE. This may favour N and C over E.
- Some analysers may have been tuned on Juliet. All three conditions read their findings, so this helps them all.
- N and C share their triage and first verifier pass. Their gap measures the checker and its retry, not two independent runs.
- C runs once, at temperature 0. The interval covers the choice of CWEs, not the variation between runs.
- CASTLE accepts a finding on the right line or with a related CWE. The CWEs of Juliet are often close to each other, so a finding on the wrong line may count.

## 24 December 2026: code written, before any model run

The code listed above exists. No model has read these programs. The conditions, the order of the comparisons and the sizes have not changed.

| Item | Where |
|---|---|
| Condition N | `controls.no_checker`, `python -m harness.run no-checker` |
| Archives and their checksums | `datasets.lock`, `scripts/fetch-juliet.sh` |
| Converter and draw | `harness/juliet.py`, tests in `tests/test_juliet.py` |
| Checksum of the converted set | `castle.JULIET_SHA256`, `6299d9a1d44a98daa77cff93a550ebd5a40559a8bdfbf704e93d9ab1162d3d15` |
| Calibration and test sets | `--pilot` and `--exclude-pilot`, from the `set` field of each program |
| Simulation | `scripts/simulate_checker_power.py` |

Choices that the plan left open:

- **CWE relations**: [MITRE CWE 4.16](https://cwe.mitre.org/data/xml/cwec_v4.16.xml.zip), `ChildOf` links of all views. This rule gives the 25 entries of CASTLE exactly. Version 4.15 does too, but 4.17 to 4.19 do not.
- **Sanitizer-observable CWEs**: 121, 122, 124, 126, 127, 191, 194, 195, 590 and 680, added to those of CASTLE.
- **Clean programs**: `main` calls the drawn correct function directly. The Juliet function that calls all of them is dropped, because it told clean programs from the others.
- **Same text**: a case whose converted text is already drawn is skipped for the next one. Several CWE-680 variants share their good version.

Measured on the 310 programs, in the analyser image, without network:

- All 310 build with the flags of the verifier, so the first condition of step 3 holds.
- None of the 129 clean programs gives a sanitizer report on three generic inputs. 82 of the 181 bad ones do, 79 of them with an empty line as only input.
- The label line holds the same statement as in the original case for the 181 bad programs. In 5 of them the label was on a comment and moved.
- Bad and clean programs have about the same length: median 54 and 55 lines.
- Some hints stay, because they belong to the Juliet templates. Code that never runs prints `Some string` in 46 of the 129 clean programs and 13 of the 181 bad ones. Reading standard input is more common in bad programs (62 against 11). C, N and E all see them.

The committed simulation is a new version of the one used above, with other random draws. For 260 programs and the gaps seen on CASTLE, it shows step 1 in 42 to 87% of cases and both steps in 8 to 23%. Without a true gap, 6 to 8% of the intervals exclude 0. The conclusions above do not change.

Before the run: tag the code, then start the calibration.

## 25 December 2026: reading rules, written during the run

Written after a review of the code at `protocol-v5-freeze`. At 07:20, C had 88 of its 260 records and the vote had none. Nothing had been scored, and no finding or label had been read. Only the number of records, the exit codes and the timeouts of the tool runs had been counted. The conditions, the order of the comparisons and the sizes do not change.

### What step 1 can say

- C is always a subset of N: the checker only sees bugs that the verifier left standing in round 1. N therefore has at least as many true positives and at least as many false positives as C.
- By algebra, N has the better F1 as soon as the share of real bugs among those removed is above F1(C) / 2. On CASTLE that share was 53% (17 of 32) and the threshold 28%.
- An interval above 0 therefore means "this checker rejects too much for F1". It does not mean that the checker has no information, and the report must not say so.
- Secondary, without a claim: the F1 of C against a filter that removes the same number of findings from N at random, 1,000 draws, seed 0. On CASTLE the random filter had a median F1 of 0.51 and the checker 0.56.
- The McNemar p-value printed for N minus C is not quoted, because one of its two counts is 0 by construction.
- An interval "excludes 0" on its unrounded bounds.

### The false-alarm rate of step 1

- The simulation without a true gap swaps N and C in half of the CWEs. In a swapped CWE, C can have more findings than N, which cannot happen.
- The figure of 6 to 8% therefore does not describe step 1. No other figure replaces it yet, and the report must say so. The simulation of N against E is not concerned.

### Unreadable answers and server errors

- An unreadable answer counts as no finding, as in the frozen code. The number of programs concerned is given for each condition, out of 260.
- The run already tries again a program that fails on a server error. If the same program gets the same HTTP 5xx error 3 times, it counts as an unreadable answer and the condition is still reported. A timeout caused by a pause of the machine does not count as one of the 3.
- If an unreadable answer crashes the parser, by deep nesting or by a very long number, the fix treats it as unreadable. The fix and the programs concerned are listed here.

### Cost

- Conditions are compared on calls and tokens, not on seconds. The run was slowed down and paused to keep the machine quiet, and the seconds of N include tool runs of round 2 that it does not use.

## 25 December 2026: scoring code, written before any result is read

The run is paused with 95 of the 260 records of C. None has been scored or opened. This code was tested on the published CASTLE records and on synthetic ones. The run itself keeps the code of `protocol-v5-freeze`.

| Rule above | Command |
|---|---|
| Same HTTP 5xx error 3 times on one program | `python scripts/record_failure.py LOG RUN_DIR ID` |
| Condition N, then E | `python -m harness.run no-checker`, `python -m harness.run vote` |
| Step 1, step 2, unreadable answers per condition | `python -m harness.stats --compare` |
| Random filter | `python -m harness.stats --random-filter` |
| Step 5, blind reading of 30 false positives | `python scripts/second_reading.py no-checker-packet` and `no-checker-join` |

- **Server errors**: the run stops after 3 failures on one program. `record_failure.py` finds the 3 identical errors in the log, then writes the record of an unreadable answer, with the error in its `failure` field. The run then starts again and skips this program. A program without a record still stops the scoring.
- **Findings removed**: the random filter removes as many findings as separate N from C. On CASTLE that is 33: 31 rejected by the checker and 2 dropped by the verifier in the second round. It is not the 32 above, because one of them is a second match on a bug already counted. Each draw is judged again with `castle.judge`.
- **Check on CASTLE**: median F1 of 0.51 for the random filter (95% of draws from 0.47 to 0.55), 0.56 for the checker, as in the review.
- **Still open**: the parsers now treat a looping answer as unreadable, but the run does not have this fix. If such an answer stops the run, the record made with the fix has another commit, and `harness.stats` refuses to mix the two. The way to accept it must be written here before the scoring.

After the last record, copy the runs `harness/gemma4-e4b-v5-test-t0` and `llm-warnings/gemma4-e4b-v5-test-v1` to `v3` into `runs/` of the checkout that scores, and the converted set into `data/juliet/converted`. Then:

```bash
export CASTLE_DIR=data/juliet/converted
C=harness/gemma4-e4b-v5-test-t0 N=no-checker/gemma4-e4b-v5-test-t0 E=vote/gemma4-e4b-v5-test
P=llm-warnings/gemma4-e4b-v5-test
python -m harness.run no-checker --label gemma4-e4b-v5-test-t0 --from $C --exclude-pilot
python -m harness.run vote --label gemma4-e4b-v5-test --from $P-v1 $P-v2 $P-v3 --exclude-pilot
python -m harness.stats --compare $C $N --exclude-pilot        # step 1
python -m harness.stats --compare $E $N --exclude-pilot        # step 2
python -m harness.stats --random-filter $N $C --exclude-pilot
python scripts/second_reading.py no-checker-packet DIR gemma4-e4b-v5-test-t0
```

## 26 December 2026: results on the 260 programs

The run ended on 26 December 2026 with the 260 records of C and of each pass of the vote, all from the code of `protocol-v5-freeze`. It was paused several times. In C, 4 calls timed out on 25 December and their programs were run again. No record of an unreadable answer had to be written by hand. Nothing was scored before the last record.

| Condition | TP | FP | Precision | Recall | Line-exact recall | F1 | Calls | Completion tokens | Programs with an unreadable answer |
|---|---|---|---|---|---|---|---|---|---|
| C: full harness | 68 | 42 | 0.618 | 0.436 | 0.359 | 0.511 | 977 | 835,467 | 1 of 260 |
| N: harness without checker | 88 | 81 | 0.521 | 0.564 | 0.442 | 0.542 | 719 | 609,951 | 1 of 260 |
| E: vote | 77 | 107 | 0.418 | 0.494 | 0.423 | 0.453 | 780 | 912,288 | 8 of 260 |

### Primary result

1. **N minus C on F1: +0.030 (-0.035 to +0.120).** The interval includes 0, so the question stays open: these data do not show that removing the checker improves F1, nor that the checker is worth keeping. Precision falls by 0.097 (-0.157 to -0.026).
2. **N minus E on F1: +0.089 (+0.013 to +0.165).** Step 1 is not above 0, so this gap is printed without a claim, as fixed before the run, although its interval excludes 0. On precision: +0.102 (+0.011 to +0.185).

### Secondary, without a claim

| Gap on F1 | N minus C | N minus E | C minus E |
|---|---|---|---|
| All (260) | +0.030 (-0.035 to +0.120) | +0.089 (+0.013 to +0.165) | +0.058 (-0.037 to +0.145) |
| Sanitizer-observable (170) | -0.048 (-0.080 to -0.014) | +0.066 (-0.022 to +0.150) | +0.114 (+0.015 to +0.210) |
| Others (90) | +0.250 (+0.048 to +0.494) | +0.142 (-0.028 to +0.288) | -0.108 (-0.311 to +0.088) |
| CASTLE and relatives (180) | -0.012 (-0.074 to +0.083) | +0.097 (-0.007 to +0.194) | +0.108 (-0.014 to +0.217) |
| New CWEs (80) | +0.151 (+0.004 to +0.364) | +0.064 (-0.039 to +0.165) | -0.087 (-0.228 to +0.022) |

- N and C separate by kind of CWE. The checker costs 16 of its 20 lost bugs on the CWEs that sanitizers cannot observe, and helps F1 on the others.
- The checker removes better than chance: the random filter, which removes the same 60 findings, has a median F1 of 0.430 (95% of draws from 0.385 to 0.474) against 0.511 for C. 1 draw of 1,000 does as well.
- Without one CWE in turn, N minus C stays between +0.004 and +0.041 and its interval always includes 0. N minus E stays between +0.075 and +0.105, and its interval includes 0 only without CWE-835.

Commands: those of the section above, `python -m harness.stats --compare $E $C --exclude-pilot` and `python scripts/no_checker_details.py`.

Not done: step 5, the blind reading of 30 of the 81 false positives of N. The records are not published yet.

## 26 December 2026: replay of the checker with Qwen4, rules written before the run

An addition decided by Arnaud Gomes after the results above were known. The plan left this replay out of the test. It is exploratory: it changes neither the primary result nor its reading, and no claim comes from it.

- **Question**: step 1 stayed open with Gemma as checker. Does the harness score better with a larger model in that role, on the same bugs and the same evidence?
- **Condition Q**: `checker-replay` with Qwen4 35B-A3B on the records of C, temperature 0, reasoning budget 1,024, code and prompts of `protocol-v5-freeze`. It asks again for the last checker decision of the 169 bugs that reached the checker. Only `accept` keeps a bug.
- **Gaps on F1, precision next to each**: Q minus C, then Q minus N, with the bootstrap of the primary result. Both are printed whatever they are, without a claim, split by sanitizer-observable CWEs.
- **Also printed**: Q against a random filter of N that removes as many findings, and the number of programs with an unreadable answer.
- **Limits**: Qwen4 changes the model and its size together, so a gain would not say which one matters. Q has no second round: a `retry` drops the bug, while C could check it again. One pass, on programs whose results for C, N and E are already known.

## 26 December 2026: results of the replay with Qwen4

The 260 records come from the code of `protocol-v5-freeze`, with no failed call. Qwen4 answered 169 times, once per bug, in 65 minutes. It accepted 112 bugs, rejected 48 and sent 8 back, which drops them. One answer was unreadable. Exploratory, without a claim, as fixed before the run.

| Condition | TP | FP | Precision | Recall | Line-exact recall | F1 | Programs with an unreadable answer |
|---|---|---|---|---|---|---|---|
| C: Gemma as checker | 68 | 42 | 0.618 | 0.436 | 0.359 | 0.511 | 1 of 260 |
| N: no checker | 88 | 81 | 0.521 | 0.564 | 0.442 | 0.542 | 1 of 260 |
| Q: Qwen4 as checker | 75 | 37 | 0.670 | 0.481 | 0.385 | 0.560 | 2 of 260 |

| Gap | Metric | All (260) | Sanitizer-observable (170) | Others (90) |
|---|---|---|---|---|
| Q minus C | F1 | +0.048 (-0.013 to +0.127) | -0.002 (-0.056 to +0.047) | +0.207 (+0.045 to +0.432) |
| Q minus C | Precision | +0.051 (-0.012 to +0.120) | +0.037 (-0.040 to +0.120) | +0.181 (+0.022 to +0.536) |
| Q minus N | F1 | +0.018 (-0.043 to +0.068) | +0.046 (-0.013 to +0.098) | -0.042 (-0.189 to +0.068) |
| Q minus N | Precision | +0.149 (+0.082 to +0.214) | +0.170 (+0.098 to +0.251) | +0.091 (-0.096 to +0.205) |

- On all programs, both F1 intervals include 0: these data do not show that Qwen4 is a better checker than Gemma, nor that it beats no checker.
- Against no checker, Qwen4 removes 44 of 81 false positives and 13 of 88 bugs found. Precision rises, recall falls.
- Against Gemma, it finds 12 bugs that C misses and misses 5 that C finds. 11 of the 12 are on the CWEs that sanitizers cannot observe, where Gemma lost most of its bugs. This split has 90 programs and its intervals are not corrected for the number of gaps read.
- The random filter, which removes as many findings, has a median F1 of 0.433 (95% of draws from 0.390 to 0.479). No draw of 1,000 reaches Q.

Commands: with `Q=checker-replay/qwen4-v5-test-t0`, `python -m harness.stats --compare $C $Q --exclude-pilot`, the same with `$N` first, `python -m harness.stats --random-filter $N $Q --exclude-pilot`, and `python -m harness.score --exclude-pilot` for the scores of Q.
