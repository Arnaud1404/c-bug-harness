# Analysis plan for the 225 held-out programs

Written on 23 December 2026, before any model run on these programs. The analysers had already run on them. A later change goes in a dated section at the end, with its reason.

## Runs

- Model: Gemma 4 E4B `Q4_0`, served by `scripts/serve.sh` at the tag `protocol-v3-freeze`, temperature 0, reasoning budget 1024.
- Conditions: `llm`, `llm-warnings` and `harness`, one pass each, on the 225 programs outside the pilot.
- Agents, prompts and turn limits are those of `protocol-v2-freeze`. No change to them after the first held-out record.
- An answer the pipeline cannot read stays in the results as an empty answer. A program runs again only when the server or Docker failed, and the report says how many did.

## Primary result

Precision of the harness (checker stage) minus precision of the model alone, on the 108 programs of the 12 sanitizer-observable CWEs (65 vulnerable, 43 clean).

- Interval: 95% percentile bootstrap that draws whole CWEs, 10,000 draws, seed 0 (`harness/stats.py`).
- The gap counts as shown when the interval excludes 0. Otherwise the report says that the data leaves the question open, which does not mean the conditions are equal.
- Recall is reported next to it, with McNemar's exact test: a gain in precision paid by fewer bugs found is described as such.

## What the size of the test allows

`scripts/simulate_power.py` estimates how often the interval would exclude 0:

| True gap | 1 pass | 3 passes |
|---|---|---|
| 0.00 (false alarm) | 9% | 8 to 10% |
| 0.05 | 18 to 21% | 31 to 34% |
| 0.10 | 36% | 71 to 73% |
| 0.15 | 61 to 62% | 94 to 98% |
| 0.20 | 80 to 88% | 100% |
| 0.25 | 94 to 98% | 100% |

- One pass is enough for a gap of 0.20. The pilot showed 0.38 on 12 programs, with an interval of 0.00 to 0.67.
- With 12 CWEs the interval is too narrow: it excludes 0 in about 9% of the simulations without any gap, instead of 5%.
- The simulation assumes a recall of 0.75 and a precision of 0.65 for the model alone. The run-to-run share comes from three passes of Gemma alone on 14 vulnerable programs.

## Secondary results, without a claim of significance

- The same gap on the 13 other CWEs and on all 25, F1, line-exact and strict recall, FPR.
- `llm-warnings` against the model alone and against the harness.
- ESBMC alone against the harness: same programs, no model.
- The stage that loses each bug, the causes of rejection, and the cost per true positive.

## Decided after the results

- Two more passes at the default sampling, if the interval includes 0 and the observed gap is at least 0.10. They would be reported apart from the primary result.
