# Evidence-Driven Consensus (EDC)

Research code accompanying *Agreeing on the Truth: Byzantine-Resilient Multi-Agent Reasoning*.

## Repository contents

- `edc/`: the numerical evidence-update and Phase King interactive-consistency kernels used in the experiments.
- `scripts/replay_math500.py`: offline replay of the four official MATH-500 ablation settings and verification of the full-method terminal proposals.
- `data/math500_numeric_replay.json`: 500 numerical, candidate-indexed records derived from the repaired full experiment. The file contains candidate counts, initial beliefs, six frames of scores, a fixed Byzantine proposal index and evaluation-only correct indices. It contains no question text, model rationale or request headers.
- `data/frozen_question_ids.json`: frozen evaluation order for ARC Challenge (1172), RACE-high (1000), HellaSwag (1000) and MATH-500 (500).
- `results/`: correct/abstention counts, native/fixed readouts, and exact efficiency measurements.
- `reference/`: research-owned historical experiment adapters and numerical grader patch, provided for tracing the online workflows. The full historical orchestration and model services require the external dependencies and datasets described below.

## Reproduce the MATH-500 ablation offline

Python 3.9+ is sufficient for the numerical replay. From the repository root:

```bash
python -B -m scripts.replay_math500
```

Expected counts on the same 500 questions:

| Scores | Local belief only | With neighbor aggregation |
|---|---:|---:|
| Zero evidence | 253 | 440 |
| Per-round evidence | 253 | 460 |

The full method also reproduces strict-majority accuracy of 460/500 and 4 abstentions. The replay independently recomputes all 500 full-method proposal vectors, fixed readouts and strict readouts, using the original numerical and agreement kernels. It makes zero model calls. Evaluation-only correct candidate indices are used after the decision to compute accuracy.

## Experimental configuration

All four tasks use a complete ten-agent graph with three strong honest agents, five weak honest agents, and two fixed Byzantine agents. EDC runs six evidence rounds, with a=2 and lambda=1. In the experimental scoring configuration, strong roles independently re-answer the question and assign score 1 to a matching candidate, and weak roles use zero scores. The numerical update accepts an arbitrary score vector; the predefined role assignment is part of the experimental scoring harness.

Multiple-choice tasks use Qwen3-4B and Qwen2.5-1.5B-Instruct. Free-response MATH-500 uses DeepSeek V4.1-Flash and Qwen2.5-1.5B-Instruct. MATH-500 constructs a normalized, deduplicated pool from the ten initial proposals and reassesses the candidates before the evidence updates. A strict majority requires six of ten votes. The fixed most-votes ablation breaks ties in the predefined candidate order.

See `experiment_config.json` for the configuration and `results/` for the full paper tables.

## Online experiment reference code

The `reference/multiple_choice/` directories contain the ARC Challenge, RACE-high and HellaSwag experiment drivers and adapters.
The `reference/math500/` directory contains candidate construction, reassessment, local scoring, native comparison adapters, API preparation/cache transport, and the corrected mathematical answer normalizer. The original grader module loaded by the corrected parser is obtained from the pinned SAC repository. These historical snapshots are provided for source inspection; the full five-method online driver has not yet been packaged and independently verified in a fresh environment. The offline numerical reproduction above is independently runnable.

External baseline implementations used in the study:

- SAC: https://github.com/daniel-eai/Robust-Multi-Agent-LLMs-under-Byzantine-Faults (commit `2ef7061590d0968ea4bd19f82b8d7ddde8f2bb89`).
- CP-PCP: prompt-confidence-probe branch of the SAC comparison implementation. Original CP-WBFT: https://github.com/Z1ivan/Byzantine-Fault-Tolerance-in-LLM-MAS (commit `7f7464dc0415f415182f25e99b71738730a87408`).
- Free-MAD: https://github.com/jonathansantilli/freemad (commit `4c62ac3c79b6420ace5d671f7db6de47202afa71`).
- BPD: https://github.com/ChengcanWu/BPD (commit `9e1619fedf6744a23264b4d27a2a4ab0aab7e53f`).

Obtain the original repositories separately, respecting their respective licenses. For the historical MATH adapter, the expected directory names are `vendor/sac_upstream`, `vendor/BPD`, and `vendor/freemad_selected`; the frozen mathematical grader expects the SAC `core/utils/math_grader.py` under `frozen_source/vendor/sac_upstream`. The external model services must be configured by the user. API credentials belong in a local environment or secret manager.

Public datasets can be obtained from their original providers using the frozen IDs and split metadata. Raw benchmark texts and raw response traces are not included in this code package.

## Scope of this release

This is the paper's code-release candidate. The standalone offline replay is verified; a complete fresh online reproduction and repository license selection remain to be finalized with the authors.
