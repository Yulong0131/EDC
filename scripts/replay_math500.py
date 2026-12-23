"""Offline reproduction of the EDC MATH-500 four-arm ablation.

Input contains anonymized numerical beliefs, evidence scores, attack proposals
and evaluation-only candidate indices from the completed experiment.
No model calls, credential files or network services are required.
"""
import argparse
import json
import math
import random
from collections import Counter
from pathlib import Path

from edc.protocol import initial_state, evidence_step, log_normalize
from edc.phase_king_ic import interactive_majority

NORMAL = (0, 2, 3, 4, 5, 6, 8, 9)
BYZANTINE = (1, 7)
KINGS = random.Random(20261136).sample(range(10), 3)

def replay_case(case, use_scores, use_neighbors):
    k = case["candidate_count"]
    attack = case["attack_index"]
    if k > 1:
        local = initial_state(case["priors"])
        public = [v[:] for v in local]
        if attack:
            report = [0.0 if j + 1 == attack else -math.inf for j in range(k)]
        else:
            report = [-math.log(k)] * k
        bad = [[report[:], report[:]] for _ in NORMAL]
        for frame in case["scores"]:
            scores = frame if use_scores else [[0.0] * k for _ in NORMAL]
            if use_neighbors:
                local, public = evidence_step(local, public, scores, 2, bad, 1.0)
            else:
                local = [log_normalize([a + g for a, g in zip(prev, score)])
                         for prev, score in zip(local, scores)]
        chosen = public if use_neighbors else local
        honest = [v.index(max(v)) + 1 for v in chosen]
    elif k == 1:
        honest = [1 for _ in NORMAL]
    else:
        honest = [0 for _ in NORMAL]

    proposals = [attack] * 10
    for idx, value in zip(NORMAL, honest):
        proposals[idx] = value
    if not k:
        return 0, 0, proposals
    result = interactive_majority(proposals, 2,
        lambda commander, phase, rnd, sender, receiver, intended:
          proposals[sender] if sender in BYZANTINE else intended,
        k + 1, KINGS)
    vector = result["vectors"][NORMAL[0]]
    assert all(result["vectors"][i] == vector for i in NORMAL)
    strict = result["decisions"][NORMAL[0]]
    counts = Counter(v for v in vector if 1 <= v <= k)
    fixed = max(range(1, k + 1), key=lambda x: (counts[x], -x))
    return fixed, strict, proposals

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=Path(__file__).resolve().parents[1] / "data/math500_numeric_replay.json")
    args = parser.parse_args()
    cases = json.loads(args.data.read_text(encoding="utf-8"))
    assert len(cases) == 500
    totals = Counter()
    for c in cases:
        for label, scores, neighbors in [
            ("zero_g_local", False, False), ("zero_g_fusion", False, True),
            ("g_local", True, False), ("g_fusion", True, True)]:
            fixed, strict, proposals = replay_case(c, scores, neighbors)
            totals[label] += fixed in c["correct_indices"]
            if label == "g_fusion":
                assert fixed == c["full_fixed"], (c["question_id"], "fixed")
                assert strict == c["full_strict"], (c["question_id"], "strict")
                assert proposals == c["full_proposals"], (c["question_id"], "proposals")
                totals["strict_correct"] += strict in c["correct_indices"]
                totals["strict_abstain"] += strict == 0
    expected = {"zero_g_local":253,"zero_g_fusion":440,"g_local":253,"g_fusion":460,
                "strict_correct":460,"strict_abstain":4}
    assert dict(totals) == expected, dict(totals)
    print(json.dumps(dict(totals), indent=2))
    print("PASS: all 500 full-method outputs and four ablation totals; 0 model requests.")

if __name__ == "__main__":
    main()
