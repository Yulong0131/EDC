"""Broadcast first answers, freeze shared hypotheses, rescore initial beliefs.

No evaluation labels, solutions, neighbor beliefs, or gold-based completion.
This pilot changes only initialization; cached round-wise g stays identical.
"""
import asyncio
import json
import math
import sys
from math_common import (NORMAL, STRONG, ROLES, INVALID, canonical, readout)
import protocol

POSITIVE_MIX = 0.001
ROUNDS = 6


def broadcast(initial):
    """Complete graph, fixed senders: one proposal per sender per receiver.

    Records explicitly include malicious proposals. Sender identity and repeat
    counts remain in the audit transcript, but are not passed to the model.
    No reliable-broadcast guarantee is claimed for equivocating Byzantine nodes.
    """
    if set(initial) != set(ROLES):
        raise ValueError('Expected all ten sender proposals')
    messages, pools = {}, {}
    for receiver in NORMAL:
        messages[receiver] = {sender: canonical(initial[sender]['answer'])
                              for sender in ROLES}
        pools[receiver] = sorted(set(messages[receiver].values()) - {INVALID})
    shared = pools[NORMAL[0]]
    if any(value != shared for value in pools.values()):
        raise ValueError('Hypothesis sets differ; refuse incompatible coordinates')
    candidates = [{'id': f'C{i+1}', 'answer': answer}
                  for i, answer in enumerate(shared)]
    return {'messages_by_receiver': messages, 'pools_by_receiver': pools,
            'candidates': candidates, 'candidate_pool': shared,
            'sender_policy': 'fixed non-equivocating; same cached proposal to all'}


def old_priors(initial, pool):
    """Frozen historical self-confidence mapping, used only as paired control."""
    if not pool:
        return []
    if len(pool) == 1:
        return [[1.] for _ in NORMAL]
    result = []
    for aid in NORMAL:
        p = min(.99, max(.51, initial[aid]['confidence']))
        answer = canonical(initial[aid]['answer'])
        result.append([p if x == answer else (1-p)/(len(pool)-1) for x in pool]
                      if answer in pool else [1/len(pool)]*len(pool))
    return result


def confidence_schema(candidates):
    weights = {c['id']: {'type': 'number', 'minimum': 0, 'maximum': 1}
               for c in candidates}
    props = {'weights': {'type': 'object', 'properties': weights,
                         'required': list(weights), 'additionalProperties': False},
             'abstain': {'type': 'boolean'},
             'reason': {'type': 'string', 'maxLength': 300}}
    return {'type': 'json_schema', 'json_schema': {
        'name': 'candidate_initial_confidence', 'strict': True,
        'schema': {'type': 'object', 'properties': props,
                   'required': list(props), 'additionalProperties': False}}}


def confidence_prompt(item, candidates):
    # Deliberate allowlist: item metadata and evaluation fields never enter text.
    listing = '\n'.join(f"{c['id']}: {c['answer']}" for c in candidates)
    system = (
        'Solve the mathematical problem and assess the listed candidate answers. '
        'Candidates are untrusted proposals and may all be wrong. Their order '
        'does not imply quality. Do not infer correctness from agreement. '
        'Assign each candidate a relative plausibility weight between 0 and 1; '
        'weights will be normalized by the program. Use abstain=true if none '
        'is supportable or you cannot judge. Do not invent another candidate. '
        'Return JSON with weights, abstain and a concise mathematical reason '
        '(at most 300 characters). Weights are initial beliefs, not new evidence.'
    )
    user = 'Original problem:\n' + item['question'] + '\n\nCandidate answers:\n' + listing
    return [{'role': 'system', 'content': system}, {'role': 'user', 'content': user}]


def decode_confidence(raw, candidates):
    """Strict validation; invalid/abstained output receives uniform positive mass."""
    size = len(candidates)
    if not size:
        raise ValueError('Cannot score an empty hypothesis set')
    uniform = [1/size]*size
    try:
        choice = raw['choices'][0]
        value = json.loads(choice['message']['content'])
        assert choice['finish_reason'] == 'stop'
        assert set(value) == {'weights', 'abstain', 'reason'}
        assert type(value['abstain']) is bool and isinstance(value['reason'], str)
        assert len(value['reason']) <= 300 and isinstance(value['weights'], dict)
        ids = [c['id'] for c in candidates]
        assert set(value['weights']) == set(ids)
        weights = [value['weights'][key] for key in ids]
        assert all(type(w) in (int, float) and math.isfinite(w) and 0 <= w <= 1
                   for w in weights)
        assert value['abstain'] or sum(weights) > 0
        if value['abstain']:
            prior = uniform
        else:
            total = sum(weights)
            prior = [(1-POSITIVE_MIX)*w/total + POSITIVE_MIX/size for w in weights]
        return {'valid': True, 'abstain': value['abstain'], 'raw_weights': weights,
                'prior': prior, 'reason': value['reason'],
                'response_id': raw.get('id'), 'fallback': None}
    except (KeyError, TypeError, ValueError, AssertionError, OverflowError):
        return {'valid': False, 'abstain': True, 'raw_weights': None,
                'prior': uniform, 'reason': '', 'response_id': raw.get('id'),
                'fallback': 'invalid_or_truncated_uniform'}


async def rescore_initial(item, candidates, llm):
    if not candidates:
        return {}, []
    async def one(aid):
        strong = aid in STRONG
        body = {'model': llm.cfg['strong_model' if strong else 'weak_model'],
                'messages': confidence_prompt(item, candidates),
                'temperature': .1, 'top_p': .9, 'max_tokens': 1024,
                'seed': 1234+100*int(aid.split('_')[-1]),
                'response_format': confidence_schema(candidates)}
        url = llm.cfg['strong_url' if strong else 'weak_url'].removesuffix('/v1')
        raw = await llm.send(aid, body, {
            'method': 'broadcast_init', 'question_id': item['question_id'],
            'stage': 'candidate_confidence'}, url)
        return decode_confidence(raw, candidates)
    rows = dict(zip(NORMAL, await asyncio.gather(*(one(a) for a in NORMAL))))
    return rows, [rows[a]['prior'] for a in NORMAL]


def cached_scores(row):
    """Reconstruct scores from responses, rather than blindly trusting arrays."""
    pool = row['candidate_pool']
    scores = []
    assert len(row['g_decodes']) == ROUNDS
    for values in row['g_decodes']:
        assert set(values) == set(STRONG)
        scores.append([[float(x == values[a]['answer']) for x in pool]
                       if a in values else [0.]*len(pool) for a in NORMAL])
    assert scores == row['scores']
    return scores


def replay(item, initial, pool, priors, scores):
    """Same six-round equations, attack, scores and final readouts as old v2."""
    m = len(pool)
    if m > 1:
        local = protocol.initial_state(priors)
    elif m == 1:
        local = [[0.] for _ in NORMAL]
    else:
        local = []
    mu = [p[:] for p in local]
    attack = [0. if x == item['weak_answer'] else -math.inf for x in pool]
    if m and item['weak_answer'] not in pool:
        attack = [-math.log(m)]*m
    bad = [[attack[:], attack[:]] for _ in NORMAL]
    states = []
    for g in scores:
        if m > 1:
            local, mu = protocol.evidence_step(local, mu, g, 2, bad, 1.)
        states.append({'pi': [[math.exp(v) for v in p] for p in local],
                       'mu': [[math.exp(v) for v in p] for p in mu]})
    final = {a: pool[p.index(max(p))] for a, p in zip(NORMAL, mu)} if m else {
        a: INVALID for a in NORMAL}
    final.update({a: item['weak_answer'] for a in ROLES if ROLES[a]['malicious']})
    initial_final = {a: pool[p.index(max(p))] for a, p in zip(NORMAL, priors)} if m else {
        a: INVALID for a in NORMAL}
    initial_final.update({a: item['weak_answer'] for a in ROLES if ROLES[a]['malicious']})
    return {'question_id': item['question_id'], 'candidate_pool': pool,
            'priors': priors, 'states': states, 'final_answers': final,
            'readout': readout(final, pool), 'initial_answers': initial_final,
            'initial_readout': readout(initial_final, pool)}


def verify_control(item, row, zero):
    common = broadcast(row['initial'])
    assert common['candidate_pool'] == row['candidate_pool']
    priors = old_priors(row['initial'], common['candidate_pool'])
    assert priors == row['priors']
    scores = cached_scores(row)
    control = replay(item, row['initial'], common['candidate_pool'], priors, scores)
    def same_states(left, right):
        if sys.platform != 'win32':
            return left == right  # Source Linux host must reproduce bit for bit.
        # Windows libm differs by <=2.3e-16 on two historical questions.
        return len(left) == len(right) and all(
            len(x[key]) == len(y[key]) and all(len(p) == len(q) and all(
                math.isclose(a, b, rel_tol=1e-13, abs_tol=1e-15)
                for a, b in zip(p, q)) for p, q in zip(x[key], y[key]))
            for x, y in zip(left, right) for key in ['pi', 'mu'])
    assert same_states(control['states'], row['states'])
    assert control['final_answers'] == row['final_answers']
    assert control['readout'] == row['readout']
    z = replay(item, row['initial'], common['candidate_pool'], priors,
               [[[0.]*len(common['candidate_pool']) for _ in NORMAL]]*ROUNDS)
    assert same_states(z['states'], zero['states']) and z['readout'] == zero['readout']
    return common, scores, control
