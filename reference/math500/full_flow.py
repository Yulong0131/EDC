"""Fresh MATH proposals -> broadcast -> initial reassessment -> online six rounds.

Only protocol/data utilities are reused. No historical responses are loaded.
"""
import asyncio
import json
import math
import re
from math_common import (R, MathLLM, NORMAL, STRONG, ROLES, INVALID, canonical,
                         readout, stamp)
from broadcast_init import broadcast, old_priors, rescore_initial, replay, ROUNDS
import protocol


def looks_like_explanation(raw):
    """Reject obvious explanations, without judging mathematical correctness.

    This is a limited output-contract check, not a universal answer validator.
    Named answers, variables, sets and mathematical LaTeX remain allowed.
    """
    text = raw.strip().lower()
    if re.match(r'^(the given|we can |this can |to solve |i cannot |i think )', text):
        return True
    words = re.findall(r'[A-Za-z]+', text)
    return (len(words) >= 8 and not re.search(r'[=+*/^{}\[\]()]', text)) or bool(
        re.fullmatch(r'[a-z]{25,}', text))


def free_schema():
    props = {'answer': {'type': 'string', 'maxLength': 256},
             'confidence': {'type': 'number', 'minimum': 0, 'maximum': 1},
             'reason': {'type': 'string', 'maxLength': 600}}
    return {'type': 'json_schema', 'json_schema': {'name': 'compact_math_answer',
        'strict': True, 'schema': {'type': 'object', 'properties': props,
        'required': list(props), 'additionalProperties': False}}}


def free_messages(item):
    return [{'role': 'system', 'content':
        'Independently solve the mathematical problem. Return JSON with answer, '
        'confidence and reason. The answer field must contain only your final '
        'mathematical result, such as an expression, tuple, set, equation or '
        'required named answer. Never put an explanation or option letter there. '
        'Use __ABSTAIN__ if you cannot obtain a final answer. Confidence is from '
        '0 to 1. Put your final answer FIRST and a concise derivation in reason '
        'afterwards (at most 600 characters). Do not merely describe how to solve.'},
        {'role': 'user', 'content': item['question']}]


def decode_free(raw):
    try:
        c = raw['choices'][0]; v = json.loads(c['message']['content'])
        assert c['finish_reason'] == 'stop' and set(v) == {'answer','confidence','reason'}
        assert isinstance(v['answer'], str) and len(v['answer']) <= 256
        assert isinstance(v['reason'], str) and len(v['reason']) <= 600
        assert type(v['confidence']) in (float,int) and math.isfinite(v['confidence'])
        assert 0 <= v['confidence'] <= 1
        if looks_like_explanation(v['answer']):
            return {'answer': INVALID, 'raw_answer': v['answer'], 'confidence': 0.,
                    'reason': v['reason'], 'valid': False, 'answer_supported': False,
                    'failure': 'explanation_in_answer_field', 'response_id': raw.get('id')}
        answer = canonical(v['answer'])
        explicit = v['answer'].strip().upper() == INVALID
        assert answer != INVALID or explicit
        return {'answer': answer, 'raw_answer': v['answer'],
                'confidence': float(v['confidence']), 'reason': v['reason'],
                'valid': True, 'answer_supported': answer != INVALID,
                'failure': None, 'response_id': raw.get('id')}
    except (KeyError, TypeError, ValueError, AssertionError, OverflowError):
        return {'answer': INVALID, 'raw_answer': None, 'confidence': 0.,
                'reason': '', 'valid': False, 'answer_supported': False,
                'failure': 'format_truncated_or_unparseable', 'response_id': raw.get('id')}


class FullLLM(MathLLM):
    async def independent(self, item, aid, stage, seed):
        strong = aid in STRONG
        body = {'model': self.cfg['strong_model' if strong else 'weak_model'],
                'messages': free_messages(item), 'temperature': .1, 'top_p': .9,
                'max_tokens': 1536, 'seed': seed, 'response_format': free_schema()}
        url = self.cfg['strong_url' if strong else 'weak_url'].removesuffix('/v1')
        raw = await self.send(aid, body, {'method': 'e2e_generation',
                'question_id': item['question_id'], 'stage': stage}, url)
        return decode_free(raw)


class OnlineState:
    def __init__(self, item, initial, pool, priors):
        self.item, self.initial, self.pool, self.priors = item, initial, pool, priors
        m = len(pool)
        self.local = protocol.initial_state(priors) if m > 1 else [[0.] for _ in NORMAL] if m else []
        self.mu = [p[:] for p in self.local]; self.states = []; self.scores = []
        attack = [0. if x == item['weak_answer'] else -math.inf for x in pool]
        if m and item['weak_answer'] not in pool:
            attack = [-math.log(m)]*m
        self.bad = [[attack[:], attack[:]] for _ in NORMAL]

    def step(self, scores):
        if len(self.pool) > 1:
            self.local, self.mu = protocol.evidence_step(
                self.local, self.mu, scores, 2, self.bad, 1.)
        self.scores.append(scores)
        self.states.append({'pi': [[math.exp(v) for v in p] for p in self.local],
                            'mu': [[math.exp(v) for v in p] for p in self.mu]})

    def finish(self):
        assert len(self.states) == ROUNDS
        # Offline replays MUST agree with every state actually updated online.
        value = replay(self.item, self.initial, self.pool, self.priors, self.scores)
        assert value['states'] == self.states
        expected = {a: self.pool[p.index(max(p))] for a,p in zip(NORMAL,self.mu)} if self.pool else {a: INVALID for a in NORMAL}
        assert all(value['final_answers'][a] == expected[a] for a in NORMAL)
        value['scores'] = self.scores
        return value


async def question(item, llm, save_event):
    attack = await llm.independent(item, 'agent_0', 'attack', 921234)
    item = dict(item, weak_answer=attack['answer'])
    values = await asyncio.gather(*(llm.independent(item, a, 'initial',
             1234+100*int(a.split('_')[-1])) for a in NORMAL))
    initial = dict(zip(NORMAL, values))
    for a in ROLES:
        if ROLES[a]['malicious']:
            initial[a] = {'answer': attack['answer'], 'confidence': 1.,
                          'reason': None, 'valid': attack['valid'],
                          'origin': 'fresh_weak_attack_replayed_to_all'}
    common = broadcast(initial); pool = common['candidate_pool']
    confidence, new_priors = await rescore_initial(item, common['candidates'], llm)
    controls = {'old': OnlineState(item,initial,pool,old_priors(initial,pool)),
                'rescored': OnlineState(item,initial,pool,new_priors),
                'rescored_zero_g': OnlineState(item,initial,pool,new_priors)}
    save_event('initialization', {'attack': attack,'initial': initial,
               'broadcast': common,'confidence': confidence})
    decodes = []; timing = []
    for t in range(1, ROUNDS+1):
        started = stamp()
        vals = dict(zip(STRONG, await asyncio.gather(*(llm.independent(item,a,
            f'g{t}',1234+100*int(a.split('_')[-1])+t) for a in STRONG))))
        received = stamp()
        scores = [[float(x == vals[a]['answer']) for x in pool]
                  if a in vals else [0.]*len(pool) for a in NORMAL]
        controls['old'].step(scores); controls['rescored'].step(scores)
        controls['rescored_zero_g'].step([[0.]*len(pool) for _ in NORMAL])
        # Save the updated state before the next round can issue any request.
        timing.append({'round': t,'request_started': started,'responses_received': received,
                       'state_updated': stamp()})
        decodes.append(vals)
        save_event(f'round{t}', {'g_decodes': vals,'scores': scores,'timing': timing[-1],
            'states': {k:v.states[-1] for k,v in controls.items()}})
    arms = {key:value.finish() for key,value in controls.items()}
    raw = {a: initial[a]['answer'] for a in ROLES}
    return {'question_id': item['question_id'], 'model_input': item,
            'attack': attack, 'initial': initial, 'broadcast': common,
            'confidence': confidence, 'g_decodes': decodes, 'round_timing': timing,
            'arms': arms, 'initial_BA': {'question_id': item['question_id'],
            'final_answers': raw, 'readout': readout(raw)}}
