"""Synchronous evidence updates and oral-message Byzantine agreement.

Each node's decision uses its received messages. Ground truth is absent here.
OM follows Lamport, Shostak and Pease (1982), section 3.
"""

import math
from collections import Counter


def log_normalize(values):
    maximum = max(values)
    if not math.isfinite(maximum):
        raise ValueError("Belief has no finite mass")
    total = maximum + math.log(sum(math.exp(v - maximum) for v in values))
    return [value - total for value in values]


def initial_state(priors):
    state = []
    for prior in priors:
        if len(prior) < 2 or any(not math.isfinite(p) or p <= 0 for p in prior):
            raise ValueError("Honest priors must be finite and strictly positive")
        state.append(log_normalize([math.log(p) for p in prior]))
    if len({len(row) for row in state}) != 1:
        raise ValueError("Candidate dimensions differ")
    return state


def evidence_step(local, actual, scores, faults, malicious_messages, learning_rate=1.0):
    """Complete graph, no self edge, previous-round public states, eqs. 6/8/9.

    malicious_messages[receiver] supplies the additional adversarial log beliefs.
    Zero weights in adversarial messages are represented by -inf.
    """
    honest_count = len(local)
    if faults < 0 or not math.isfinite(learning_rate) or learning_rate <= 0:
        raise ValueError("Invalid fault bound or learning rate")
    if len(actual) != honest_count or len(scores) != honest_count:
        raise ValueError("Node counts differ")
    new_local, new_actual = [], []
    for receiver in range(honest_count):
        dimension = len(local[receiver])
        evidence = scores[receiver]
        if len(evidence) != dimension or any(not math.isfinite(g) for g in evidence):
            raise ValueError("Evidence must have one finite score per candidate")
        updated = log_normalize([p + learning_rate * g for p, g in zip(local[receiver], evidence)])
        neighbors = [row for sender, row in enumerate(actual) if sender != receiver]
        neighbors += malicious_messages[receiver]
        if len(malicious_messages[receiver]) > faults or len(neighbors) < 2 * faults + 1:
            raise ValueError("Fault bound or minimum degree violated")
        if any(len(row) != dimension for row in neighbors):
            raise ValueError("Message dimensions differ")
        weights = []
        for candidate in range(dimension):
            values = sorted(row[candidate] for row in neighbors)
            retained = values[faults:len(values) - faults]
            weights.append(min(updated[candidate], min(retained)))
        fused = log_normalize(weights)
        if any(not math.isfinite(p) for p in fused):
            raise ValueError("Honest belief lost positive mass")
        new_local.append(updated)
        new_actual.append(fused)
    return new_local, new_actual


def strict_majority(values, default=0):
    value, count = Counter(values).most_common(1)[0]
    return value if count * 2 > len(values) else default


def byzantine_agreement(proposals, fault_bound, send, candidates=2):
    """Simulate OM(f) for every commander, then majority over the agreed vector.

    send(path, receiver, intended) is the message transport. Missing/invalid
    messages become candidate 0 at the synchronous round deadline.
    The harness may modify adversarial senders only. f+1 communication rounds.
    """
    count = len(proposals)
    if fault_bound < 0 or count < 3 * fault_bound + 1:
        raise ValueError("OM requires n >= 3f+1")
    if candidates < 2 or any(type(p) is not int or not 0 <= p < candidates for p in proposals):
        raise ValueError("Invalid proposal")
    transcript = []

    def oral_messages(path, participants, value, depth):
        commander = path[-1]
        lieutenants = [node for node in participants if node != commander]
        received = {}
        for receiver in lieutenants:
            delivered = send(path, receiver, value)
            valid = type(delivered) is int and 0 <= delivered < candidates
            received[receiver] = delivered if valid else 0
            transcript.append({"path": list(path), "receiver": receiver,
                               "delivered": delivered, "accepted": received[receiver]})
        if depth == 0:
            return received
        reports = {
            node: oral_messages(path + (node,), lieutenants, received[node], depth - 1)
            for node in lieutenants
        }
        return {
            receiver: strict_majority([received[receiver]] + [
                reports[sender][receiver] for sender in lieutenants if sender != receiver
            ]) for receiver in lieutenants
        }

    vectors = [[] for _ in proposals]
    for commander, proposal in enumerate(proposals):
        accepted = oral_messages((commander,), list(range(count)), proposal, fault_bound)
        for receiver in range(count):
            vectors[receiver].append(proposal if receiver == commander else accepted[receiver])
    return {"decisions": [strict_majority(vector) for vector in vectors],
            "vectors": vectors, "rounds": fault_bound + 1, "messages": transcript}
