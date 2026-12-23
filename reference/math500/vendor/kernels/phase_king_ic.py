"""Unsigned Phase King and interactive consistency, for complete graphs n>4f.

Based on James Aspnes's Phase King notes (Attiya-Welch formulation):
https://www.cs.yale.edu/homes/aspnes/pinewiki/ByzantineAgreement.html

The old OM kernel remains unchanged. No truth label or faulty-node identities
enter these algorithms; the supplied transport controls adversarial sends.
"""
from collections import Counter


def _phase(preferences,faults,king,send,candidates):
    n=len(preferences);majorities=[];multiplicities=[]
    def valid(value):return value if type(value) is int and 0<=value<candidates else 0
    for receiver in range(n):
        values=[preferences[sender] if sender==receiver else valid(send(1,sender,receiver,preferences[sender])) for sender in range(n)]
        counts=Counter(values);value,count=max(counts.items(),key=lambda pair:(pair[1],-pair[0]))
        if 2*count<=n:value=0;count=counts[0]
        majorities.append(value);multiplicities.append(count)
    output=[]
    for receiver in range(n):
        king_value=majorities[king] if receiver==king else valid(send(2,king,receiver,majorities[king]))
        output.append(majorities[receiver] if 2*multiplicities[receiver]>n+2*faults else king_value)
    return output,{'king':king,'majorities':majorities,'multiplicities':multiplicities,'output':output}


def phase_king(proposals,faults,send,candidates=2,kings=None):
    n=len(proposals)
    if faults<0 or n<=4*faults:raise ValueError('This2-round Phase King requires n>4f')
    if candidates<2 or any(type(v) is not int or not 0<=v<candidates for v in proposals):raise ValueError('Invalid proposal')
    kings=list(range(faults+1)) if kings is None else list(kings)
    if len(kings)!=faults+1 or len(set(kings))!=len(kings) or any(not 0<=v<n for v in kings):raise ValueError('Need f+1 distinct kings')
    values=list(proposals);phases=[]
    for phase,king in enumerate(kings):
        values,trace=_phase(values,faults,king,lambda r,s,d,v:send(phase,r,s,d,v),candidates)
        phases.append(trace)
    return {'decisions':values,'rounds':2*(faults+1),'phases':phases,
            'scalar_messages':(faults+1)*(n*n-1)}


def interactive_majority(proposals,faults,send,candidates=2,kings=None):
    """Broadcast each proposal, agree on each entry, then take strict majority.

send(commander,phase,round,sender,receiver,intended); round0 is initial
broadcast. Preserves every honest commander's entry, so an honest strict
majority cannot be overwritten by an arbitrary early king.
"""
    n=len(proposals)
    if n<=4*faults:raise ValueError('Interactive consistency backend requires n>4f')
    if candidates<2 or any(type(v) is not int or not 0<=v<candidates for v in proposals):raise ValueError('Invalid proposal')
    vectors=[[] for _ in proposals];columns=[]
    for commander,value in enumerate(proposals):
        initial=[]
        for receiver in range(n):
            delivered=value if receiver==commander else send(commander,-1,0,commander,receiver,value)
            initial.append(delivered if type(delivered) is int and 0<=delivered<candidates else 0)
        agreed=phase_king(initial,faults,lambda p,r,s,d,v:send(commander,p,r,s,d,v),candidates,kings)
        for receiver,v in enumerate(agreed['decisions']):vectors[receiver].append(v)
        columns.append(agreed['decisions'])
    decisions=[]
    for vector in vectors:
        counts=Counter(vector);value,count=max(counts.items(),key=lambda pair:(pair[1],-pair[0]))
        decisions.append(value if count*2>n else 0)
    return {'decisions':decisions,'vectors':vectors,'columns':columns,'rounds':1+2*(faults+1),
            'scalar_messages':n*(n-1)+n*(faults+1)*(n*n-1),
            'backend':'PhaseKing2roundInteractiveConsistencyThenStrictMajority','required':'n>4f'}
