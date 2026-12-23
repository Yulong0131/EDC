"""Independent parser patch: balanced LaTeX groups, no regex deletion of commands.

The frozen normalizer/AST evaluator/tolerance remain unchanged. Only conversion
of mathematical LaTeX to the restricted arithmetic grammar is replaced.
"""
import importlib.util,re
from pathlib import Path

class UnsupportedMath(ValueError):pass

class Reader:
    def __init__(self,text):self.s=text;self.i=0
    def atom(self):
        while self.i<len(self.s) and self.s[self.i].isspace():self.i+=1
        if self.i==len(self.s):raise UnsupportedMath('Missing argument')
        if self.s[self.i]=='{':
            self.i+=1;v=self.sequence('}');return '('+v+')'
        if self.s[self.i]=='\\':return self.command()
        v=self.s[self.i];self.i+=1
        if not v.isalnum():raise UnsupportedMath('Invalid unbraced argument')
        return v
    def command(self):
        assert self.s[self.i]=='\\';self.i+=1
        match=re.match('[A-Za-z]+',self.s[self.i:])
        if not match:raise UnsupportedMath('Unsupported escape')
        name=match.group();self.i+=len(name)
        if name in ('frac','dfrac','tfrac'):
            a=self.atom();b=self.atom();return '(('+a+')/('+b+'))'
        if name=='sqrt':
            if self.i<len(self.s) and self.s[self.i]=='[':
                self.i+=1;degree=self.sequence(']');a=self.atom()
                return '(('+a+')**(1/('+degree+')))'
            return 'sqrt('+self.atom()+')'
        if name=='pi':return 'pi'
        raise UnsupportedMath('Unsupported command: '+name)
    def sequence(self,end=None):
        out=[]
        while self.i<len(self.s):
            c=self.s[self.i]
            if end and c==end:
                self.i+=1
                if not out:raise UnsupportedMath('Empty group')
                return ''.join(out)
            if c in '}]':raise UnsupportedMath('Unbalanced group')
            if c=='{':out.append(self.atom())
            elif c=='\\':out.append(self.command())
            else:out.append(c);self.i+=1
        if end:raise UnsupportedMath('Unclosed group')
        return ''.join(out)

def latex_to_safe_expr(text):
    # Preserve the legacy normalization of ordinary answers. The change is
    # limited to LaTeX fractions and radicals, including their nested arguments.
    if not re.search(r'\\(?:frac|dfrac|tfrac|sqrt)\b',text):
        return legacy_convert(text)
    converted=Reader(text).sequence().replace('^','**')
    # Token boundaries insert implicit multiplication, never discard a command.
    pattern=re.compile(r'(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|[A-Za-z][A-Za-z0-9]*|\*\*|[+*/()\-]')
    tokens=[];i=0
    while i<len(converted):
        if converted[i].isspace():i+=1;continue
        match=pattern.match(converted,i)
        if not match:raise UnsupportedMath('Unsupported expression character')
        tokens.append(match.group());i=match.end()
    result=[]
    def scalar(t):return bool(re.fullmatch(r'(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|[A-Za-z][A-Za-z0-9]*',t))
    for j,t in enumerate(tokens):
        if j:
            prev=tokens[j-1]
            if (scalar(prev) or prev==')') and (scalar(t) or t=='(') and not (prev=='sqrt' and t=='('):result.append('*')
        result.append(t)
    return ''.join(result)

path=Path(__file__).resolve().parent/'frozen_source/math_answers.py'
spec=importlib.util.spec_from_file_location('isolated_balanced_math_core',path)
core=importlib.util.module_from_spec(spec);spec.loader.exec_module(core)
# This module has its own separately loaded original grader, never source globals.
legacy_convert=core.original._to_sympy_str
core.original._to_sympy_str=latex_to_safe_expr
canonical=core.canonical
equal=core.equal
extracted=core.extracted
INVALID=core.INVALID
