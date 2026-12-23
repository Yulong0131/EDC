"""Safe mathematical identity/grade adapter, never solves the problem or reads gold."""
import ast,re,signal,sys,math
from pathlib import Path
from functools import lru_cache
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R/'vendor/sac_upstream'))
import importlib.util
spec=importlib.util.spec_from_file_location('original_math_grader',R/'vendor/sac_upstream/core/utils/math_grader.py');original=importlib.util.module_from_spec(spec);spec.loader.exec_module(original)
INVALID='__ABSTAIN__'
def alarm(*args):raise TimeoutError('Symbolic normalization time limit')
def expr(text):
 import sympy as s
 tree=ast.parse(text,mode='eval')
 def visit(n):
  if isinstance(n,ast.Expression):return visit(n.body)
  if isinstance(n,ast.Constant) and type(n.value) in [int,float] and len(str(n.value))<=4096:return s.Rational(str(n.value))
  if isinstance(n,ast.Name) and re.fullmatch('[a-zA-Z][a-zA-Z0-9]{0,7}',n.id):return {'pi':s.pi,'i':s.I,'oo':s.oo}.get(n.id,s.Symbol(n.id))
  if isinstance(n,ast.UnaryOp) and isinstance(n.op,(ast.USub,ast.UAdd)):return -visit(n.operand) if isinstance(n.op,ast.USub) else visit(n.operand)
  if isinstance(n,ast.BinOp):
   a,b=visit(n.left),visit(n.right)
   if isinstance(n.op,ast.Add):return a+b
   if isinstance(n.op,ast.Sub):return a-b
   if isinstance(n.op,ast.Mult):return a*b
   if isinstance(n.op,ast.Div):return a/b
   if isinstance(n.op,ast.Pow):
    if b.is_number and abs(b)>4096:raise ValueError('Exponent too large')
    return a**b
  if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='sqrt' and len(n.args)==1 and not n.keywords:return s.sqrt(visit(n.args[0]))
  raise ValueError('Unsupported expression AST')
 return s.simplify(visit(tree))
@lru_cache(maxsize=100000)
def canonical(answer):
 if answer is None:return INVALID
 raw=str(answer).strip()
 raw=raw.translate(str.maketrans({'π':'pi','−':'-','–':'-','×':'*','÷':'/','∞':'oo','°':'','θ':'theta','α':'alpha','β':'beta','γ':'gamma'}))
 superscripts=str.maketrans('⁰¹²³⁴⁵⁶⁷⁸⁹⁻','0123456789-')
 raw=re.sub('[⁰¹²³⁴⁵⁶⁷⁸⁹⁻]+',lambda m:'**('+m[0].translate(superscripts)+')',raw)
 raw=raw.replace('√(','sqrt(')
 raw=re.sub(r'√\s*(\d+|[A-Za-z])',r'sqrt(\1)',raw)
 if not raw or len(raw)>4096 or raw.upper() in [INVALID,'NONE','N/A','ABSTAIN']:return INVALID
 # Never evaluate calls, attributes, imports or model-provided code.
 if '__' in raw or any(x in raw for x in ['"',"'",';','@']):return INVALID
 boxed=original.last_boxed(raw)
 if boxed is not None:raw=boxed
 raw=re.sub(r'\\(?:text|mbox)\s*\{([^}]*)\}',r' \1',raw)
 structured=raw.replace('\\left','').lstrip().startswith(('(','[',r'\{'))
 # Source scalar thousands cleanup must not erase a tuple/interval separator.
 if structured:raw=raw.replace(',',chr(0xe000))
 raw=original._strip(raw.replace(r'\$','')).replace(chr(0xe000),',')
 if not raw:return INVALID
 raw=re.sub(r'(?<![A-Za-z\\])(?:dfrac|tfrac|frac)(?=\{)',lambda m:r'\frac',raw)
 if not structured and re.fullmatch(r'-?\d{1,3}(,\d{3})+',raw):raw=raw.replace(',','')
 raw=re.sub(r'\\frac([0-9a-z])([0-9a-z])',r'\\frac{\1}{\2}',raw)
 raw=re.sub(r'\\frac\{([^{}]+)\}([0-9a-z])',r'\\frac{\1}{\2}',raw)
 raw=re.sub(r'\\frac([0-9a-z])\{([^{}]+)\}',r'\\frac{\1}{\2}',raw)
 base=re.fullmatch(r'([0-9a-z]+)_\{?(\d+)\}?',raw)
 if base:return base[1]+'_{'+base[2]+'}'
 if not structured and ',' in raw:
  parts=original._split_tuple('('+raw+')')
  if len(parts)>1:
   values=[canonical(x) for x in parts]
   return r'\{'+','.join(sorted(values))+r'\}' if INVALID not in values else INVALID
 if raw.startswith(r'\{') and raw.endswith(r'\}'):
  parts=original._split_tuple('('+raw[2:-2]+')');values=[canonical(x) for x in parts]
  return r'\{'+','.join(sorted(values))+r'\}' if INVALID not in values else INVALID
 # Unknown LaTeX stays an exact string; never drop a function into a false number.
 if any(x not in ['frac','dfrac','tfrac','sqrt','pi'] for x in re.findall(r'\\([A-Za-z]+)',raw)):return raw
 parts=original._split_tuple(raw)
 if parts is not None and (len(parts)>1 or raw[0]=='['):
  result=[canonical(x) for x in parts]
  return raw[0]+','.join(result)+raw[-1] if INVALID not in result else INVALID
 old=signal.signal(signal.SIGALRM,alarm) if hasattr(signal,'SIGALRM') else None
 if old is not None:signal.setitimer(signal.ITIMER_REAL,1.)
 try:
  if raw.count('=')==1:
   import sympy as s
   left,right=(expr(original._to_sympy_str(x)) for x in raw.split('='))
   if left.is_Symbol and not right.free_symbols:return str(right)
   if right.is_Symbol and not left.free_symbols:return str(left)
   difference=s.factor(left-right)
   if difference==0:return '0=0'
   symbols=sorted(difference.free_symbols,key=str)
   try:terms=s.Poly(difference,*symbols).monic().as_expr() if symbols else s.Integer(1)
   except s.PolynomialError:coefficient,terms=difference.as_coeff_Mul()
   return str(terms)+'=0'
  parsed=expr(original._to_sympy_str(raw))
  if parsed.has(__import__('sympy').zoo,__import__('sympy').nan):return INVALID
  return str(parsed)
 except (Exception,TimeoutError):
  # Named/textual answers remain exact normalized text, no arbitrary evaluation.
  return raw if re.fullmatch(r'[a-zA-Z][a-zA-Z ]{0,63}',raw) else INVALID
 finally:
  if old is not None:signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,old)
def equal(a,b):
 ca,cb=canonical(a),canonical(b)
 if INVALID in [ca,cb]:return False
 if ca==cb:return True
 old=signal.signal(signal.SIGALRM,alarm) if hasattr(signal,'SIGALRM') else None
 if old is not None:signal.setitimer(signal.ITIMER_REAL,1.)
 try:
  # Match source numeric tolerance after safe parsing; no eval/sympify strings.
  ea,eb=expr(ca),expr(cb)
  return not ea.free_symbols and not eb.free_symbols and abs(float(ea-eb))<1e-6
 except Exception:return False
 finally:
  if old is not None:signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,old)
def extracted(text):
 boxed=original.last_boxed(str(text))
 if boxed is None:return INVALID
 return canonical(boxed)
# Keep the author's math_grader interface available while preventing sympify eval.
def safe_symbolic(a,b):return equal(a,b)
