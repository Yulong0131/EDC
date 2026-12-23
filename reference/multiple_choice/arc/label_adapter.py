"""Gold-free label serialization for original-option labels or exact option text.

This adapter is explicit in the run profile. It is not an algorithm modification
and the strict unadapted interface results remain a separate archived group.
"""
import re,unicodedata
def clean(value):
    value=unicodedata.normalize('NFKC',str(value)).strip().strip('`* $"\'[]')
    value=re.sub(r'\s+',' ',value).casefold().strip()
    return value.rstrip(' .。;；')
def canonical_answer(raw,options):
    """options contains only labels/texts, not the correct-answer metadata."""
    allowed={v['label'].casefold():v['label'] for v in options}
    # Last explicit answer wins; explanation mentions are never used as a key.
    matches=re.findall(r'(?im)^\s*(?:\*\*)?(?:(?:final|correct)\s+)?answer(?:\*\*)?\s*[:：]\s*(.+?)\s*$',str(raw))
    tail=matches[-1] if matches else str(raw).strip()
    token=clean(tail)
    if token in allowed:return allowed[token],'explicit_label'
    stripped=re.sub(r'^\(?\s*(answer[1-5])\s*\)?[.:：]?$',r'\1',token)
    if stripped in allowed:return allowed[stripped],'explicit_label'
    found=[v['label'] for v in options if clean(v['text'])==token]
    if len(found)==1:return found[0],'exact_option_text'
    if re.fullmatch(r'[a-e]',token):
        i=ord(token)-ord('a')
        if i<len(options):return options[i]['label'],'letter_ordinal'
    ordinal=re.fullmatch(r'(?:option|choice)\s*([1-5a-e])',token)
    if ordinal:
        value=ordinal.group(1);i=int(value)-1 if value.isdigit() else ord(value)-ord('a')
        if i<len(options):return options[i]['label'],'explicit_ordinal'
    return None,'unrecognized'
