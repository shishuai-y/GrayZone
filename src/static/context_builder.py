"""Method selection and budgeting for sampled Android operations."""
import hashlib, json, re
from collections import defaultdict
from pipeline import method_text

def anon(text,package):
    # DEX modified-UTF8 may contain unpaired UTF-16 units: preserve them visibly.
    text=''.join('\\u%04x'%ord(c) if 0xD800<=ord(c)<=0xDFFF or ord(c)<32 and c not in '\n\r\t' else c for c in text)
    def cls(m):
        value=m[1]
        if value.startswith(('android/','java/','javax/','dalvik/','com/google/android/gms/','org/w3c/','org/xml/')):return m[0]
        return 'LC'+hashlib.sha256(value.encode()).hexdigest()[:12]+';'
    text=re.sub(r'L([^;\s"<>]+);',cls,text)
    if package:text=text.replace(package,'APP_PACKAGE').replace(package.replace('.','/'),'APP_PACKAGE')
    text=re.sub(r'(android:label=")([^"@][^"]*)(")',r'\1APP_LABEL\3',text)
    return text

def anon_code(text, package):
    # A capital L inside getLastKnownLocation is not a DEX class descriptor.
    return "".join(piece if piece in ("->","(",")",":") else anon(piece,package)
                   for piece in re.split(r"(->|[():])",text))



def build_indices(p):
    signatures=defaultdict(list);callers=defaultdict(set);fields=defaultdict(set);classes=defaultdict(list)
    for mid,m in p['methods'].items():
        signatures[(m['caller_class'],m['caller_method'],m['caller_descriptor'])].append(mid);classes[m['caller_class']].append(mid)
        for e in m['edges']:callers[tuple(e['target'])].add(mid)
        for e in m['fields']:fields[tuple(e['field'])].add(mid)
    return signatures,callers,fields,classes
def candidates(p,mid,indices):
    signatures,callers,fields,classes=indices;m=p['methods'][mid]
    sig=lambda x:(x['caller_class'],x['caller_method'],x['caller_descriptor'])
    direct=sorted(callers.get(sig(m),()))
    result=[(mid,'target')]+[(x,'direct caller') for x in direct]
    result +=[(x,'internal callee') for e in m['edges'] for x in sorted(signatures.get(tuple(e['target']),()))]
    result +=[(x,'second-level caller') for d in direct for x in sorted(callers.get(sig(p['methods'][d]),()))]
    result +=[(x,'shared field') for e in m['fields'] for x in sorted(fields.get(tuple(e['field']),()))]
    result +=[(x,'same class') for x in sorted(classes[m['caller_class']])]
    seen=set();unique=[]
    for x,why in result:
        if x not in seen:unique.append((x,why));seen.add(x)
    return unique

def select_blocks(ordered,body):
    core,extra,omitted=[],[],[]
    core_chars=total_chars=0
    for mid,reason in ordered:
        if len(core)+len(extra)>=300 or total_chars>=500000:
            omitted.append((mid,reason))
            continue
        text=body(mid)
        n=len(text)
        if not core or (len(core)<16 and core_chars+n<=48000 and total_chars+n<=500000):
            core.append((mid,reason,text))
            core_chars+=n
        elif total_chars+n<=500000:
            extra.append((mid,reason,text))
        else:
            omitted.append((mid,reason))
            continue
        total_chars+=n
    stats=dict(core_methods=len(core),core_characters=core_chars,total_methods=len(core)+len(extra),
               total_characters=total_chars,omitted=len(omitted),core_overflow=core_chars>48000)
    return core,extra,omitted,stats

def packets(methods,ops,meta):
    p={'methods':methods}
    indices=build_indices(p)
    package=meta['package']
    def body(mid):
        m=methods[mid]
        chain=[]
        parent=meta['parents'].get(m['caller_class'])
        while parent and parent not in chain:
            chain.append(parent)
            parent=meta['parents'].get(parent)
        sig=m['caller_class']+'->'+m['caller_method']+m['caller_descriptor']
        info=json.dumps(dict(m['details'],superclass_chain=chain),ensure_ascii=False)
        return anon_code(sig+'\n'+info+'\n'+method_text(m),package)

    for c in ops:
        mid=c['method_id']
        core,extra,omitted,stats=select_blocks(candidates(p,mid,indices),body)
        edges=[e['target'] for e in methods[mid]['edges'] if e['offset']==c['offset']]
        if len(edges)!=1 or edges[0][1:]!=[c['api_method'],c['descriptor']]:
            raise ValueError('Target signature mismatch')
        parts=[]
        for heading,blocks in [('Core context',core),('Supplementary context',extra)]:
            parts.append(heading)
            for key,reason,text in blocks:
                text=text.replace('▶','[marker]')
                if key==mid:
                    prefix=f"{c['offset']:06d} "
                    line=next(s for s in text.splitlines() if s.startswith(prefix))
                    if c['api_method'] not in line:raise ValueError('Target instruction mismatch')
                    text=text.replace('\n'+line,'\n▶ '+line,1)
                parts.append(f'Method {key} ({reason})\n{text}')
        parts.append('Manifest components, permissions and settings\n'+anon(meta['manifest'],package).replace('▶','[marker]'))
        parts.append('Omitted methods (budget)\n'+('\n'.join(k+' '+r for k,r in omitted) or 'None'))
        yield dict(id='V'+c['callsite_id'][:12].upper(),target=f"{mid}:{c['offset']}",
                   api=c['api_class']+'.'+c['api_method']+c['descriptor'],evidence='\n\n'.join(parts),stats=stats)
