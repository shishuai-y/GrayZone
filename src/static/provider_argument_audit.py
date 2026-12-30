"""Conservative local URI-argument evidence, not whole-program dataflow.

Only methods without branches/throws/exception moves receive the strong local
status. Everything else remains a review candidate even if a lexical URI is
visible. Unknown writes invalidate provenance; unknown calls return unknown.
"""
import re
from urllib.parse import urlsplit

REG = re.compile(r'\bv\d+\b')
CONTROL = ('if-', 'goto', 'packed-switch', 'sparse-switch', 'throw', 'move-exception')


def registers(operands):
    part = operands.split(', L', 1)[0]
    found = REG.findall(part)
    if '...' in part and len(found) == 2:
        return [f'v{i}' for i in range(int(found[0][1:]), int(found[1][1:])+1)]
    return found


def uri_category(origin):
    if origin.startswith('literal:'):
        authority = urlsplit(origin[8:]).netloc.lower()
        return {'com.android.contacts':'contacts','contacts':'contacts','call_log':'call_log',
                'sms':'sms','mms':'sms','mms-sms':'sms','com.android.calendar':'calendar',
                'calendar':'calendar','browser':'browser_history','com.android.browser':'browser_history'}.get(authority,'other_provider')
    owner = origin.split('->',1)[0]
    if owner.startswith('field:Landroid/provider/ContactsContract$'): return 'contacts'
    if owner.startswith('field:Landroid/provider/CallLog$'): return 'call_log'
    if owner.startswith(('field:Landroid/provider/Telephony$Sms','field:Landroid/provider/Telephony$Mms')): return 'sms'
    if owner.startswith('field:Landroid/provider/CalendarContract$'): return 'calendar'
    return 'other_provider'


def audit_method(method):
    state = {}
    pending = None
    rows = []
    has_control = any(i['operation'].startswith(CONTROL) for i in method['instructions'])
    calls = {c['offset']:c for c in method['provider_calls']}
    for ins in method['instructions']:
        op, text, offset = ins['operation'], ins['operands'], ins['offset']
        regs = registers(text)
        if offset in calls:
            call = calls[offset]
            value = state.get(regs[1]) if len(regs)>1 else None
            origin, refs = value if value else ('',[])
            rows.append(dict(offset=offset,api_method=call['api_method'],descriptor=call['descriptor'],
                uri_register=regs[1] if len(regs)>1 else '',uri_origin=origin,
                category_candidate=uri_category(origin) if origin else '',
                argument_evidence='control_flow_review' if origin and has_control else 'local_straight_line' if origin else 'unresolved',
                evidence_offsets=';'.join(map(str,refs+[offset])),
                access_kind='read' if call['api_method'] in {'query','openInputStream'} else
                            'write' if call['api_method'] in {'insert','update','delete','openOutputStream'} else 'mode_dependent'))
        if op.startswith(CONTROL):
            state.clear()
            pending=None
            continue
        if op.startswith('invoke-'):
            pending=None
            if 'Landroid/net/Uri;->parse(Ljava/lang/String;)' in text and regs:
                pending=state.get(regs[0])
            elif any(marker in text for marker in ('Landroid/net/Uri;->withAppendedPath(', 'Landroid/content/ContentUris;->withAppendedId(')) and regs:
                pending=state.get(regs[0])
            if pending:
                pending=(pending[0],pending[1]+[offset])
            continue
        if op.startswith('move-result'):
            if regs:
                state.pop(regs[0],None)
                if pending: state[regs[0]]=(pending[0],pending[1]+[offset])
            pending=None
            continue
        pending=None
        if op.startswith('const-string') and regs:
            match=re.search(r'"(content://[^"\\]*)"',text)
            state.pop(regs[0],None)
            if match: state[regs[0]]=('literal:'+match[1],[offset])
        elif op.startswith('sget-object') and regs:
            match=re.search(r'(Landroid/provider/[^;]+;->\w+) Landroid/net/Uri;',text)
            state.pop(regs[0],None)
            if match: state[regs[0]]=('field:'+match[1],[offset])
        elif op.startswith('move-object') and len(regs)>1:
            value=state.get(regs[1])
            state.pop(regs[0],None)
            if value:state[regs[0]]=(value[0],value[1]+[offset])
        elif regs and not op.startswith(('return','iput','sput','aput','monitor-','nop','filled-new-array')):
            state.pop(regs[0],None)
    return rows
