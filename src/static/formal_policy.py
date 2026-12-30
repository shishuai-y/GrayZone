"""Frozen finite operation rules and conservative within-block evidence."""
import re
from api_scope_candidate import decide
from scope_boundary_evidence import audit,SETTINGS,TELEPHONY,CAMERA
from provider_argument_audit import audit_method

VERSION='formal-scope-1.1'
CAMERA_CONTEXT={'CONTROL_AE_STATE','CONTROL_AWB_MODE','CONTROL_AF_STATE','FLASH_MODE','CONTROL_AF_MODE',
 'SENSOR_TIMESTAMP','SENSOR_SENSITIVITY','SENSOR_EXPOSURE_TIME','LENS_FOCAL_LENGTH','LENS_APERTURE',
 'JPEG_ORIENTATION','FLASH_STATE','CONTROL_POST_RAW_SENSITIVITY_BOOST','CONTROL_AWB_STATE','CONTROL_AE_MODE',
 'SCALER_CROP_REGION','CONTROL_ZOOM_RATIO','CONTROL_AE_EXPOSURE_COMPENSATION'}

def blocks(method):
    """No flow crosses branch targets or handlers; unsupported switches stay uncertain."""
    ins=method['instructions'];offsets={i['offset'] for i in ins};leaders={ins[0]['offset']} if ins else set()
    supported=True
    if method.get('has_handlers') and 'handler_entries' not in method:supported=False
    for offset in method.get('handler_entries',[]):
        if offset in offsets:leaders.add(offset)
        else:supported=False
    for n,i in enumerate(ins):
        op=i['operation']
        if 'switch' in op:supported=False
        if op.startswith(('if-','goto')):
            m=re.search(r'([+-][0-9a-fA-F]+)h\s*$',i['operands'])
            if m and i['offset']+2*int(m[1],16) in offsets:leaders.add(i['offset']+2*int(m[1],16))
            else:supported=False
        if op.startswith(('if-','goto','return','throw')) and n+1<len(ins):leaders.add(ins[n+1]['offset'])
        if op=='move-exception':leaders.add(i['offset'])
    if not supported:return [(dict(method,calls=method.get('calls',[]),provider_calls=method.get('provider_calls',[])),False)]
    chunks=[];current=[]
    for i in ins:
        if i['offset'] in leaders and current:chunks.append(current);current=[]
        current.append(i)
    if current:chunks.append(current)
    output=[]
    for chunk in chunks:
        ids={i['offset'] for i in chunk}
        # Terminators have no argument-bearing calls; omit them from the local evaluator.
        straight=[i for i in chunk if not i['operation'].startswith(('if-','goto','return','throw','move-exception'))]
        output.append((dict(method,instructions=straight,has_handlers=False,
                            calls=[c for c in method.get('calls',[]) if c['offset'] in ids],
                            provider_calls=[c for c in method.get('provider_calls',[]) if c['offset'] in ids]),True))
    return output

def handler_entries(code):
    result=set()
    if code.get_tries_size():
        for h in code.get_handlers().get_list():
            result.update(p.get_addr()*2 for p in h.get_handlers())
            if h.get_size()<=0:result.add(h.get_catch_all_addr()*2)
    return sorted(result)

def evaluate(method):
    params=[];providers=[]
    for local,proven in blocks(method):
        for row in audit(local):
            trusted=proven and row['argument_evidence']=='local_straight_line'
            if trusted:row['argument_evidence']='within_basic_block'
            owner,name,val=row['api_class'],row['api_method'],row['argument_value']
            if trusted and row['scope_decision']=='pending_scope':
                if owner==SETTINGS and row['argument_kind']=='string':
                    if val in {'enabled_notification_listeners','enabled_accessibility_services','default_input_method'}:
                        row.update(scope_decision='operation',category='configured_app_inventory')
                    elif val=='location_providers_allowed':row.update(scope_decision='context',category='location_configuration')
                elif owner==TELEPHONY and name=='listen' and row['argument_kind']=='integer':
                    mask=int(val)
                    if mask>=0 and mask&0x430:
                        row.update(scope_decision='operation',category='location' if mask&0x410 else 'call_state_subscription')
                    elif mask>=0 and mask&~0x100103==0:
                        row.update(scope_decision='context',category='radio_state_subscription')
                elif owner in CAMERA and row['argument_kind']=='field' and val.split('->')[0] in {'Landroid/hardware/camera2/CaptureResult;','Landroid/hardware/camera2/CaptureRequest;'} and val.split('->')[-1] in CAMERA_CONTEXT:
                    row.update(scope_decision='context',category='camera_configuration_metadata')
            if owner=='javax.crypto.CipherInputStream' and name=='close':row.update(scope_decision='context',category='input_stream_cleanup')
            row['scope_reason']='explicit_operation_rule' if row['scope_decision']!='pending_scope' else 'unresolved_argument_or_unreviewed_key_or_dispatch'
            params.append(row)
        for row in audit_method(local):
            trusted=proven and row['argument_evidence']=='local_straight_line'
            if trusted:row['argument_evidence']='within_basic_block'
            known=row['category_candidate'] in {'contacts','sms','call_log','calendar','browser_history'}
            row.update(scope_decision='operation' if trusted and known else 'pending_scope',
                       scope_reason='provider_argument' if trusted and known else 'uri_or_provider_unresolved')
            providers.append(row)
    return params,providers

def decision(owner,name,descriptor='',historical='',argument=None):
    if argument:return argument['scope_decision'],argument.get('category',argument.get('category_candidate',''))
    d=decide(owner,name,descriptor,historical)
    if owner=='android.media.MediaRecorder' and name=='start':return 'operation','recording_unspecified'
    if owner=='javax.crypto.CipherOutputStream' and name=='close':return 'operation','crypto_finalization'
    if owner=='javax.crypto.CipherOutputStream' and name=='flush':return 'context','processed_output_flush'
    if owner=='javax.crypto.CipherInputStream' and name=='close':return 'context','input_stream_cleanup'
    return ('pending_scope' if d.role in {'conditional','review'} else d.role),d.category
