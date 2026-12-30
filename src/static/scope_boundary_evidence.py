"""Local argument evidence; branches/handlers never count as proven dataflow."""
import re
from provider_argument_audit import registers, CONTROL

VERSION='scope-boundary-2'
SETTINGS='android.provider.Settings$Secure'
TELEPHONY='android.telephony.TelephonyManager'
CAMERA={'android.hardware.camera2.CaptureResult','android.hardware.camera2.TotalCaptureResult','android.hardware.camera2.CaptureRequest'}

def watched(owner,name):
    return ((owner==SETTINGS and name=='getString') or
            (owner==TELEPHONY and name in {'listen','registerTelephonyCallback'}) or
            (owner in CAMERA and name=='get') or
            (owner=='android.media.MediaRecorder' and name in {'start','setAudioSource','setVideoSource'}) or
            (owner in {'javax.crypto.CipherInputStream','javax.crypto.CipherOutputStream'} and name in {'close','flush','skip'}))

def audit(method):
    state={}; rows=[]
    unsafe=bool(method.get('has_handlers')) or any(i['operation'].startswith(CONTROL) for i in method['instructions'])
    calls={c['offset']:c for c in method['calls']}
    for ins in method['instructions']:
        op,text,offset=ins['operation'],ins['operands'],ins['offset']
        regs=registers(text)
        if offset in calls:
            c=calls[offset]; owner,name=c['api_class'],c['api_method']
            index=1 if owner==SETTINGS or owner in CAMERA else 2 if owner==TELEPHONY and name=='listen' else 1
            value=state.get(regs[index]) if index<len(regs) else None
            kind,val,refs=value if value else ('','',[])
            evidence='control_flow_review' if value and unsafe else 'local_straight_line' if value else 'unresolved'
            decision='pending_scope'; category=''
            if evidence=='local_straight_line':
                if owner==SETTINGS and (kind=='string' and val=='android_id' or kind=='field' and val=='Landroid/provider/Settings$Secure;->ANDROID_ID'):
                    decision,category='operation','device_id'
                elif owner==TELEPHONY and name=='listen' and kind=='integer' and val==0:
                    decision,category='context','listener_unregistration'
                elif owner in CAMERA and kind=='field' and val.split('->')[0] in {'Landroid/hardware/camera2/CaptureResult;','Landroid/hardware/camera2/CaptureRequest;'} and val.split('->')[-1] in {'JPEG_GPS_LOCATION','STATISTICS_FACES','STATISTICS_FACE_RECTANGLES','STATISTICS_FACE_LANDMARKS'}:
                    decision,category='operation','location' if 'GPS' in val else 'face_metadata'
            if owner=='android.media.MediaRecorder':
                decision,category=('operation','recording_unspecified') if name=='start' else ('setup','recording_source')
            if owner=='javax.crypto.CipherOutputStream' and name=='close':
                decision,category='operation','crypto_finalization'
            if owner=='javax.crypto.CipherOutputStream' and name=='flush':
                decision,category='context','processed_output_flush'
            rows.append(dict(**c,argument_kind=kind,argument_value=str(val),evidence_offsets=';'.join(map(str,refs+[offset])),
                             argument_evidence=evidence,scope_decision=decision,category=category,
                             method_has_control_or_handlers=unsafe))
        if op.startswith(CONTROL):state.clear();continue
        if not regs:continue
        dst=regs[0]
        if op.startswith('const-string'):
            state.pop(dst,None)
            m=re.search(r',\s*"([^"\\]*)"$',text)
            if m:state[dst]=('string',m[1],[offset])
        elif op in {'const/4','const/16','const','const/high16'}:
            state.pop(dst,None)
            try:
                token=text.split(',',1)[1].strip().split()[0]
                value=int(token,16) if '0x' in token.lower() else int(token)
                state[dst]=('integer',value,[offset])
            except (ValueError,IndexError):pass
        elif op.startswith('sget') and not op.startswith('sget-wide'):
            state.pop(dst,None)
            m=re.search(r'(L[^;]+;->[^\s]+)',text)
            if m:state[dst]=('field',m[1],[offset])
        elif op in {'move','move/from16','move/16','move-object','move-object/from16','move-object/16'} and len(regs)>1:
            value=state.get(regs[1]);state.pop(dst,None)
            if value:state[dst]=(value[0],value[1],value[2]+[offset])
        elif not op.startswith(('invoke-','return','iput','sput','aput','monitor-','nop','check-cast','filled-new-array')):
            state.pop(dst,None)
            if 'wide' in op:state.pop('v'+str(int(dst[1:])+1),None)
    return rows

def ancestry(owner,parents):
    result=[];seen=set()
    while owner and owner not in seen:
        seen.add(owner); result.append(owner); owner=parents.get(owner,'')
    return result

def notification_callback(owner,name,descriptor,parents):
    if 'Landroid/service/notification/NotificationListenerService;' not in ancestry(owner,parents):return False
    return name in {'onNotificationPosted','onNotificationRemoved'} and descriptor.replace(' ','') in {
        '(Landroid/service/notification/StatusBarNotification;)V',
        '(Landroid/service/notification/StatusBarNotification;Landroid/service/notification/NotificationListenerService$RankingMap;)V',
        '(Landroid/service/notification/StatusBarNotification;Landroid/service/notification/NotificationListenerService$RankingMap;I)V'}
