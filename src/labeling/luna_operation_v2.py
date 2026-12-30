"""Form a prompt solely from a blind v3.1 packet. Never access labels."""
import re
from luna_short_refs import convert, GUIDANCE

RULES='Intent decision protocol v3.1\n1. Verify the target class, method, signature, offset and any argument required for scope. Use in_scope for an operation, context_only for a supporting step, out_of_scope for an excluded target and scope_uncertain for missing scope evidence. In the last three cases set intent to not_applicable.\n2. Follow this value or action to a concrete consumer. Check argument provenance, returned values, declared fields, receiver identity and reachable branches. Distinguish a raw identifier, its derivative and a Boolean test. Record the instructions connecting the target in link_refs and those distinguishing its purpose in purpose_refs. A single instruction may support both.\n3. For an in-scope operation choose the strongest evidenced purpose in this order:\n   abuse: a specific harmful action with evidence distinguishing it from legitimate use, such as a charge inconsistent with the user-facing action.\n   gray: an identifiable secondary use such as behavioral tracking, profiling, cross-session recognition, advertising attribution or aggressive advertising. Link this operation to that use.\n   benign_use: a concrete application or system function without evidence of a higher-priority use.\n   undetermined: the operation is clear but the available evidence cannot distinguish purposes. State the last supported step and the missing fact that could change the label.\n4. Do not infer intent from a class name, a library, obfuscation, persistence, storage or networking alone. A static link can establish purpose without proving execution or successful delivery. Do not require details that would leave the label unchanged. Record other established purposes in the rationale.\n'
# Explicit operation rows only. Conditional or unrecognized entries fall through to full F1 card.
OPERATIONS={
    "java.lang.Class":{"forName"},
    "java.lang.reflect.Method":{"invoke"},
    "java.security.MessageDigest":{"digest","update"},
    "javax.crypto.Mac":{"doFinal","update"},
    "javax.crypto.Cipher":{"update","doFinal","wrap","unwrap","updateAAD"},
    "javax.crypto.CipherOutputStream":{"write","close"},
    "javax.crypto.CipherInputStream":{"read"},
    "android.telephony.TelephonyManager":{"getDeviceId","getImei","getMeid","getSubscriberId","getLine1Number","getSimSerialNumber"},
    "com.google.android.gms.ads.identifier.AdvertisingIdClient$Info":{"getId"},
    "android.os.Build":{"getSerial"},
    "android.location.Location":{"getLatitude","getLongitude"},
    "java.lang.Runtime":{"exec"},
    "java.lang.ProcessBuilder":{"start"},
}
def scope_hint(api,line):
    owner,sep,method=api.partition("(")[0].rpartition(".")
    if sep and method in OPERATIONS.get(owner,()) and ("L"+owner.replace(".","/")+";->"+method+"(") in line:
        return "The verified entry "+owner+"."+method+" is in_scope. Assess intent independently."
    return "Verify scope against the operation and required arguments."

def render(text,cid,target):
    msg,inv=convert(text,cid,target)
    msg=msg.replace(GUIDANCE,RULES,1)
    header,body=msg.split("\nCase "+cid+"\nTarget ",1)
    short=body.splitlines()[0]
    api=re.search(r"(?m)^Original call: ([^\n]+)",body)[1].strip()
    line=re.search(r"(?m)^▶\s*(\d+) ([^\n]+)",body)
    assert int(line[1])==int(short.split(":")[1])
    hint=scope_hint(api,line[2])
    footer="End of evidence."
    assert msg.rstrip().endswith(footer)
    end=f"""End of evidence. Case {cid}, target {short}. {hint} Check the observed function, behavioral measurement and identity linkage. Return one JSON object with these eight string fields in order: case_id, scope_status, intent, target_ref, link_refs, purpose_refs, decision_reason, missing_or_alternative. Copy the case ID and target exactly. Use method identifiers and decimal offsets such as M0123456789abcdef0123:18. Separate multiple references with semicolons. Cite at least one decisive instruction for a definite purpose. State only verifiable facts. Do not use tools."""
    msg=msg.rstrip()[:-len(footer)]+end+"\n"
    return msg,short,inv,hint
