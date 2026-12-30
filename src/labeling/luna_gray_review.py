"""Trigger and input construction for independent review. No reference data or case list."""
import re
from luna_operation_v2 import scope_hint

# Signals select cases for a second reading only. Do not use them to assign an intent.
SIGNAL=re.compile(r"adver|analytics|attribut|impression|profil|tracking|cross.session|measurement|identifier|device.id|adunit|bid.token|installreferrer|logevent|ad revenue|activation event|visit record|behavioral|android.id|accessibility service|bitmask",re.I)
CONSUMER=re.compile(
    r"""(?i)(?:->|["'/.$])(?:logEvent|recordEvent|trackEvent|reportEvent|sendEvent|logImpression|"""
    r"""(?:begin|end)\w*Exposure|(?:get|create|build)\w*BidToken|setCurrentScreen|"""
    r"""(?:set|get)InstallReferrer|(?:log|record|track|report)(?:Ad|Click|Purchase|Screen|Impression))""")
FOOT="End of evidence."

def decide(answer,operation,evidence):
    if answer["scope_status"]!="in_scope":
        return "scope" if operation else "keep"
    if answer["intent"]=="abuse":
        return "keep"
    if answer["intent"]=="gray":
        return "positive"
    if SIGNAL.search(answer["decision_reason"]):
        return "usage_signal"
    if CONSUMER.search(evidence.split("Manifest components, permissions and settings",1)[0]):
        return "consumer_signal"
    if answer["intent"]=="undetermined":
        return "insufficient"
    return "keep"

POLICY='Independently check the purpose. Verify the same receiver, parameters and branches. A standard library or a common commercial practice does not determine the label. Consider each reachable consumer.\n1. Recording a visit, activation, click or impression for measurement or attribution is gray without a separate persistent identifier. Display, screen naming, local state, playback adjustment and diagnostics alone are insufficient.\n2. Linking behavioral events across sessions or apps, or feeding user features into targeting, profiling, attribution or bidding supports gray. Authentication, routing, account isolation and caching require separate evidence. A length or presence check does not transmit identity.\n3. Prefer harmful use, then established secondary use, then a supported ordinary function. Retain undetermined when only generic transport or storage is visible. Cite both the object link and the distinguishing consumer.'

def packet(original,cid,target):
    header,body=original.split("\nCase "+cid+"\nTarget ",1)
    assert body.startswith(target+"\n") and body.rstrip().endswith(FOOT)
    line=re.search(r"(?m)^▶\s*(\d+) ([^\n]+)",body)
    assert int(line[1])==int(target.split(":")[1])
    api=re.search(r"(?m)^Original call: ([^\n]+)",body)[1].strip()
    hint=scope_hint(api,line[2])
    msg=header+"\n"+POLICY+"\n\nCase "+cid+"\nTarget "+body.rstrip()[:-len(FOOT)]
    end=f"""End of evidence. Case {cid}, target {target}. {hint} Check the observed function, behavioral measurement and identity linkage. Return one JSON object with these eight string fields in order: case_id, scope_status, intent, target_ref, link_refs, purpose_refs, decision_reason, missing_or_alternative. Copy the case ID and target exactly. Use method identifiers and decimal offsets such as M0123456789abcdef0123:18. Separate multiple references with semicolons. Cite at least one decisive instruction for a definite purpose. State only verifiable facts. Do not use tools."""
    return msg+end+"\n"
