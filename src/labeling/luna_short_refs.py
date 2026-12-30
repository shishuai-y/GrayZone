"""Losslessly alias method references within a single anonymous task."""
import re

LONG = re.compile(r"(?<![A-Za-z0-9_])M[0-9a-f]{20}(?![A-Za-z0-9_])")
SHORT = re.compile(r"(?<![A-Za-z0-9_])M[0-9]{3,}(?![A-Za-z0-9_])")
EXAMPLE = "M0123456789abcdef0123:18"
GUIDANCE='Trace the concrete function. Distinguish what the code does from evidence of why. If unknown facts cannot change the label, decide now. Otherwise give the last confirmed step and a specific missing fact.'


def restore(text, inverse):
    return SHORT.sub(lambda m:inverse.get(m[0],m[0]),text)


def convert(message, case_id, target):
    """Pure transform, does not accept a label, application identity or score."""
    header, body = message.split("\n\nCase "+case_id+"\nTarget ",1)
    assert body.startswith(target+"\n") and EXAMPLE in header
    names=list(dict.fromkeys(LONG.findall(body)))
    assert names and names[0]==target.split(":")[0]
    reserved=set(SHORT.findall(body))
    available=(f"M{i:03d}" for i in range(1,100000) if f"M{i:03d}" not in reserved)
    forward={mid:next(available) for mid in names}
    inverse={v:k for k,v in forward.items()}
    shortened=LONG.sub(lambda m:forward[m[0]],body)
    assert not LONG.search(shortened) and restore(shortened,inverse)==body
    assert [s for s in body.splitlines() if re.match(r"^\d{6,} ",s)] == [
        s for s in shortened.splitlines() if re.match(r"^\d{6,} ",s)]
    head=header.replace(EXAMPLE,"M000:18")
    result=head+"\n\n"+GUIDANCE+"\n\nCase "+case_id+"\nTarget "+shortened
    return result, inverse
