"""Primary panel. Input must already pass market, identity, extraction and VT eligibility checks."""
import hashlib
from bisect import bisect_left,bisect_right
from collections import defaultdict
SEED = "same-sdk-play-20261212-v1"
def rank(s):
    return hashlib.sha256((SEED + "/" + s).encode()).hexdigest()

def assign_groups(apps):
    """Connect all scanned apps before filtering the matching pool."""
    parent={a['sha256']:a['sha256'] for a in apps}
    def find(x):
        while parent[x]!=x:
            parent[x]=parent[parent[x]]
            x=parent[x]
        return x
    first={}
    for a in apps:
        sha=a['sha256']
        keys=[('package',a['package'])]
        keys.extend(('cert',c) for c in a['certificate_sha256'].split(';'))
        for key in keys:
            if not key[1]:continue
            x,y=find(sha),find(first.setdefault(key,sha))
            parent[max(x,y)]=min(x,y)
    for a in apps:
        a['package_certificate_group']='G-'+find(a['sha256'])

def matches(apps):
    controls = defaultdict(list)
    high = []
    for s, a in apps.items():
        if not a["target_sdk"].isdigit() or int(a["target_sdk"])<31:
            continue
        if not a["vt_detection"].isdigit() or 0<int(a["vt_detection"])<10 or int(a["apk_size"])<=0:
            continue
        if int(a["vt_detection"]) == 0:
            controls[a["target_sdk"]].append((int(a["apk_size"]), s))
        else:
            high.append(s)
    for group in controls.values():
        group.sort()
    used = set()
    def identifiers(s):
        a = apps[s]
        return {("p", a["package"]), ("c", a["certificate_sha256"]), ("g", a["package_certificate_group"] or s)}
    pairs = []
    for h in sorted(high, key=lambda s: (-int(apps[s]["target_sdk"]), rank("anchor/"+s))):
        a = apps[h]
        ids = identifiers(h)
        if ids & used:
            continue
        size = int(a["apk_size"])
        pool = controls[a["target_sdk"]]
        i, j = bisect_left(pool, (size*.8,)), bisect_right(pool, (size*1.25, "Z"))
        def ratio(item):
            return max(item[0], size)/min(item[0], size)
        for item in sorted(pool[i:j], key=ratio):
            c = item[1]
            if identifiers(c) & (used | ids):
                continue
            used.update(ids | identifiers(c))
            assert a["sdk_year"] == apps[c]["sdk_year"] and ratio(item) <= 1.25
            pairs.append(dict(positive=h, zero=c, sdk=int(a["target_sdk"]), sdk_year=a["sdk_year"],
                              vt=int(a["vt_detection"]), size_ratio=ratio(item)))
            break
    return sorted(pairs, key=lambda p:rank("draw/"+p["positive"]))

def draw(operation_ids):
    if len(operation_ids)<5:return []
    return sorted(operation_ids,key=lambda i:rank('site/'+i))[:10]

def primary(apps,operations):
    selected=[]
    for p in matches(apps):
        calls=[draw(operations.get(p[k],[])) for k in ('positive','zero')]
        if all(calls):selected.append((p,calls))
        if len(selected)==150:break
    return selected
