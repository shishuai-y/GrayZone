"""Structural inventory for one authorized local APK."""
import json, re, sys
from collections import Counter
from itertools import islice
from androguard.core.apk import APK
from androguard.core.dex import DEX
from loguru import logger
from pipeline import scan, Matcher

def inventory(path,calls=None):
    logger.remove()
    matcher=Matcher()
    counts=Counter()
    methods=0
    for blob in islice(APK(path).get_all_dex(),8):
        if len(blob)>120*1024*1024:
            continue
        for method in DEX(blob).get_encoded_methods():
            methods+=1
            for ins in islice(method.get_instructions(),3000):
                if not ins.get_name().startswith('invoke'):
                    continue
                match=re.search(r'L([^;]+);->([^(]+)\(',ins.get_output())
                if match:
                    cat=matcher.match(match[1].replace('/','.'),match[2].strip(),'legacy_exact')
                    if cat:counts[cat]+=1
    if calls is None:_,_,calls=scan(path)
    queries=Counter(c['category'] for c in calls if c['role']=='operation'
        and c['category'] in ('contacts','call_log')
        and c['api_class']=='android.content.ContentResolver' and c['api_method']=='query')
    return dict(methods=methods,counts=counts+queries,query_additions=queries)

if __name__=='__main__':
    print(json.dumps(inventory(sys.argv[1]),indent=2))
