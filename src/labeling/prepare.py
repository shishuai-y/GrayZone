"""Prepare a new local run from authorized evidence. Never starts inference."""
from pathlib import Path
import hashlib, json, re, sys
from luna_formal_client import route,sha
from luna_gray_review import FOOT

def prepare(source,folder):
    base=Path(__file__).resolve().parent
    text=(base.parents[1]/'prompts/base.txt').read_text(encoding='utf8').rstrip()
    tasks=[]
    for line in Path(source).read_text(encoding='utf8').splitlines():
        r=json.loads(line)
        cid,t=r['id'],r['target']
        assert re.fullmatch('V[0-9A-F]{12}',cid)
        assert re.fullmatch('M[0-9a-f]{20}:[0-9]+',t)
        assert r['evidence'].count('▶')==1 and not any(x['id']==cid for x in tasks)
        message=f"{text}\n\nCase {cid}\nTarget {t}\nOriginal call: {r['api']}\n{r['evidence']}\n{FOOT}\n"
        task=dict(id=cid,target=t,mode='main',sha256=sha(message.encode()))
        probe=dict(case_id=cid,target_ref=t,scope_status='in_scope',decision_reason='test')
        for decision in ['gray','undetermined']:
            route(task,message,json.dumps(dict(probe,intent=decision)))
        tasks.append(task)
        (folder/'inputs'/(cid+'.txt')).write_bytes(message.encode())
    assert tasks
    frozen={p.name:sha(p.read_bytes()) for p in base.glob('luna_*.py')}
    (folder/'tasks.json').write_text(json.dumps(dict(tasks=tasks,frozen=frozen),indent=2))

if __name__=='__main__':
    import shutil
    folder=Path(sys.argv[2])
    folder.mkdir(parents=True,exist_ok=False)
    (folder/'inputs').mkdir()
    for p in Path(__file__).resolve().parent.glob('luna_*.py'):
        shutil.copyfile(p,folder/p.name)
    prepare(sys.argv[1],folder)
    print('Prepared local inputs only.')
