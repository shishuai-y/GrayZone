"""Analyze a fresh APK corpus. Network access requires --run."""
import argparse, csv, hashlib, json, os, shutil, subprocess, sys
from collections import defaultdict, Counter
from pathlib import Path
from statistics import mean

BASE=Path(__file__).resolve().parent
LIB=BASE/'src'/'labeling'
sys.path[:0]=[str(BASE/'src'/d) for d in ('static','labeling','')]
import pipeline, inventory, matching, prepare
from luna_formal_client import write

def table(path,rows,fields):
    with path.open('w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=fields.split(),extrasaction='ignore')
        w.writeheader()
        w.writerows(rows)

from context_builder import packets

def build(out,files):
    pipeline.DEST=out
    db=pipeline.database()
    apps,sites,failed=[],[],[]
    seen=set()
    with (out/'cases.jsonl').open('w',encoding='utf8') as stream:
        for i,path in enumerate(files,1):
            print(f"Scanning {i}/{len(files)}",flush=True)
            try:
                sha=hashlib.sha256(path.read_bytes()).hexdigest().upper()
                if sha in seen:continue
                meta={}
                digest,methods,calls=pipeline.scan(path,meta)
                if sha!=digest:raise ValueError('File changed during scan')
                structural=inventory.inventory(str(path),calls)
                ops={c['callsite_id']:c for c in calls if c['role']=='operation'}
                selected=[ops[k] for k in sorted(ops,key=lambda k:matching.rank('site/'+k))[:10]]
                inputs=list(packets(methods,selected,meta)) if selected else []
                with db:pipeline.save_scan(db,sha,methods,calls)
                del methods
            except (MemoryError, pipeline.sqlite3.Error):
                raise
            except Exception as e:
                failed.append(dict(path=str(path),error=f"{type(e).__name__}: {e}"))
                continue
            seen.add(sha)
            apps.append(dict(sha256=sha,package=meta['package'],target_sdk=meta['target_sdk'],
                             certificate_sha256=meta['certificate_sha256'],certificate_status=meta['certificate_status'],
                             apk_size=path.stat().st_size,operations=len(ops),sampled=len(selected),
                             methods=structural['methods'],counts=structural['counts']))
            for c,p in zip(selected,inputs):
                sites.append(dict(sha256=sha,id=p['id'],site=c['callsite_id'],category=c['category'],target=p['target'],**p.pop('stats')))
                stream.write(json.dumps(p)+'\n')
    table(out/'failures.csv',failed,'path error')
    if not apps:raise SystemExit('No valid APKs. See failures.csv.')
    print('Clustering operations',flush=True)
    pipeline.cluster_all(db)
    for r in sites:
        r['cluster'],r['representative']=db.execute(
            'SELECT a.cluster,c.rep FROM assignments a JOIN clusters c ON a.cluster=c.id WHERE a.id=?',(r['site'],)).fetchone()
    db.close()
    if sites:
        job=out/'job'
        (job/'inputs').mkdir(parents=True)
        for p in LIB.glob('luna_*.py'):shutil.copyfile(p,job/p.name)
        prepare.prepare(out/'cases.jsonl',job)
    table(out/'context.csv',sites,'id target core_methods core_characters total_methods total_characters omitted core_overflow')
    matching.assign_groups(apps)
    write(out/'index.json',dict(apps=apps,sites=sites,failures=len(failed)))

def upgrade_index(out,files):
    """Backfill identities for existing scans without repeating inference."""
    index=json.loads((out/'index.json').read_bytes())
    apps=index['apps']
    pending={a['sha256']:a for a in apps if 'certificate_sha256' not in a}
    if not pending:return
    from androguard.core.apk import APK
    from loguru import logger
    logger.remove()
    for path in files:
        digest=hashlib.sha256(path.read_bytes()).hexdigest().upper()
        if digest in pending:
            pending.pop(digest).update(pipeline.identity(APK(str(path))))
    if pending:raise ValueError('Missing original APKs for identity extraction')
    matching.assign_groups(apps)
    write(out/'index.json',index)

def summarize(out,meta):
    index=json.loads((out/'index.json').read_bytes())
    apps,sites=index['apps'],index['sites']
    grouped=defaultdict(list)
    for r in sites:
        f=out/'job'/'results'/'final'/(r['id']+'.json')
        r['label']=json.loads(f.read_bytes())['final'] if f.exists() else ''
        grouped[r['sha256']].append(r)
    table(out/'calls.csv',sites,'sha256 id site category target cluster representative label')
    counts=[]
    for a in apps:
        k=a['sha256']
        for cat,n in a['counts'].items():
            counts.append(dict(sha256=k,category=cat,count=n,per_1000=1000*n/max(1,a['methods'])))
        labels=Counter(r['label'] for r in grouped[k])
        a.update(market=meta.get(k,{}).get('market',''),completed=a['sampled']-labels[''],gray=labels['gray'],invalid=labels['invalid'],
                 undetermined=labels['undetermined'],gray_pct='',vt_detection=meta.get(k,{}).get('vt_detection',''))
        if a['sampled'] and not labels['']:a['gray_pct']=100*a['gray']/a['sampled']
    table(out/'inventory.csv',counts,'sha256 category count per_1000')
    table(out/'apps.csv',apps,'sha256 package certificate_sha256 certificate_status package_certificate_group target_sdk apk_size methods operations sampled completed gray undetermined invalid gray_pct vt_detection market')
    eligible={}
    for a in apps:
        k=a['sha256']
        if (a['market']=='Google Play' and a['certificate_sha256']
            and a['package'] and a['sampled']>=5 and str(a['target_sdk']).isdigit()):
            eligible[k]=dict(a,target_sdk=str(a['target_sdk']),sdk_year='',
                             apk_size=str(a['apk_size']),vt_detection=a['vt_detection'])
    byid={a['sha256']:a for a in apps}
    pairs=[]
    for p in matching.matches(eligible)[:150]:
        h,z=[byid[p[k]]['gray_pct'] for k in ('positive','zero')]
        pairs.append(dict(high=p['positive'],zero=p['zero'],high_pct=h,zero_pct=z,gap_pp=h-z if '' not in (h,z) else ''))
    table(out/'pairs.csv',pairs,'high zero high_pct zero_pct gap_pp')
    features=[]
    for k,rows in grouped.items():
        if byid[k]['gray_pct']=='':continue
        freq=Counter((r['category'],r['label']) for r in rows if r['label'] in ('gray','benign_use','abuse'))
        features.extend(dict(sha256=k,category=c,intent=i,count=n,share=n/len(rows)) for (c,i),n in freq.items())
    table(out/'intent_features.csv',features,'sha256 category intent count share')
    summary=dict(apps=len(apps),failed=index['failures'],sampled=len(sites),completed=sum(a['completed'] for a in apps),
                 pairs=len(pairs),mean_gap_pp=mean(p['gap_pp'] for p in pairs) if pairs and all(p['gap_pp']!='' for p in pairs) else None)
    write(out/'summary.json',summary)
    print(summary,flush=True)
    return len(sites)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--apk-dir',type=Path,required=True)
    p.add_argument('--output',type=Path,default=Path('local/run'))
    p.add_argument('--metadata',type=Path)
    p.add_argument('--run',action='store_true',help='Send sampled code to OpenAI; charges apply')
    p.add_argument('--workers',type=int,default=3,choices=range(1,9))
    p.add_argument('--limit',type=int)
    a=p.parse_args()
    if not __debug__:p.error('Disable Python optimization')
    if a.run and not os.environ.get('OPENAI_API_KEY','').strip():p.error('Set OPENAI_API_KEY locally')
    files=sorted(f for f in a.apk_dir.rglob('*') if f.is_file() and f.suffix.lower()=='.apk')
    if not files:p.error('No APKs found')
    meta={}
    if a.metadata:
        with a.metadata.open(encoding='utf-8-sig',newline='') as stream:
            reader=csv.DictReader(stream)
            if not {'sha256','vt_detection','market'}.issubset(reader.fieldnames or []):
                p.error('Metadata requires sha256,vt_detection,market')
            for row in reader:
                key=(row['sha256'] or '').strip().upper()
                vt=(row['vt_detection'] or '').strip()
                if key in meta or len(key)!=64 or set(key)-set('0123456789ABCDEF'):
                    p.error(f'Invalid or duplicate SHA-256 at line {reader.line_num}')
                if vt and not (vt.isascii() and vt.isdecimal()):
                    p.error(f'Invalid detection count at line {reader.line_num}')
                meta[key]=dict(vt_detection=vt,market=(row['market'] or '').strip())
    out=a.output.resolve()
    manifest=[[str(f.resolve()),f.stat().st_size,f.stat().st_mtime_ns] for f in files]
    if out.exists():
        if not (out/'context.csv').exists() or not (out/'index.json').exists() or json.loads((out/'files.json').read_bytes())!=manifest:
            p.error('Use a fresh output folder for changed inputs or an interrupted scan')
        upgrade_index(out,files)
    else:
        out.mkdir(parents=True)
        write(out/'files.json',manifest)
        build(out,files)
    print('Output:',out)
    if summarize(out,meta) and a.run:
        for script in LIB.glob('luna_*.py'):
            if script.read_bytes()!=(out/'job'/script.name).read_bytes():
                p.error('Labeling scripts changed. Use a fresh output directory.')
        cmd=[sys.executable,str(out/'job'/'luna_formal_client.py'),'--run','--workers',str(a.workers)]
        if a.limit is not None:cmd+=['--limit',str(a.limit)]
        try:subprocess.run(cmd,check=True)
        finally:summarize(out,meta)

if __name__=='__main__':main()
