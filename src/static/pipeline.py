"""Local APK analysis. Use a new directory for every corpus."""
import sqlite3, hashlib, json, math, re, zipfile, sys
from pathlib import Path
from collections import Counter
from rules import Matcher
from formal_policy import evaluate, decision, handler_entries
from scope_boundary_evidence import watched, notification_callback, ancestry
STANDARD={'invoke-virtual','invoke-super','invoke-direct','invoke-static','invoke-interface'}
DEX_NAME=re.compile(r'^classes(?:[0-9]+)?[.]dex$')
SEED=20261117
def call_id(sha, dex, cls, name, descriptor, offset):
    identity = json.dumps([sha.lower(), dex, cls, name, descriptor, offset], separators=(",", ":"))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()
def method_text(m):
    return '\n'.join(f"{i['offset']:06d} {i['operation']} {i['operands']}" for i in m['instructions'])
def method_details(m,code,dex):
    entry=dict(access_flags=m.get_access_flags(),registers=None,incoming_words=None,exceptions=[])
    if code:
        entry.update(registers=code.get_registers_size(),incoming_words=code.get_ins_size())
        if code.get_tries_size():
            handlers=code.get_handlers();lookup={h.get_off()-handlers.get_off():h for h in handlers.get_list()}
            for t in code.get_tries():
                h=lookup[t.get_handler_off()]
                catches=[dict(type=dex.get_cm_type(a.get_type_idx()),target=a.get_addr()*2) for a in h.get_handlers()]
                if h.get_size()<=0:catches.append(dict(type='catch_all',target=h.get_catch_all_addr()*2))
                entry['exceptions'].append(dict(start=t.get_start_addr()*2,end_exclusive=(t.get_start_addr()+t.get_insn_count())*2,catches=catches))
    return entry

def identity(apk):
    package=apk.get_package() or ""
    try:
        certs=sorted({hashlib.sha256(c.dump()).hexdigest().upper() for c in apk.get_certificates()})
    except MemoryError:
        raise
    except Exception as exc:
        return dict(package=package,certificate_sha256="",certificate_status="error:"+type(exc).__name__)
    return dict(package=package,certificate_sha256=";".join(certs),
                certificate_status="extracted" if certs else "missing")

def scan(row,metadata=None):
    from loguru import logger
    logger.remove()
    from androguard.core.apk import APK
    from androguard.core.dex import DEX
    path=Path(row)
    sha=hashlib.sha256(path.read_bytes()).hexdigest().upper()
    apk=APK(str(path))
    if metadata is not None:
        if not apk.is_valid_APK():raise ValueError("Invalid Android manifest")
        from lxml import etree
        metadata.update(identity(apk),target_sdk=apk.get_target_sdk_version() or "",
                        manifest=etree.tostring(apk.get_android_manifest_xml(),encoding='unicode'))
    methods={};parents={};definitions=set();dexes=[];matcher=Matcher()
    with zipfile.ZipFile(path) as z:
        for name in sorted(n for n in z.namelist() if DEX_NAME.fullmatch(n)):
            data=z.read(name);dex=DEX(data);dexes.append((name,dex,hashlib.sha256(data).hexdigest()))
            for cls in dex.get_classes():parents[cls.get_name()]=cls.get_superclassname()
            for m in dex.get_encoded_methods():definitions.add((m.get_class_name(),m.get_name(),m.get_descriptor().replace(' ','')))
    if not dexes:raise ValueError("No DEX files")
    calls=[];callbacks=[]
    for dexname,dex,dexsha in dexes:
        for m in dex.get_encoded_methods():
            key=(m.get_class_name(),m.get_name(),m.get_descriptor().replace(' ',''));code=m.get_code()
            mid='M'+hashlib.sha256(json.dumps([dexname,*key]).encode()).hexdigest()[:20]
            entry=dict(id=mid,dex=dexname,caller_class=key[0],caller_method=key[1],caller_descriptor=key[2],instructions=[],edges=[],fields=[],has_handlers=bool(code and code.get_tries_size()),handler_entries=handler_entries(code) if code else [])
            if code is not None:
                offset=0;relevant=[];pcalls=[]
                for ins in m.get_instructions():
                    op,text=ins.get_name(),ins.get_output();entry['instructions'].append(dict(offset=offset,operation=op,operands=text))
                    if op.removesuffix('/range') in STANDARD:
                        cls,name,desc=dex.get_cm_method(ins.get_ref_kind());desc=''.join(desc) if isinstance(desc,(list,tuple)) else desc;desc=desc.replace(' ','')
                        owner=cls.removeprefix('L').removesuffix(';').replace('/','.')
                        entry['edges'].append(dict(offset=offset,target=[cls,name,desc]))
                        historical=matcher.match(owner,name,'prefix') or ''
                        role,cat=decision(owner,name,desc,historical);resolved=owner
                        if role=='out_of_review_scope' and cls in parents:
                            for base in ancestry(cls,parents)[1:]:
                                if (cls,name,desc) in definitions:break
                                base_owner=base.removeprefix('L').removesuffix(';').replace('/','.')
                                br,bc=decision(base_owner,name,desc,matcher.match(base_owner,name,'prefix') or '')
                                if br!='out_of_review_scope':role,cat,resolved=br,bc,base_owner;break
                                if (base,name,desc) in definitions:break
                        c=dict(offset=offset,api_class=resolved,referenced_api_class=owner,api_method=name,descriptor=desc,operands=text,role=role,category=cat)
                        if role!='out_of_review_scope':relevant.append(c)
                        if resolved=='android.content.ContentResolver' and role=='pending_scope':pcalls.append(c)
                    elif op.startswith(('iget','iput','sget','sput')):
                        entry['fields'].append(dict(offset=offset,operation=op,field=list(dex.get_cm_field(ins.get_ref_kind()))))
                    offset+=ins.get_length()
                argmethod=dict(entry,calls=[{k:c[k] for k in ('offset','api_class','api_method','descriptor','operands')} for c in relevant if watched(c['api_class'],c['api_method'])],provider_calls=pcalls)
                a,b=evaluate(argmethod);arguments={r['offset']:r for r in a+b}
                for c in relevant:
                    arg=arguments.get(c['offset'])
                    role,cat=decision(c['api_class'],c['api_method'],c['descriptor'],matcher.match(c['api_class'],c['api_method'],'prefix') or '',arg)
                    calls.append(dict(c,role=role,category=cat,method_id=mid,sha256=sha,
                        callsite_id=call_id(sha,dexname,*key,c['offset']),argument_evidence=arg or {}))
                if not m.get_access_flags()&0xA and notification_callback(*key,parents):callbacks.append(dict(method_id=mid,kind='notification_callback',descriptor=key[2]))
            if metadata is not None:entry['details']=method_details(m,code,dex)
            methods[mid]=entry
    if metadata is not None:metadata['parents']=parents
    return sha, methods, calls
def database():
    db = sqlite3.connect(DEST / 'production.sqlite', timeout=60)
    db.execute('PRAGMA journal_mode=WAL')
    db.executescript('''
    CREATE TABLE IF NOT EXISTS apps(sha TEXT PRIMARY KEY,status TEXT,scan_path TEXT,error TEXT,calls INTEGER,seconds REAL);
    CREATE TABLE IF NOT EXISTS methods(sha TEXT,mid TEXT,text TEXT,PRIMARY KEY(sha,mid));
    CREATE TABLE IF NOT EXISTS calls(id TEXT PRIMARY KEY,sha TEXT,mid TEXT,offset INTEGER,category TEXT,role TEXT,api_class TEXT,api_method TEXT,descriptor TEXT,draw_key TEXT);
    CREATE INDEX IF NOT EXISTS call_category ON calls(role,category,draw_key);
    CREATE TABLE IF NOT EXISTS assignments(id TEXT PRIMARY KEY,cluster TEXT,distance REAL);
    CREATE TABLE IF NOT EXISTS clusters(id TEXT PRIMARY KEY,category TEXT,n INTEGER,rep TEXT,rep_distance REAL);
    CREATE TABLE IF NOT EXISTS completed_categories(category TEXT PRIMARY KEY,n INTEGER,k INTEGER);
    ''')
    return db

def capacity(cat):
    for keys, value in [(('sms','telephony','exec','accessibility','clipboard'),80),
                        (('contacts','call_log','calendar','notification'),100),
                        (('location','camera','audio','recording'),150),
                        (('device_id','advertising_id','identifier'),120),
                        (('crypto','reflection','dynamic','app_inventory'),300)]:
        if any(k in cat for k in keys): return value
    return 200

def feature_text(row):
    return 'API='+row[1]+'.'+row[2]+row[3]+'\n'+row[4]

def cluster_all(db):
    import numpy as np
    from sklearn.cluster import MiniBatchKMeans
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics import pairwise_distances_argmin_min
    from threadpoolctl import threadpool_limits
    categories = list(db.execute("SELECT category,count(*) FROM calls WHERE role='operation' GROUP BY category ORDER BY category"))
    completed = {r[0] for r in db.execute('SELECT category FROM completed_categories')}
    query = "SELECT c.id,c.api_class,c.api_method,c.descriptor,m.text FROM calls c JOIN methods m ON c.sha=m.sha AND c.mid=m.mid WHERE c.role='operation' AND c.category=? "
    for cat, n in categories:
        if cat in completed: continue
        training = list(db.execute(query+'ORDER BY c.draw_key LIMIT 10000', (cat,)))
        k = min(len(training), 300, max(1, math.ceil(n/capacity(cat))))
        vec = TfidfVectorizer(analyzer='char_wb', ngram_range=(3,5), max_features=50000, min_df=2, dtype=np.float32)
        fallback = False
        try: X = vec.fit_transform(feature_text(r) for r in training)
        except ValueError:
            vec.set_params(min_df=1); X=vec.fit_transform(feature_text(r) for r in training); fallback=True
        km = MiniBatchKMeans(n_clusters=k, batch_size=2048, n_init=5, random_state=SEED)
        with threadpool_limits(limits=4): km.fit(X)
        # Crash recovery: replace only this unfinished category's derived assignments.
        db.execute('DELETE FROM assignments WHERE id IN (SELECT id FROM calls WHERE category=? AND role=?)', (cat,'operation'))
        db.execute('DELETE FROM clusters WHERE category=?', (cat,))
        count = Counter(); best = {}; assigned = 0
        cursor = db.execute(query+'ORDER BY c.id', (cat,))
        while True:
            batch = cursor.fetchmany(256)
            if not batch: break
            with threadpool_limits(limits=4):
                labels, distances = pairwise_distances_argmin_min(vec.transform(feature_text(r) for r in batch), km.cluster_centers_)
            inserts=[]
            for row, ci, distance in zip(batch, labels, distances):
                cid=cat+'#'+str(int(ci)); value=(float(distance),row[0]); count[cid]+=1
                if cid not in best or value<best[cid]: best[cid]=value
                inserts.append((row[0],cid,float(distance)))
            db.executemany('INSERT INTO assignments VALUES(?,?,?)', inserts); assigned+=len(batch)
        assert assigned == n
        db.executemany('INSERT INTO clusters VALUES(?,?,?,?,?)', ((cid,cat,count[cid],best[cid][1],best[cid][0]) for cid in sorted(count)))
        db.execute('INSERT INTO completed_categories VALUES(?,?,?)', (cat,n,len(count))); db.commit()
    assert db.execute('SELECT count(*) FROM assignments').fetchone()[0] == db.execute("SELECT count(*) FROM calls WHERE role='operation'").fetchone()[0]
    assert db.execute('SELECT COALESCE(sum(n),0) FROM clusters').fetchone()[0] == db.execute('SELECT count(*) FROM assignments').fetchone()[0]
    assert not db.execute('SELECT c.id FROM clusters c LEFT JOIN assignments a ON c.rep=a.id AND c.id=a.cluster WHERE a.id IS NULL LIMIT 1').fetchone()

def save_scan(db,sha,methods,calls):
    db.execute("insert into apps values(?, 'complete',NULL,NULL,?,NULL)",(sha,len(calls)))
    for mid in {c['method_id'] for c in calls}:
        db.execute('insert into methods values(?,?,?)',(sha,mid,method_text(methods[mid])))
    for c in calls:
        key=c['callsite_id']
        db.execute('insert into calls values(?,?,?,?,?,?,?,?,?,?)',(key,sha,c['method_id'],c['offset'],c['category'],c['role'],c['api_class'],c['api_method'],c['descriptor'],hashlib.sha256((str(SEED)+key).encode()).hexdigest()))

def main(folder,files):
    global DEST
    DEST=Path(folder)
    DEST.mkdir(parents=True,exist_ok=False)
    db=database()
    for filename in files:
        sha,methods,calls=scan(filename)
        with db:
            save_scan(db,sha,methods,calls)
        print(sha,len(calls))
    cluster_all(db)
    db.close()

if __name__=='__main__':
    if len(sys.argv)<3:sys.exit('Usage: pipeline.py NEW_DIRECTORY APK [APK ...]')
    main(sys.argv[1],sys.argv[2:])
