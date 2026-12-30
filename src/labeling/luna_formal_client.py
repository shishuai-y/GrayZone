"""Portable task driver. Offline by default. Python 3.10+."""
import argparse,concurrent.futures as cf,csv,hashlib,json,os,re,time,zipfile
from urllib import request,error
from pathlib import Path
from collections import Counter
from luna_gray_review import decide,packet,FOOT
from luna_operation_v2 import render
from luna_short_refs import restore
ROOT=Path(__file__).resolve().parent
MODEL=os.getenv("OPENAI_MODEL","gpt-6-luna")
ENDPOINT="https://api.openai.com/v1/responses"
def sha(data):return hashlib.sha256(data).hexdigest()
def write(path,obj):
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj,ensure_ascii=False,indent=1),encoding="utf8")
    tmp.replace(path)
def unpack(raw):
    try:
        x=json.loads(re.sub(r"^\x60\x60\x60(?:json)?\s*|\s*\x60\x60\x60$","",raw.strip()))
        return x if isinstance(x,dict) else {}
    except ValueError:return {}
def parse(raw,cid,target,legacy):
    x=unpack(raw)
    intent=x.get("intent")
    valid=intent in ("gray","abuse","benign_use","undetermined")
    if legacy:
        return intent if valid else "invalid"
    if x.get("case_id")!=cid or x.get("target_ref")!=target:return "invalid"
    scope=x.get("scope_status")
    if scope=="in_scope" and valid and isinstance(x.get("decision_reason"),str):return intent
    if scope in ("scope_uncertain","out_of_scope","context_only") and intent=="not_applicable":return intent
    return "invalid"
def route(r,msg,raw):
    cid,t=r["id"],r["target"]
    if r["mode"]!="main" or parse(raw,cid,t,False)=="invalid":
        return "keep",None,t,{}
    text=msg.rstrip()
    if not text.endswith(FOOT):text+="\n\n"+FOOT
    text+="\n"
    review,short,inv,hint=render(text,cid,t)
    why=decide(unpack(raw),"in_scope" in hint,text.split("\nCase "+cid+"\nTarget ",1)[1])
    if why=="keep":return why,None,t,{}
    if why in ("scope","insufficient"):return why,review,short,inv
    return why,packet(text,cid,t),t,{}
def cost(u):
    n=u["input_tokens"];c=u.get("cached_input_tokens",0);w=u.get("cache_write_input_tokens",0)
    assert 0<=c+w<=n
    return ((.10*(n-c-w)+.01*c+.125*w)*(2 if n>272000 else 1)+u["output_tokens"]*(.75 if n>272000 else .50))/1e6

class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None

def call(data,api_key,proxy):
    body=dict(model=MODEL,input=data.decode("utf8"),reasoning={"effort":"medium"},
              store=False,tools=[],truncation="disabled")
    req=request.Request(ENDPOINT,data=json.dumps(body,ensure_ascii=False).encode("utf8"),
                        headers={"Content-Type":"application/json","Authorization":"Bearer "+api_key})
    opener=request.build_opener(request.ProxyHandler({"https":proxy} if proxy else {}),NoRedirect())
    start=time.monotonic()
    try:
        with opener.open(req,timeout=1200) as response:
            obj=json.load(response)
    except error.HTTPError as exc:
        raise RuntimeError(f"Responses API returned HTTP {exc.code}. Check credentials, model access and limits.") from None
    except OSError:
        raise RuntimeError("API transport failed. Check request status before retrying.") from None
    usage=obj.get("usage") or {}
    u=dict(input_tokens=usage["input_tokens"],output_tokens=usage["output_tokens"],
           cached_input_tokens=(usage.get("input_tokens_details") or {}).get("cached_tokens",0),
           reasoning_output_tokens=(usage.get("output_tokens_details") or {}).get("reasoning_tokens",0))
    output=obj.get("output") or []
    tools=[m["type"] for m in output if m["type"] not in ("message","reasoning")]
    messages=[m for m in output if m["type"]=="message" and m.get("role")=="assistant"]
    answer=""
    if obj.get("status")=="completed" and len(messages)==1 and not tools:
        parts=messages[0]["content"]
        if all(p["type"]=="output_text" for p in parts):
            answer="".join(p["text"] for p in parts)
    # The thread field stores the response ID for compatibility with saved API receipts.
    return dict(requested_model=MODEL,returned_model=obj.get("model"),effort="medium",
                source="responses_api",thread=obj["id"],status=obj.get("status"),
                input_sha256=sha(data),usage=u,api_usd=cost(u),seconds=round(time.monotonic()-start,2),
                answer=answer,tools=tools)
def read_packet(r):
    path=ROOT/"inputs"/(r["id"]+".txt")
    data=path.read_bytes()
    if sha(data)!=r["sha256"]:raise ValueError("packet hash mismatch "+r["id"])
    return data
def run_case(r,api_key,proxy,out):
    cid=r["id"]; t=r["target"]
    def stage(n,data):
        path=out/"receipts"/(cid+"_"+str(n)+".json")
        if path.is_file():rec=json.loads(path.read_bytes())
        else:
            rec=call(data,api_key,proxy)
            write(path,rec)
        if rec.get("source")!="responses_api" or rec["input_sha256"]!=sha(data) or rec["requested_model"]!=MODEL or rec["effort"]!="medium":
            raise ValueError("incompatible receipt")
        if rec.get("status","completed")!="completed":raise RuntimeError("Incomplete API response. Inspect receipt before retrying.")
        if not rec["thread"] or rec["tools"]:raise RuntimeError("isolation check failed")
        return rec
    data=read_packet(r)
    one=stage(1,data)
    why,second,target,inv=route(r,data.decode(),one["answer"])
    results=[one]
    if second:
        results.append(stage(2,second.encode()))
    label=parse(results[-1]["answer"],cid,target,r["mode"]=="legacy")
    u=Counter()
    for rec in results:u.update(rec["usage"])
    return dict(id=cid,first=parse(one["answer"],cid,t,r["mode"]=="legacy"),route=why,final=label,
                target=t,local_target=target,threads=[x["thread"] for x in results],usage=dict(u),
                api_usd=sum(x["api_usd"] for x in results),restored_answer=restore(results[-1]["answer"],inv))
def load():
    obj=json.loads((ROOT/"tasks.json").read_bytes())
    for name,h in obj["frozen"].items():
        if sha((ROOT/name).read_bytes())!=h:raise ValueError("changed protocol "+name)
    assert len({r["id"] for r in obj["tasks"]})==len(obj["tasks"])
    assert all(re.fullmatch("V[0-9A-F]{12}",r["id"]) for r in obj["tasks"])
    return obj["tasks"]
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--run",action="store_true")
    p.add_argument("--workers",type=int,default=3,choices=range(1,9))
    p.add_argument("--limit",type=int)
    p.add_argument("--proxy")
    p.add_argument("--export",action="store_true")
    a=p.parse_args()
    if a.run and a.export:p.error("Choose either --run or --export.")
    rows=load()
    out=ROOT/"results"
    if a.export:
        if not (out/"progress.json").exists():raise ValueError("No results")
        with zipfile.ZipFile(ROOT/"Luna-results.zip","w",zipfile.ZIP_DEFLATED) as z:
            for f in out.rglob("*.json"):z.write(f,f.relative_to(out))
        print("Luna-results.zip");return
    if not a.run:
        for i,r in enumerate(rows,1):
            read_packet(r)
            if i%500==0:print(i,flush=True)
        print("Offline verification OK",len(rows));return
    api_key=os.environ.get("OPENAI_API_KEY","").strip()
    if a.run and not api_key:raise SystemExit("Set OPENAI_API_KEY locally before --run.")
    out.mkdir(exist_ok=True)
    lock=(out/"run.lock").open("a+b")
    if os.name=="nt":
        import msvcrt
        lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
    else:
        import fcntl
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    done=set();threads=set();usage=Counter();errors={};usd=0.
    mode="responses_api"
    if (out/"driver.json").exists():
        if json.loads((out/"driver.json").read_bytes())!=dict(mode=mode,model=MODEL):
            raise ValueError("Use a separate folder for each client and model.")
    else:write(out/"driver.json",dict(mode=mode,model=MODEL))
    def record(v):
        nonlocal usd
        if not threads.isdisjoint(v["threads"]) or len(set(v["threads"]))!=len(v["threads"]):raise ValueError("duplicate API response ID")
        threads.update(v["threads"]);done.add(v["id"]);usage.update(v["usage"]);usd+=v["api_usd"]
    def publish():
        write(out/"progress.json",dict(total=len(rows),completed=len(done),calls=len(threads),usage=dict(usage),
              api_equivalent_usd=usd,errors=errors,accounting="Completed cases only. See receipts for any interrupted case."))
        print(f"{len(done)}/{len(rows)} cases, {len(threads)} calls, {len(errors)} failed",flush=True)
    for r in rows:
        path=out/"final"/(r["id"]+".json")
        if path.exists():
            v=json.loads(path.read_bytes())
            assert v["id"]==r["id"]
            record(v)
    pending=[r for r in rows if r["id"] not in done]
    if a.limit is not None:pending=pending[:max(a.limit,0)]
    publish()
    with cf.ThreadPoolExecutor(max_workers=a.workers) as pool:
        active={}
        while active or pending:
            while pending and len(active)<a.workers and not errors:
                r=pending.pop(0)
                active[pool.submit(run_case,r,api_key,a.proxy,out)]=r
            if not active:break
            job=next(cf.as_completed(active));r=active.pop(job)
            try:
                z=job.result()
                record(z);write(out/"final"/(r["id"]+".json"),z)
            except Exception as exc:errors[r["id"]]=str(exc)[:200]
            publish()
    if errors:raise SystemExit("Paused. Inspect results/progress.json. Re-run to resume.")
if __name__=="__main__":main()
