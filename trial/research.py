"""Independent native observations and correction ledger. Run on the owning Linux node."""
import argparse
import collections
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import sqlite3
import subprocess
import time
import sys

PERIODS = (1200, 3600, 21600)
CHANNELS = {"google": "https://support.google.com/maps/workflow/9308722?hl=en",
            "akile": "https://akile.io/console/workticket", "panstar": "https://panstar.ai/console/support/create"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS schedules(task TEXT PRIMARY KEY, period INTEGER, enabled INTEGER, last REAL);
CREATE TABLE IF NOT EXISTS rounds(id INTEGER PRIMARY KEY, task TEXT, started REAL, period INTEGER, data TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS cases(task TEXT, channel TEXT, state TEXT, attempts INTEGER DEFAULT 0,
  PRIMARY KEY(task,channel));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, task TEXT, channel TEXT, at REAL, state TEXT, evidence TEXT);
CREATE TABLE IF NOT EXISTS score_notes(provider TEXT NOT NULL, note TEXT NOT NULL, recorded REAL NOT NULL, PRIMARY KEY(provider,note));
CREATE TABLE IF NOT EXISTS scores(ip TEXT, provider TEXT, metric TEXT, version TEXT, at REAL, value REAL, direction TEXT, source TEXT,
 PRIMARY KEY(ip,provider,metric,version,at));
"""
def encode(v):
    return json.dumps(v, ensure_ascii=False, allow_nan=False)

def recovery(a, action, *args):
    out = subprocess.run([a.binary, "recovery", action, "--db", a.native_db, "--config", a.config, *args],
                         capture_output=True, text=True, timeout=150, check=True)
    return json.loads(out.stdout)

def tasks(a):
    return {t["ID"]: t for t in recovery(a, "report", "--json").get("tasks") or []}

def same_ip(left, right):
    try:
        left, right = ipaddress.ip_address(left), ipaddress.ip_address(right)
        return (getattr(left, "ipv4_mapped", None) or left) == (getattr(right, "ipv4_mapped", None) or right)
    except ValueError:
        return False

def check_binding(a, t):
    c = json.loads(Path(a.config).read_text())
    ok = any(o.get("Name") == t["Outlet"] and same_ip(o.get("ExpectedIP"), t["IP"]) and o.get("Source")==t["Source"]
             and o.get("Interface")==t["Interface"] and o.get("Family")==t["Family"]
             and o.get("Kind")=="direct" and o.get("Role")=="native" and not o.get("Disabled")
             and not any(o.get(x) for x in ("Proxy","ProxySocket","ProxyEnv","ProxyPasswordFile")) for o in c["Outlets"])
    if c["Recovery"]["Node"]!=t["Node"] or not ok:
        raise ValueError("task does not match configured native outlet")

def tick(db, a, now=None, sample=None):
    now = time.time() if now is None else now
    for task, period in db.execute("SELECT task,period FROM schedules WHERE enabled=1 AND (last IS NULL OR last+period<=?) ORDER BY task",(now,)).fetchall():
        with db:
            db.execute("UPDATE schedules SET last=? WHERE task=?",(now,task))
            rid=db.execute("INSERT INTO rounds(task,started,period,error) VALUES(?,?,?,'interrupted or still running')",(task,now,period)).lastrowid
        try:
            data=(sample(task) if sample else recovery(a,"research-sample","--id",task))
            if data["task"]!=task: raise ValueError("sample task mismatch")
            with db: db.execute("UPDATE rounds SET data=?,error=NULL WHERE id=?",(encode(data),rid))
        except (subprocess.SubprocessError, ValueError, OSError) as e:
            with db: db.execute("UPDATE rounds SET error=? WHERE id=?",(str(e)[:300],rid))

def event(db,t,ch,state,data,increment=False):
    with db:
        db.execute("INSERT INTO cases VALUES(?,?,?,?) ON CONFLICT(task,channel) DO UPDATE SET state=excluded.state, attempts=cases.attempts+excluded.attempts",
                   (t,ch,state,int(increment)))
        db.execute("INSERT INTO events(task,channel,at,state,evidence) VALUES(?,?,?,?,?)",(t,ch,time.time(),state,encode(data)))

def proof(path):
    if not path: raise ValueError("attach nonempty receipt or reply")
    f=Path(path)
    if not f.is_file() or not f.stat().st_size: raise ValueError("attach nonempty receipt or reply")
    return {"file":f.name,"sha256":hashlib.sha256(f.read_bytes()).hexdigest()}

def correction(db,a,t):
    ch=a.channel
    row=db.execute("SELECT state,attempts FROM cases WHERE task=? AND channel=?",(t["ID"],ch)).fetchone() or ("NEW",0)
    state,attempts=row
    key=t["ID"]
    if a.action in ("reported","receipt","reply"):
        if a.action=="reported" and state in ("REPORTED","RECEIPT","REPLY","SENDING","OUTCOME_UNKNOWN","FORM_SUBMITTED","ACKNOWLEDGED","SENT_PENDING"): return {"state":state}
        if a.action=="reply" and state not in ("REPORTED","RECEIPT","REPLY","FORM_SUBMITTED","ACKNOWLEDGED","SENT_PENDING"):raise ValueError("no existing case")
        info={"operator_note":a.note}
        if a.action!="reported":info.update(proof(a.file))
        if not a.note:raise ValueError("describe the operator evidence and scope")
        new={"reported":"REPORTED","receipt":"RECEIPT","reply":"REPLY"}[a.action]
        event(db,key,ch,new,info);return {"state":new}
    if state in ("REPORTED","RECEIPT","REPLY","SENDING","OUTCOME_UNKNOWN","FORM_SUBMITTED","ACKNOWLEDGED","SENT_PENDING","CHANNEL_REJECTED") or (ch=="google" and t.get("Submitted")):
        raise ValueError("existing submission or uncertain outcome; reconcile evidence before further action")
    check_binding(a,t)
    if t["State"] in ("PAUSED","RECOVERED") or not t["Incidents"]:raise ValueError("task not active")
    evidence={p:{"result":v["Raw"],"sha256":v["Hash"]} for p,v in t["Products"].items() if v["Status"]=="BAD" and v["Hash"]}
    if not evidence or not t["FirstBad"] or not t["Target"]:raise ValueError("missing product or incident evidence")
    authority=t["Authority"]
    material={"id":key,"channel":ch,"url":CHANNELS[ch],"ip":t["IP"],"family":t["Family"],"target":t["Target"],
              "provider_confirmation":json.loads(Path(a.config).read_text())["Recovery"].get("ProviderReference") or "not supplied",
              "first_bad":t["FirstBad"],"products":evidence,"prefix":authority.get("Prefix"),"asn":authority.get("ASNs"),
              "holder":authority.get("Operator"),"registered_country":authority.get("RegisteredCountry"),"geofeed":authority.get("Result"),
              "request":"Please review the product country or confirm the deployment country and covering geofeed."}
    if a.action=="handoff":
        live=recovery(a,"portal-check","--id",key,"--kind",ch)
        portal=next((r for r in live["requests"] if r["name"]=="official-portal"),{})
        status="MANUAL_REQUIRED" if live["verified"] and 200<=portal.get("code",0)<400 else "PORTAL_UNCONFIRMED"
        event(db,key,ch,status,{"portal_probe":live,"material":material});return {"state":status,"material":material,"portal_probe":live}
    if not a.adapter or ch=="google":raise ValueError("authorized operator ticket adapter required; Google uses its interactive form")
    if state!="MANUAL_REQUIRED" and state!="NOT_SENT":raise ValueError("verify portal & material in handoff first")
    if attempts>=2:raise ValueError("attempt limit reached")
    event(db,key,ch,"SENDING",{"material_sha256":hashlib.sha256(encode(material).encode()).hexdigest()},True)
    try:
        ret=subprocess.run([str(Path(a.adapter).resolve())],input=encode(material),capture_output=True,text=True,timeout=40,check=True)
        reply=json.loads(ret.stdout)
        if reply.get("status")=="not_sent" and reply.get("reason"):
            event(db,key,ch,"NOT_SENT",{"reason":reply["reason"]});return {"state":"NOT_SENT"}
        if reply.get("status")!="accepted" or not isinstance(reply.get("ticket_id"),str) or not reply["ticket_id"].strip() or not reply.get("receipt"):
            raise ValueError("missing ticket receipt")
        event(db,key,ch,"RECEIPT",{"ticket_id":reply["ticket_id"],"receipt":reply["receipt"]});return {"state":"RECEIPT"}
    except (OSError,subprocess.SubprocessError,ValueError,AttributeError) as e:
        event(db,key,ch,"OUTCOME_UNKNOWN",{"reason":str(e)[:250]});return {"state":"OUTCOME_UNKNOWN"}

def report(db):
    summary={}; observed=[]
    for task,at,period,data,error in db.execute("SELECT task,started,period,data,error FROM rounds ORDER BY started"):
        k=f"{task}/{period}s"
        g=summary.setdefault(k,dict(rounds=0,missing_rounds=0,verified=0,probes=0,written=0,no_response_or_http_error=0,
                http403=0,http429=0,challenge_signals=0,sampled_body_bytes=0,targets={},target_outcomes={},products=[],public_echoes=[]))
        g["rounds"]+=1
        if error or not data:g["missing_rounds"]+=1;continue
        x=json.loads(data);g["verified"]+=int(x["verified"]);n=0
        g["public_echoes"].append([at,x["before"],x["observed"],x["verified"]])
        for q in x["requests"]:
            g["probes"]+=1;n+=q["written"];g["written"]+=q["written"];g["sampled_body_bytes"]+=q["sample_bytes"]
            g["no_response_or_http_error"]+=int(not q["code"] or q["code"]>=400 or q["status"]=="NETWORK_ERROR")
            g["http403"]+=int(q["code"]==403);g["http429"]+=int(q["code"]==429);g["challenge_signals"]+=int(q["challenge_signal"])
            target=q["name"];g["targets"][target]=g["targets"].get(target,0)+q["written"]
            outcomes=g["target_outcomes"].setdefault(target,dict(attempted=0,written=0,http403=0,http429=0,challenge_signals=0,errors=0))
            outcomes["attempted"]+=1
            outcomes["written"]+=q["written"]
            outcomes["http403"]+=q["code"]==403
            outcomes["http429"]+=q["code"]==429
            outcomes["challenge_signals"]+=q["challenge_signal"]
            outcomes["errors"]+=not q["code"] or q["code"]>=400 or q["status"]=="NETWORK_ERROR"
            if not target.startswith("echo-"):g["products"].append([at,target,q["status"],q["country"],x["verified"]])
        if x["verified"]:observed.append((x["ip"],at,period,n))
        g["recovery"]={k:x[k] for k in ("state","signs","recovered","recurrences")}
    for g in summary.values():
        complete=g["rounds"]-g["missing_rounds"]
        g["mean_written_per_completed_round"]=g["written"]/complete if complete else None
        g["failed_probe_fraction"]=g["no_response_or_http_error"]/g["probes"] if g["probes"] else None
    prior={};pairs=[];scores=[]
    for ip,p,m,v,at,value,direction,source in db.execute("SELECT * FROM scores ORDER BY at"):
        key=(ip,p,m,v,direction);scores.append(dict(ip=ip,provider=p,metric=m,version=v,at=at,value=value,direction=direction,source=source))
        if key in prior:
            start,prev=prior[key];counts=collections.Counter();rounds=collections.Counter()
            for address,t,period,n in observed:
                if address==ip and start<t<=at:counts[period]+=n;rounds[period]+=1
            pairs.append(dict(series=key,start=start,end=at,delta=value-prev,logged_verified_requests=dict(counts),logged_verified_rounds=dict(rounds)))
        prior[key]=(at,value)
    return {"groups":summary,"score_notes":[dict(provider=p,note=n,recorded=r) for p,n,r in db.execute("SELECT * FROM score_notes")],"scores":scores,"descriptive_intervals":pairs,"corrections":[dict(task=r[0],channel=r[1],state=r[2],attempts=r[3]) for r in db.execute("SELECT * FROM cases")]}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["schedule","pause","tick","report","history","score","score-note","handoff","reported","receipt","reply","submit"])
    p.add_argument("--config",required=True);p.add_argument("--native-db",required=True);p.add_argument("--ledger",required=True)
    p.add_argument("--binary",default="/opt/geoshield-trial/geoshield");p.add_argument("--task");p.add_argument("--period",type=int,choices=PERIODS,default=21600)
    p.add_argument("--channel",choices=CHANNELS,default="google");p.add_argument("--adapter");p.add_argument("--file");p.add_argument("--note")
    for opt in ("ip","provider","metric","version","at","source","direction"):p.add_argument("--"+opt)
    p.add_argument("--value",type=float);a=p.parse_args()
    os.umask(0o077);path=Path(a.ledger);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with open(str(path)+".lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX);db=sqlite3.connect(path);db.executescript(SCHEMA)
        if a.action=="tick":tick(db,a);return
        if a.action=="report":print(encode(report(db)));return
        if a.action=="history":
            for table in ("rounds","events"):
                for row in db.execute(f"SELECT * FROM {table} WHERE task=? ORDER BY id",(a.task,)): print(encode([table,*row]))
            return
        if a.action=="score-note":
            if not a.provider or not a.note:raise ValueError("provider and testimony required")
            with db:db.execute("INSERT OR IGNORE INTO score_notes VALUES(?,?,?)",(a.provider,a.note,time.time()))
            return
        if a.action=="score":
            if not all([a.ip,a.provider,a.metric,a.version,a.at,a.source,a.direction]) or a.value is None or not math.isfinite(a.value):raise ValueError("complete score observation required")
            if a.direction not in ("higher_better","higher_worse","unknown"):raise ValueError("unknown scale")
            stamp=dt.datetime.fromisoformat(a.at.replace("Z","+00:00"))
            if not stamp.tzinfo or stamp.timestamp()>time.time():raise ValueError("require actual observation timestamp with offset")
            with db:db.execute("INSERT INTO scores VALUES(?,?,?,?,?,?,?,?)",(str(ipaddress.ip_address(a.ip)),a.provider,a.metric,a.version,stamp.timestamp(),a.value,a.direction,a.source))
            return
        t=tasks(a).get(a.task)
        if not t:raise ValueError("specify an existing incident task")
        if a.action=="schedule":
            check_binding(a,t)
            with db:db.execute("INSERT INTO schedules VALUES(?,?,1,NULL) ON CONFLICT(task) DO UPDATE SET period=excluded.period,enabled=1",(a.task,a.period))
        elif a.action=="pause":
            with db:db.execute("UPDATE schedules SET enabled=0 WHERE task=?",(a.task,))
        else:print(encode(correction(db,a,t)))
if __name__=="__main__":
    try:main()
    except (ValueError,OSError,sqlite3.Error,subprocess.SubprocessError) as e:sys.exit(str(e))
