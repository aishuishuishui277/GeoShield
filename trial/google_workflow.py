"""Native side of the Google single-address correction workflow (Linux)."""
import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
import uuid

import research as base

URL = base.CHANNELS["google"]
PERIOD = 1200
SCHEMA = """
CREATE TABLE IF NOT EXISTS google_rounds(
 run TEXT, slot INTEGER, task TEXT, started REAL, sample TEXT, decision TEXT,
 PRIMARY KEY(run,slot,task));
CREATE TABLE IF NOT EXISTS google_score_checks(ip TEXT,at REAL,data TEXT,PRIMARY KEY(ip,at));
CREATE TABLE IF NOT EXISTS google_clicks(
 token TEXT PRIMARY KEY, task TEXT, ip TEXT, country TEXT, at REAL,
 outcome TEXT, completed REAL, evidence TEXT);
"""
TERMINAL = {"REPORTED", "RECEIPT", "REPLY", "SENDING", "OUTCOME_UNKNOWN",
            "FORM_SUBMITTED", "ACKNOWLEDGED", "SENT_PENDING", "CHANNEL_REJECTED"}

def address_allowed(ip, scopes):
    address = ipaddress.ip_address(ip)
    return any(address in ipaddress.ip_network(s, strict=True) for s in scopes)

def recent_bad(sample):
    return sample["verified"] and any(
        (p["name"] == "Chrome Variations country" and p["status"] == "OBSERVED"
         and p["country"] and p["country"] != "JP")
        or (p["name"] == "YouTube Music region page" and p["status"] == "REGION_RESTRICTED")
        for p in sample["requests"])

def decision(db, task, sample, manual=False):
    if not sample["verified"] or not base.same_ip(sample["observed"],task["IP"]):
        return "SOURCE_UNVERIFIED"
    if not recent_bad(sample):
        return "OBSERVE"
    case = db.execute("SELECT state FROM cases WHERE task=? AND channel='google'",(task["ID"],)).fetchone()
    if task.get("Submitted") or (case and case[0] in TERMINAL):
        return "TRACK_EXISTING"
    if case and case[0]=="AUTH_REQUIRED" and not manual:
        return "AUTH_REQUIRED"
    if db.execute("SELECT count(*) FROM google_clicks WHERE task=? AND outcome!='AUTH_REQUIRED'",(task["ID"],)).fetchone()[0] >= 2:
        return "ATTEMPTS_EXHAUSTED"
    return "READY_FOR_OFFICIAL_FORM"

def observe(db, a, cfg, task, slot):
    key=(cfg["run"],slot,task["ID"])
    with db:
        if not db.execute("INSERT OR IGNORE INTO google_rounds VALUES(?,?,?,?,NULL,'STARTED')",
                          (*key,time.time())).rowcount:
            return
    try:
        base.check_binding(a,task)
        sample=base.recovery(a,"research-sample","--id",task["ID"])
        if sample["task"] != task["ID"] or sample["family"] != task["Family"]:
            raise ValueError("sample/task mismatch")
        status=decision(db,task,sample)
    except Exception as exc:
        status="ERROR"
        sample={"error":str(exc)[:300]}
    with db:
        db.execute("UPDATE google_rounds SET sample=?,decision=? WHERE run=? AND slot=? AND task=?",
                   (base.encode(sample),status,*key))

def daily_score(db, a, cfg, task):
    if not base.same_ip(cfg.get("daily_score_ip"),task["IP"]):return
    now=time.time()
    last=db.execute("SELECT max(at) FROM google_score_checks WHERE ip=?",(task["IP"],)).fetchone()[0]
    if last is not None and now-last<86400:return
    with db:db.execute("INSERT INTO google_score_checks VALUES(?,?,NULL)",(task["IP"],now))
    try:
        sample=base.recovery(a,"research-score","--id",task["ID"])
        quality=sample.get("quality")
        with db:
            if sample["verified"] and sample["task"]==task["ID"] and type(quality) is int and 0<=quality<=100:
                db.execute("INSERT INTO scores VALUES(?,?,?,?,?,?,?,?)",(task["IP"],"IPLark","quality","public-unknown",now,quality,"higher_better","native HTML score/100"))
    except Exception as exc:sample={"error":str(exc)[:300]}
    with db:db.execute("UPDATE google_score_checks SET data=? WHERE ip=? AND at=?",(base.encode(sample),task["IP"],now))

def claim(db, cfg, task, manual=False):
    key=task["ID"]
    row=db.execute("SELECT started,sample FROM google_rounds WHERE run=? AND task=? ORDER BY started DESC LIMIT 1",
                   (cfg["run"],key)).fetchone()
    if not row or not row[1] or time.time()-row[0]>PERIOD:
        raise ValueError("current native sample required")
    sample=json.loads(row[1])
    if sample.get("task")!=key or decision(db,task,sample,manual)!="READY_FOR_OFFICIAL_FORM":
        raise ValueError("not eligible or already reported")
    token=uuid.uuid4().hex
    with db:
        db.execute("INSERT INTO google_clicks VALUES(?,?,?,?,?,'RESERVED',NULL,NULL)",
                   (token,key,task["IP"],"JP",time.time()))
        db.execute("INSERT INTO cases VALUES(?,'google','SENDING',1) ON CONFLICT(task,channel) DO UPDATE SET state='SENDING',attempts=attempts+1",(key,))
    return dict(token=token,form=URL,ip=task["IP"],country="JP",family=task["Family"],
                asns=task["Authority"].get("ASNs"),informational_prefix=task["Authority"].get("Prefix"),
                scope="one literal address",native_sample=sample["time"])

def finish(db, token, proof):
    row=db.execute("SELECT task,ip,outcome FROM google_clicks WHERE token=?",(token,)).fetchone()
    if not row or row[2]!="RESERVED": raise ValueError("unknown or finalized dispatch")
    if proof.get("form")!=URL or ipaddress.ip_address(proof.get("address"))!=ipaddress.ip_address(row[1]) or proof.get("country")!="JP":
        raise ValueError("receipt does not identify the reserved official form and address")
    outcome=proof.get("outcome")
    if outcome not in {"NOT_SENT","AUTH_REQUIRED","CHANNEL_REJECTED","SENT_PENDING","FORM_SUBMITTED","ACKNOWLEDGED","OUTCOME_UNKNOWN"} or not proof.get("observed_text"):
        raise ValueError("explicit observed result required")
    if outcome in {"FORM_SUBMITTED","ACKNOWLEDGED"} and not proof.get("confirmation"):
        raise ValueError("official confirmation required")
    if outcome in {"AUTH_REQUIRED","NOT_SENT"} and not proof.get("pre_dispatch_failure"):
        raise ValueError("only retry a verified pre-dispatch failure")
    with db:
        db.execute("UPDATE google_clicks SET outcome=?,completed=?,evidence=? WHERE token=?",
                   (outcome,time.time(),base.encode(proof),token))
        db.execute("UPDATE cases SET state=? WHERE task=? AND channel='google'",(outcome,row[0]))
        db.execute("INSERT INTO events(task,channel,at,state,evidence) VALUES(?,'google',?,?,?)",
                   (row[0],time.time(),outcome,base.encode(proof)))
    return {"outcome":outcome}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("round","claim","finish","report"))
    p.add_argument("--settings",required=True);p.add_argument("--task");p.add_argument("--token")
    a=p.parse_args();cfg=json.loads(Path(a.settings).read_text())
    for k in ("config","native_db","binary","ledger"): setattr(a,k,cfg[k])
    scopes=cfg["authorized"];os.umask(0o077)
    with open(a.ledger+".lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX);db=sqlite3.connect(a.ledger);db.executescript(base.SCHEMA+SCHEMA)
        if a.action=="finish": result=finish(db,a.token,json.load(sys.stdin))
        elif a.action=="report":
            result=dict(score_checks=[dict(at=s,data=json.loads(x) if x else None) for s,x in db.execute("SELECT at,data FROM google_score_checks")],rounds=[dict(slot=s,task=t,started=at,decision=d,sample=json.loads(x) if x else None)
                for s,t,at,d,x in db.execute("SELECT slot,task,started,decision,sample FROM google_rounds WHERE run=? ORDER BY started",(cfg["run"],))],
                submissions=[dict(task=t,at=at,outcome=o,completed=c,evidence=json.loads(e) if e else None) for t,at,o,c,e in db.execute("SELECT task,at,outcome,completed,evidence FROM google_clicks")])
        else:
            wanted=[t for t in base.tasks(a).values() if t["Target"]=="JP" and address_allowed(t["IP"],scopes) and t["State"] not in ("PAUSED","RECOVERED")]
            if a.action=="claim":
                task=next((t for t in wanted if t["ID"]==a.task),None)
                if not task:raise ValueError("task outside authorized active scope")
                base.check_binding(a,task);result=claim(db,cfg,task,manual=True)
            else:
                slot=int(time.time())//PERIOD
                count=db.execute("SELECT count(DISTINCT slot) FROM google_rounds WHERE run=?",(cfg["run"],)).fetchone()[0]
                if cfg.get("max_slots") and count>=cfg["max_slots"]:return
                for t in wanted:
                    observe(db,a,cfg,t,slot)
                    daily_score(db,a,cfg,t)
                    state=db.execute("SELECT decision FROM google_rounds WHERE run=? AND slot=? AND task=?",(cfg["run"],slot,t["ID"])).fetchone()
                    if (cfg.get("anonymous_form") or cfg.get("browser_command") or cfg.get("browser_profile")) and state and state[0]=="READY_FOR_OFFICIAL_FORM":
                        # Re-evaluate current durable state even if this slot already had a decision.
                        latest=db.execute("SELECT sample FROM google_rounds WHERE run=? AND slot=? AND task=?",(cfg["run"],slot,t["ID"])).fetchone()
                        if decision(db,t,json.loads(latest[0]))!="READY_FOR_OFFICIAL_FORM":continue
                        from google_form import run
                        job=claim(db,cfg,t)
                        try:
                            if cfg.get("browser_command"):
                                response=subprocess.run(cfg["browser_command"],input=base.encode(job),capture_output=True,text=True,timeout=120,check=True)
                                proof=json.loads(response.stdout)
                            else:proof=run(job,cfg.get("browser_profile"),cfg.get("browser_executable"))
                        except Exception as exc:
                            proof=dict(form=URL,address=job["ip"],country="JP",outcome="OUTCOME_UNKNOWN",observed_text=type(exc).__name__)
                        finish(db,job["token"],proof)
                result={"run":cfg["run"],"slot":slot,"tasks":len(wanted)}
        print(base.encode(result))
if __name__=="__main__":
    try:main()
    except (ValueError,OSError,sqlite3.Error) as e:sys.exit(str(e))
