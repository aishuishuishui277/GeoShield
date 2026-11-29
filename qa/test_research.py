"""Controlled clock, real loopback HTTP, independent SQLite state. No public traffic."""
import concurrent.futures
import contextlib
import http.server
import json
import sys
import sqlite3
import subprocess
import tempfile
import threading
import urllib.request
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"trial"))
import research as r

class Endpoint(http.server.BaseHTTPRequestHandler):
    gets=0
    posts=0
    def do_GET(self):
        Endpoint.gets+=1
        self.send_response(200);self.end_headers();self.wfile.write(b"ok")
    def do_POST(self):
        payload=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert payload["channel"]=="akile" and payload["id"]=="test4"
        Endpoint.posts+=1;self.send_response(201);self.end_headers()
        self.wfile.write(b'{"status":"accepted","ticket_id":"LOCAL-1","receipt":"created by local fixture"}')
    def log_message(self,*args):pass

with tempfile.TemporaryDirectory() as temp, http.server.ThreadingHTTPServer(("127.0.0.1",0),Endpoint) as server:
    threading.Thread(target=server.serve_forever,daemon=True).start()
    url="http://127.0.0.1:"+str(server.server_port)
    def sample(task):
        rows=[]
        for name in ("echo-before","music","echo-after"):
            with urllib.request.urlopen(url,timeout=3) as response:
                rows.append(dict(name=name,code=response.status,status="AVAILABLE",country="",sample_bytes=len(response.read()),challenge_signal=False,written=True))
        return dict(task=task,ip="192.0.2.8",before="192.0.2.8",observed="192.0.2.8",verified=True,requests=rows,state="MAINTAINING",signs=None,recovered=None,recurrences=0)
    db=sqlite3.connect(Path(temp)/"test.db");db.executescript(r.SCHEMA)
    for name,period in (("a",1200),("b",3600),("c",21600)):
        db.execute("INSERT INTO schedules VALUES(?,?,1,NULL)",(name,period))
    for now in range(0,21601,600):r.tick(db,None,now,sample)
    assert [row[0] for row in db.execute("SELECT count(*) FROM rounds GROUP BY task ORDER BY task")]==[19,7,2]
    assert Endpoint.gets==84
    db.execute("UPDATE schedules SET enabled=0")
    r.tick(db,None,48000,sample);assert Endpoint.gets==84
    for provider,value,at in [('IPLark',66,1),('IPLark',65,3601),('other',66,2)]:
        db.execute("INSERT INTO scores VALUES(?,?,?,?,?,?,?,?)",('192.0.2.8',provider,'score','fixture',at,value,'higher_better','controlled'))
    result=r.report(db);assert len(result['descriptive_intervals'])==1 and result['descriptive_intervals'][0]['delta']==-1
    target=dict(ID="test4",Node="test",Family=4,IP="192.0.2.8",Outlet="v4",Interface="lo",Source="127.0.0.1",State="MAINTAINING",Incidents=1,FirstBad="2026-01-01",Target="JP",Authority={},Products={"music":{"Status":"BAD","Raw":"region limited","Hash":"test"}})
    cfg=Path(temp)/"cfg";cfg.write_text(json.dumps(dict(Recovery={"Node":"test"},Outlets=[dict(Name="v4",Family=4,ExpectedIP="192.0.2.8",Source="127.0.0.1",Interface="lo",Role="native",Kind="direct")])))
    adapter=Path(temp)/"ticket";adapter.write_text('#!/usr/bin/env python3\nimport sys,urllib.request\nprint(urllib.request.urlopen(urllib.request.Request('+repr(url)+',data=sys.stdin.buffer.read()),timeout=3).read().decode())\n');adapter.chmod(0o700)
    a=SimpleNamespace(config=cfg,channel="akile",adapter=adapter,action="submit")
    r.event(db,"test4","akile","MANUAL_REQUIRED",{})
    assert r.correction(db,a,target)["state"]=="RECEIPT"
    try:r.correction(db,a,target)
    except ValueError:pass
    else:raise AssertionError("duplicate accepted")
    assert r.same_ip("2001:0db8::1","2001:db8::1")
    orig=json.loads(cfg.read_text());bad=json.loads(cfg.read_text());bad["Outlets"][0]["ProxyPasswordFile"]="test"
    cfg.write_text(json.dumps(bad))
    try:r.check_binding(a,target)
    except ValueError:pass
    else:raise AssertionError("native proxy credential accepted")
    cfg.write_text(json.dumps(orig))
    assert result["groups"]["a/1200s"]["target_outcomes"]["music"]["attempted"]==19
    for status,expected,limit in (("not_sent","NOT_SENT",2),("ambiguous","OUTCOME_UNKNOWN",1)):
        a.channel="panstar"
        db.execute("DELETE FROM cases WHERE task='test4' AND channel='panstar'")
        r.event(db,"test4","panstar","MANUAL_REQUIRED",{})
        adapter.write_text("#!/bin/sh\necho '"+json.dumps({"status":status,"reason":"fixture"})+"'\n")
        for _ in range(limit):assert r.correction(db,a,target)["state"]==expected
        try:r.correction(db,a,target)
        except ValueError:pass
        else:raise AssertionError("retry limit bypassed")
    a.adapter=None
    for state in ("MANUAL_REQUIRED","REPORTED"):
        db.execute("DELETE FROM cases WHERE task='test4' AND channel='panstar'")
        r.event(db,"test4","panstar",state,{})
        try:r.correction(db,a,target)
        except ValueError:pass
        else:raise AssertionError("unauthorized or duplicate dispatch")
    slot=Path(temp)/"concurrent.db"
    with sqlite3.connect(slot) as other:
        other.executescript(r.SCHEMA)
        other.execute("INSERT INTO schedules VALUES('same',1200,1,NULL)")
    fake=Path(temp)/"probe"
    fake.write_text("#!/usr/bin/env python3\nimport json,urllib.request,time\n"
                    +"urllib.request.urlopen("+repr(url)+",timeout=3).read()\n"
                    +"time.sleep(0.2)\nprint(json.dumps({'task':'same'}))\n")
    fake.chmod(0o700)
    cmd=[sys.executable,r.__file__,"tick","--ledger",str(slot),"--config",str(cfg),"--binary",str(fake),"--native-db",str(cfg)]
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        results=list(pool.map(subprocess.run,(cmd,cmd)))
    assert all(x.returncode==0 for x in results) and Endpoint.gets==85
    with sqlite3.connect(slot) as other:
        assert other.execute("SELECT count(*),count(data) FROM rounds").fetchone()==(1,1)
    assert Endpoint.posts==1
    print(json.dumps(dict(controlled_rounds=[19,7,2],period_get_requests=84,concurrent_workers=2,concurrent_get_requests=Endpoint.gets-84,ticket_posts=Endpoint.posts,score_series_separate=True,paused=True)))
