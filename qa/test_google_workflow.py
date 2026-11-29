"""Test the shared SQLite task boundary. Does not send to Google or IPLark."""
from pathlib import Path
import json,sqlite3,sys,time
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"trial"))
import google_workflow as g
import research as r
db=sqlite3.connect(":memory:")
db.executescript(r.SCHEMA+g.SCHEMA)
cfg={"run":"test","daily_score_ip":"192.0.2.15"}
assert g.address_allowed("2001:db8:4::2",["2001:db8:4::/64"])
assert not g.address_allowed("2001:db8:5::2",["2001:db8:4::/64"])
assert not g.address_allowed("192.0.2.22",["192.0.2.20"])
def sample(addr,tid):
    return dict(time="now",task=tid,ip=addr,family=6 if ":" in addr else 4,observed=addr,verified=True,
                requests=[dict(name="Chrome Variations country",status="OBSERVED",country="CN")])
def make(tid,addr):
    x=sample(addr,tid)
    db.execute("INSERT INTO google_rounds VALUES('test',1,?,?,?,'READY_FOR_OFFICIAL_FORM')",(tid,time.time(),json.dumps(x)))
    return dict(ID=tid,IP=addr,Target="JP",Family=x["family"],Authority={})
old=make("old","192.0.2.17")
r.event(db,"old","google","REPORTED",{})
assert g.decision(db,old,sample(old["IP"],"old"))=="TRACK_EXISTING"
t=make("v6","2001:0DB8:0000:0000:0000:0000:0000:0004")
bad=sample(t["IP"],"v6");bad["verified"]=False
assert g.decision(db,t,bad)=="SOURCE_UNVERIFIED"
job=g.claim(db,cfg,t)
try:g.claim(db,cfg,t)
except ValueError:pass
else:raise AssertionError("duplicate while dispatched")
proof=dict(form=g.URL,address="2001:db8::4",country="JP",observed_text="Report submitted",confirmation="Report submitted",outcome="FORM_SUBMITTED")
g.finish(db,job["token"],proof)
assert g.decision(db,t,sample(t["IP"],"v6"))=="TRACK_EXISTING"
blocked=make("anonymous","2001:db8::33")
ref={"form":g.URL,"address":blocked["IP"],"country":"JP","outcome":"AUTH_REQUIRED","pre_dispatch_failure":True,"observed_text":"Sign in"}
g.finish(db,g.claim(db,cfg,blocked)["token"],ref)
assert g.decision(db,blocked,sample(blocked["IP"],"anonymous"))=="AUTH_REQUIRED"
assert g.decision(db,blocked,sample(blocked["IP"],"anonymous"),manual=True)=="READY_FOR_OFFICIAL_FORM"
try:r.correction(db,SimpleNamespace(action="handoff",channel="google"),t)
except ValueError:pass
else:raise AssertionError("legacy path overwrote real receipt")
retry=make("retry","192.0.2.19")
proof.update(address=retry["IP"],outcome="NOT_SENT",pre_dispatch_failure=True,observed_text="no click")
for _ in range(2):g.finish(db,g.claim(db,cfg,retry)["token"],proof)
assert g.decision(db,retry,sample(retry["IP"],"retry"))=="ATTEMPTS_EXHAUSTED"
t=make("score","192.0.2.15");x=sample(t["IP"],"score");x["quality"]=65
with patch.object(r,"recovery",return_value=x) as net:
    g.daily_score(db,None,cfg,t);g.daily_score(db,None,cfg,t);g.daily_score(db,None,cfg,old)
    assert net.call_count==1
assert db.execute("SELECT value FROM scores").fetchall()==[(65.,)]
print("scope, historical submissions, dispatch lock, native identity, bounded retries, receipt and daily score checks passed")
