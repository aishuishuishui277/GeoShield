"""Run the CLI round twice with a controlled form adapter. No external traffic."""
import contextlib
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "trial"))
import google_workflow as workflow
import research

def run_case(directory, outcome):
    task = dict(ID="native6", State="MAINTAINING", Family=6, IP="2001:db8::24",
                Target="JP", Authority={}, Node="fixture", Outlet="v6", Source="2001:db8::24", Interface="lo")
    observed = dict(task=task["ID"], time="fixture", family=6, verified=True, observed=task["IP"],
                    requests=[dict(name="Chrome Variations country", status="OBSERVED", country="CN")])
    config = directory / "config.json"
    config.write_text(json.dumps(dict(Recovery={"Node":"fixture"}, Outlets=[dict(
        Name="v6", ExpectedIP=task["IP"], Source=task["Source"], Interface="lo", Family=6, Kind="direct", Role="native")])))
    ledger = directory / "research.db"
    calls = directory / "calls"
    adapter = directory / "adapter.py"
    adapter.write_text("""
import json,sys
from pathlib import Path
job=json.load(sys.stdin)
with Path(sys.argv[1]).open('a') as f:f.write(job['ip']+'\\n')
p=dict(form=job['form'],address=job['ip'],country=job['country'],outcome=sys.argv[2],observed_text='fixture only')
if p['outcome']=='AUTH_REQUIRED':p['pre_dispatch_failure']=True
else:p['confirmation']='fixture confirmation'
print(json.dumps(p))
""")
    settings = directory / "settings.json"
    settings.write_text(json.dumps(dict(run="fixture", config=str(config), binary="fixture",
        native_db="unused", ledger=str(ledger), authorized=[task["IP"]], browser_command=[sys.executable,str(adapter),str(calls),outcome])))
    with patch.object(sys, "argv", ["google_workflow", "round", "--settings", str(settings)]), \
         patch.object(research, "tasks", return_value={task["ID"]:task}), \
         patch.object(research, "recovery", return_value=observed), contextlib.redirect_stdout(io.StringIO()):
        for now in [1800000000, 1800001200]:
            with patch.object(workflow.time, "time", return_value=now):
                workflow.main()
    with sqlite3.connect(ledger) as db:
        assert db.execute("SELECT outcome FROM google_clicks").fetchall()==[(outcome,)]
        rounds=db.execute("SELECT decision FROM google_rounds ORDER BY slot").fetchall()
        assert rounds==[("READY_FOR_OFFICIAL_FORM",),("AUTH_REQUIRED" if outcome=="AUTH_REQUIRED" else "TRACK_EXISTING",)]
    assert calls.read_text().splitlines()==[task["IP"]]

for state in ("FORM_SUBMITTED","AUTH_REQUIRED"):
    with tempfile.TemporaryDirectory() as d:
        run_case(Path(d),state)
print("two controlled CLI rounds per case; each calls the adapter once; zero public submissions")
