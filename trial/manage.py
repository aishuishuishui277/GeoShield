"""Install and manage isolated GeoShield systemd units. Run as root on Linux."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys

ROOT = Path("/opt/geoshield-trial")
STATE = Path("/var/lib/geoshield-trial")
UNITS = Path("/etc/systemd/system")
MARK = "GeoShield independent trial v0.5"
ROLES = ("entry", "recovery", "warp", "peer")
def unit(role):
    return "geoshield-trial-" + role + ".service"
def ctl(*args,check=True):
    return subprocess.run(["systemctl", *args], check=check)
def owned():
    return ROOT.is_dir() and (ROOT/"owner").is_file() and (ROOT/"owner").read_text()==MARK
def install(args):
    src=Path(__file__).resolve().parent.parent
    arch={"x86_64":"amd64","aarch64":"arm64"}[platform.machine()]
    binary=src/"bin"/("geoshield-linux-"+arch)
    b=args.config.read_bytes()
    subprocess.run([binary,"validate",args.config],check=True)
    cfg=json.loads(b)
    roles=["recovery"]
    if args.entry:
        if not cfg.get("Sandbox",{}).get("Client"):raise SystemExit("entry needs Sandbox.Client")
        roles.append("entry")
    if args.peer:
        if not (STATE/"peer.password").is_file():raise SystemExit("load a private peer password first")
        roles.append("peer")
    if args.warp:
        if not (STATE/"warp/warp-identity.json").is_file():raise SystemExit("load an authorized identity first")
        roles.append("warp")
    for role in roles:
        p=UNITS/unit(role)
        if p.exists() and not (owned() and MARK in p.read_text()):raise SystemExit("unit name occupied")
    if ROOT.exists() and not owned():raise SystemExit("installation path occupied")
    ROOT.mkdir(mode=0o700,exist_ok=True)
    (ROOT/"owner").write_text(MARK)
    STATE.mkdir(mode=0o700,exist_ok=True)
    for dest,source in [(ROOT/"geoshield",binary),(ROOT/"manage.py",Path(__file__)),(ROOT/"peer.py",src/"trial/peer.py"),(ROOT/"link.py",src/"trial/link.py"),(ROOT/"stream.py",src/"trial/stream.py"),(ROOT/"stdio_peer.py",src/"trial/stdio_peer.py"),(ROOT/"config.json",args.config)]:
        temp=dest.with_suffix(".new");shutil.copyfile(source,temp);temp.chmod(0o700 if dest.name=="geoshield" else 0o600);temp.replace(dest)
    if args.entry and not (STATE/"client.password").exists():
        with (STATE/"client.password").open("x") as f:f.write(secrets.token_urlsafe(30))
    for role in roles:
        text=f"""# {MARK}
[Unit]
Description=GeoShield private trial {role}
After=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=4
[Service]
Type=simple
WorkingDirectory={STATE}
ExecStart=/usr/bin/python3 {ROOT}/manage.py worker {role}
Restart=on-failure
RestartSec=10
TimeoutStopSec=20
UMask=0077
RuntimeDirectory=geoshield-trial-{role}
RuntimeDirectoryMode=0700
NoNewPrivileges=yes
StandardOutput={"null" if role=="warp" else "journal"}
StandardError={"null" if role=="warp" else "journal"}
LogRateLimitIntervalSec=60s
LogRateLimitBurst=60
[Install]
WantedBy=multi-user.target
"""
        (UNITS/unit(role)).write_text(text)
    (ROOT/"roles.json").write_text(json.dumps(roles))
    ctl("daemon-reload")
def worker(role):
    if role=="peer":os.execv(sys.executable,[sys.executable,str(ROOT/"peer.py"),str(ROOT/"config.json")])
    if role=="warp":
        os.chdir(STATE/"warp")
        os.execv(sys.executable,[sys.executable,"outlet.py","run"])
    px=STATE/"warp/warp-proxy.json"
    if role=="entry" and any(o.get("ProxyEnv")=="GS_STANDBY" for o in json.loads((ROOT/"config.json").read_text())["Outlets"]) and (STATE/"peer.password").exists():
        os.environ["GS_STANDBY"]="http://peer:"+(STATE/"peer.password").read_text().strip()+"@127.0.0.1"
    if role=="entry" and px.exists():os.environ["GS_WARP_PROXY"]=json.loads(px.read_text())["url"]
    common=["--config",str(ROOT/"config.json"),"--db",str(STATE/("native.db" if role=="recovery" else "pool.db"))]
    cmd=[str(ROOT/"geoshield")]
    if role=="recovery":os.execv(cmd[0],cmd+["recovery","run",*common])
    # Store full evidence in the bounded database; journal only cycle and route transitions.
    with subprocess.Popen(cmd+["sandbox",*common,"--socket","/run/geoshield-trial-entry/status.sock"],stdout=subprocess.PIPE,text=True) as p:
        for line in p.stdout:
            v=json.loads(line)
            if "HealthTier" in v or "FullScan" in v:print(json.dumps(v),flush=True)
            if "Complete" in v:print(json.dumps(v),flush=True)
            event=v.get("Pool",{})
            if isinstance(event,dict) and event.get("Action"):
                print(json.dumps({k:event.get(k) for k in ("Action","From","To","Group","At")}),flush=True)
        sys.exit(p.wait())
def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=("install","start","enable","stop","disable","restart","status","logs","uninstall","worker"))
    parser.add_argument("role",nargs="?",choices=ROLES)
    parser.add_argument("--config",type=Path)
    parser.add_argument("--peer",action="store_true")
    parser.add_argument("--entry",action="store_true");parser.add_argument("--warp",action="store_true")
    a=parser.parse_args()
    if a.action=="install":
        if not a.config:parser.error("install requires --config")
        return install(a)
    if not owned():raise SystemExit("GeoShield trial is not installed")
    roles=json.loads((ROOT/"roles.json").read_text())
    if a.role and a.role not in roles:raise SystemExit("role not installed")
    if a.action=="worker":return worker(a.role)
    names=[unit(r) for r in ([a.role] if a.role else roles)]
    if a.action=="uninstall":
        if a.role:parser.error("uninstall removes the installation; omit role")
        for n in names:
            p=UNITS/n
            if MARK not in p.read_text():raise SystemExit("unit ownership changed")
        if (Path("/var/lib/geoshield-link")/".ssh/authorized_keys").exists() or (UNITS/"geoshield-link.socket").exists():
            subprocess.run([sys.executable,ROOT/"link.py","remove"],check=True)
        ctl("disable","--now",*names)
        for n in names:(UNITS/n).unlink()
        ctl("daemon-reload")
        for n in ["geoshield","manage.py","peer.py","link.py","stream.py","stdio_peer.py","config.json","roles.json","owner"]:(ROOT/n).unlink()
        ROOT.rmdir()
        print("Uninstalled units and executables. Private state and WARP identity retained at",STATE)
    elif a.action=="logs":
        cmd=["journalctl","--no-pager","-n","50"]
        for n in names:cmd+=["-u",n]
        subprocess.run(cmd,check=True)
    elif a.action=="status":return ctl("show","-p","Id","-p","ActiveState","-p","SubState","-p","MainPID","-p","NRestarts",*names,check=False).returncode
    elif a.action=="start" and "warp" in roles and not a.role:
        ctl("start",unit("warp"))
        import time
        for i in range(15):
            if (STATE/"warp/warp-proxy.json").exists():break
            time.sleep(1)
        ctl("start",*names)
    else:ctl(a.action,*names)
if __name__=="__main__":sys.exit(main())
