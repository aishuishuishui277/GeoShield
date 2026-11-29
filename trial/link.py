"""Provision the isolated GeoShield SSH transport. Private keys stay on Akile."""
import argparse
import ipaddress
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys

USER="geoshield-link"
HOME=Path("/var/lib/geoshield-link")
UNITS=Path("/etc/systemd/system")
MARK="GeoShield private standby transport v0.6"
MASTER="geoshield-link-master.service"
SOCKET="geoshield-link.socket"
STREAM="geoshield-link@.service"
def run(*a,**kw):return subprocess.run(a,check=True,**kw)
def owned_user():
    u=pwd.getpwnam(USER)
    if u.pw_dir!=str(HOME) or u.pw_gecos!=MARK:raise ValueError("service account name occupied")
    return u
def account():
    try:return owned_user()
    except KeyError:pass
    if HOME.exists():raise ValueError("service home occupied")
    run("useradd","--system","--user-group","--no-create-home","--home-dir",str(HOME),"--comment",MARK,"--shell","/bin/sh",USER)
    HOME.mkdir(mode=0o755);return owned_user()
def write(p,t,mode=0o644):
    tmp=p.with_name(p.name+".new")
    with tmp.open("x") as f:f.write(t)
    tmp.chmod(mode);tmp.replace(p)
def unit(n,t):
    p=UNITS/n
    if p.exists() and MARK not in p.read_text():raise ValueError("unit name occupied")
    write(p,"# "+MARK+"\n"+t)
def keygen():
    u=account()
    k=HOME/"keys";k.mkdir(mode=0o700,exist_ok=True);os.chown(k,u.pw_uid,u.pw_gid)
    key=k/"id_ed25519"
    if not key.exists():run("runuser","-u",USER,"--","ssh-keygen","-q","-t","ed25519","-N","","-C","geoshield-standby","-f",str(key))
    print((k/"id_ed25519.pub").read_text().strip())
def public(s):
    import base64
    v=s.strip().split()
    if len(v)<2 or v[0]!="ssh-ed25519" or len(base64.b64decode(v[1],validate=True))!=51:raise ValueError("expected single public Ed25519 key")
    return " ".join(v[:2])
def receiver(src,pub):
    account()
    relay=HOME/"stdio_peer.py"
    write(relay,(Path(__file__).parent/"stdio_peer.py").read_text(),0o644)
    sshdir=HOME/".ssh";sshdir.mkdir(mode=0o755,exist_ok=True)
    # Only root can alter the command or add an authorized key.
    line=f'from="{ipaddress.IPv4Address(src)}",restrict,command="/usr/bin/python3 -I {relay}" '+public(pub)+"\n"
    p=sshdir/"authorized_keys"
    if p.exists() and p.read_text()!=line:raise ValueError("different dedicated key exists")
    write(p,line)
def sender(host,port,src,pin):
    account();host=str(ipaddress.IPv4Address(host));src=str(ipaddress.IPv4Address(src))
    if not 0<int(port)<65536:raise ValueError("invalid SSH port")
    write(HOME/"known_hosts","geoshield-panstar "+public(pin)+"\n")
    conf=f"""Host standby
    HostName {host}
    Port {int(port)}
    User {USER}
    AddressFamily inet
    BindAddress {src}
    HostKeyAlias geoshield-panstar
    UserKnownHostsFile {HOME}/known_hosts
    GlobalKnownHostsFile /dev/null
    StrictHostKeyChecking yes
    UpdateHostKeys no
    IdentityFile {HOME}/keys/id_ed25519
    IdentitiesOnly yes
    IdentityAgent none
    BatchMode yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    ForwardAgent no
    ClearAllForwardings yes
    RequestTTY no
    ConnectTimeout 7
    ServerAliveInterval 10
    ServerAliveCountMax 2
    ControlPath /run/geoshield-link-master/control
"""
    write(HOME/"ssh.conf",conf)
    unit(MASTER,f"""[Unit]
Description=GeoShield private SSH master
After=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=4
[Service]
User={USER}
RuntimeDirectory=geoshield-link-master
RuntimeDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
ExecStart=/usr/bin/ssh -F {HOME}/ssh.conf -M -N -T standby
Restart=always
RestartSec=12
[Install]
WantedBy=multi-user.target
""")
    template=(UNITS/MASTER).read_text().split("\n",1)[1].replace("RuntimeDirectory=geoshield-link-master","RuntimeDirectory=geoshield-link-extra-%i").replace(" -M -N -T standby"," -S /run/geoshield-link-extra-%i/control -M -N -T standby")
    unit("geoshield-link-extra@.service",template)
    unit("geoshield-link-extra@.timer","[Unit]\nDescription=GeoShield bounded spare transport retry\n[Timer]\nOnCalendar=*:0/5\n[Install]\nWantedBy=timers.target\n")
    u=owned_user();slots=HOME/"slots";slots.mkdir(mode=0o700,exist_ok=True);os.chown(slots,u.pw_uid,u.pw_gid)
    write(HOME/"stream.py",(Path(__file__).parent/"stream.py").read_text(),0o644)
    unit(SOCKET,"""[Unit]
Description=GeoShield authenticated standby local socket
[Socket]
ListenStream=/run/geoshield-standby/standby.sock
SocketMode=0600
DirectoryMode=0700
Accept=yes
MaxConnections=32
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
""")
    unit(STREAM,f"""[Unit]
Description=GeoShield private standby stream
[Service]
User={USER}
ExecStart=/usr/bin/python3 -I {HOME}/stream.py
StandardInput=socket
StandardOutput=socket
StandardError=journal
NoNewPrivileges=yes
""")
    # Retry a stopped master at a bounded rate after a sustained outage.
    unit("geoshield-link-retry.timer","""[Unit]
Description=GeoShield bounded link recovery
[Timer]
OnBootSec=3min
OnCalendar=*:0/5
Unit=geoshield-link-master.service
[Install]
WantedBy=timers.target
""")
    run("systemctl","daemon-reload");run("systemctl","enable","--now",MASTER,SOCKET,"geoshield-link-retry.timer",*[f"geoshield-link-extra@{i}.{ext}" for i in (1,2,3) for ext in ("service","timer")])
def main():
    p=argparse.ArgumentParser();p.add_argument("mode",choices=("keygen","receiver","sender","stop","remove"));p.add_argument("--source");p.add_argument("--host");p.add_argument("--port",type=int,default=22);a=p.parse_args()
    if a.mode=="keygen":return keygen()
    if a.mode=="receiver":return receiver(a.source,sys.stdin.read())
    if a.mode=="sender":return sender(a.host,a.port,a.source,sys.stdin.read())
    owned_user()
    names=[n for n in (SOCKET,"geoshield-link-retry.timer",MASTER) if (UNITS/n).exists() and MARK in (UNITS/n).read_text()]
    if (UNITS/"geoshield-link-extra@.service").exists():run("systemctl","disable","--now",*[f"geoshield-link-extra@{i}.{ext}" for i in (1,2,3) for ext in ("timer","service")])
    if names:run("systemctl","disable","--now",*names)
    if a.mode=="remove":
        for n in names+[STREAM,"geoshield-link-extra@.service","geoshield-link-extra@.timer"]:
            p=UNITS/n
            if p.exists() and MARK in p.read_text():p.unlink()
        run("systemctl","daemon-reload")
        # Revokes only the dedicated receiver key. Retain private identity for reversible reinstall.
        p=HOME/".ssh/authorized_keys"
        if p.is_file():
            lines = p.read_text().splitlines()
            marker = ',restrict,command="/usr/bin/python3 -I /var/lib/geoshield-link/stdio_peer.py" ssh-ed25519 '
            if len(lines) == 1 and lines[0].startswith('from="') and marker in lines[0]:
                p.unlink()
            elif any(marker in line for line in lines):
                print("Mixed authorized_keys retained; review the dedicated receiver authorization manually.")
if __name__=="__main__":main()
