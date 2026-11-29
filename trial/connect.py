"""Forward only private trial sockets over the operator's existing SSH identities."""
import argparse
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

OPTIONS=["-N","-T","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","UpdateHostKeys=no","-o","ForwardAgent=no","-o","ExitOnForwardFailure=yes","-o","ServerAliveInterval=15","-o","ServerAliveCountMax=2"]
REMOTE="/var/lib/geoshield-trial/standby.sock"
def child(args):
    return subprocess.Popen(["ssh",*OPTIONS,*args],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
def wait_port(port,p):
    for _ in range(100):
        if p.poll() is not None:raise OSError("SSH forwarding failed")
        try:
            with socket.create_connection(("127.0.0.1",port),.3):return
        except OSError:time.sleep(.1)
    raise OSError("local SSH forwarding was not ready")
def link(args):
    children=[]
    try:
        if args.action=="bridge":
            # Private authenticated peer; this loopback listener does not grant peer access on its own.
            with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
            p=child(["-L",f"127.0.0.1:{port}:/run/geoshield-trial-peer/peer.sock","panstar"]);children.append(p);wait_port(port,p)
            # Client disconnects can leave a server-side Unix socket. Guard single ownership with flock.
            cmd=["ssh","-T","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","ClearAllForwardings=yes","jp",
                 "umask 077; exec flock -n /var/lib/geoshield-trial/standby.lock sh -c 'test ! -S /var/lib/geoshield-trial/standby.sock || unlink /var/lib/geoshield-trial/standby.sock; echo acquired; cat >/dev/null'"]
            lock=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE);children.append(lock)
            if lock.stdout.readline().strip()!=b"acquired":raise RuntimeError("a standby bridge already owns the lock or SSH failed")
            children.append(child(["-R",f"{REMOTE}:127.0.0.1:{port}","jp"]))
        else:
            p=child(["-L",f"127.0.0.1:{args.port}:/run/geoshield-trial-entry/client.sock","jp"]);children.append(p);wait_port(args.port,p)
            print(f"GeoShield HTTP proxy 127.0.0.1:{args.port} (user geo). Ctrl+C closes the entry.",flush=True)
        while all(p.poll() is None for p in children):time.sleep(1)
        raise OSError("SSH channel ended")
    finally:
        for p in reversed(children):
            if p.stdin:p.stdin.close()
            if p.poll() is None:p.terminate()
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
def main():
    a=argparse.ArgumentParser();a.add_argument("action",choices=("entry","bridge"));a.add_argument("--port",type=int,default=18750);args=a.parse_args()
    signal.signal(signal.SIGTERM,lambda *_:sys.exit(0))
    while True:
        try:link(args)
        except OSError as e:
            if args.action!="bridge":raise
            print(str(e)+"; retry in 30 seconds",file=sys.stderr,flush=True);time.sleep(30)
if __name__=="__main__":main()
