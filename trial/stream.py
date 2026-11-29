"""Allocate an SSH session slot. Only pinned OpenSSH masters carry traffic."""
import fcntl
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
HOME=Path("/var/lib/geoshield-link")
def main():
    # Keep two sshd session slots free per connection (server default MaxSessions=10).
    # Prefer new masters on upgrade; pre-upgrade streams on the original master may still be open.
    masters=[Path(f"/run/geoshield-link-extra-{i}/control") for i in (1,2,3)]+[Path("/run/geoshield-link-master/control")]
    deadline=time.monotonic()+2
    while time.monotonic()<deadline:
        for idx,control in enumerate(masters):
            try:
                if not stat.S_ISSOCK(control.stat().st_mode):continue
            except FileNotFoundError:continue
            for slot in range(8):
                with (HOME/"slots"/f"{idx}-{slot}").open("a") as lock:
                    try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    except BlockingIOError:continue
                    # Parent retains the slot until SSH exits; inherited stdin/stdout are the accepted socket.
                    return subprocess.call(["/usr/bin/ssh","-F",str(HOME/"ssh.conf"),"-S",str(control),
                         "-o","ControlMaster=no","-o","ProxyCommand=/bin/false","-T","standby","peer"])
        time.sleep(.07)
    print("standby channel capacity unavailable",file=sys.stderr)
    return 1
if __name__=="__main__":sys.exit(main())
