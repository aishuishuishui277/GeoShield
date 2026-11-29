"""Upgrade or roll back the existing GeoShield entry. Run as root on its Linux host."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

ROOT = Path("/opt/geoshield-trial")
STATE = Path("/var/lib/geoshield-trial")
BACKUP = STATE / "rollback-060"
RELEASE = Path(__file__).resolve().parent.parent
ENTRY = "geoshield-trial-entry.service"

def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout.strip()

def replace(source, target, mode):
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as copy:
        tmp = Path(copy.name)
        try:
            with source.open("rb") as original:
                shutil.copyfileobj(original, copy)
            copy.flush()
            os.fchmod(copy.fileno(), mode)
            os.fsync(copy.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    os.replace(tmp, target)

def activate(directory):
    run(directory / "geoshield", "validate", directory / "config.json")
    replace(directory / "geoshield", ROOT / "geoshield", 0o700)
    replace(directory / "config.json", ROOT / "config.json", 0o600)
    run("systemctl", "restart", ENTRY)
    run("systemctl", "is-active", ENTRY)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["upgrade", "rollback", "refresh-google", "rollback-google"])
    p.add_argument("--profile", type=Path, default=RELEASE / "examples" / "split-client.json")
    a = p.parse_args()
    os.umask(0o077)
    if os.geteuid() or (ROOT / "owner").read_text() != "GeoShield independent trial v0.5" or "entry" not in json.loads((ROOT/"roles.json").read_text()):
        raise SystemExit("requires existing GeoShield entry and root")
    with (STATE / "entry-update.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        backup = STATE / "rollback-v100-pre-google" if a.action in ("refresh-google","rollback-google") else BACKUP
        if a.action.startswith("rollback"):
            activate(backup)
            return
        expected = "GeoShield 1.0.0" if a.action == "refresh-google" else "GeoShield 0.6.0"
        if run(ROOT / "geoshield", "version") != expected:
            raise SystemExit("operation expects " + expected)
        cfg = json.loads((ROOT / "config.json").read_text())
        profile = json.loads(a.profile.read_text())
        cfg["Sandbox"]["Client"].update({k:profile[k] for k in ("NativeOutlets","Domains")})
        arch = {"x86_64":"amd64", "aarch64":"arm64"}[platform.machine()]
        with tempfile.TemporaryDirectory(dir=STATE) as folder:
            stage = Path(folder)
            replace(RELEASE / "bin" / ("geoshield-linux-"+arch), stage/"geoshield", 0o700)
            (stage/"config.json").write_text(json.dumps(cfg,indent=2))
            run(stage/"geoshield","validate",stage/"config.json")
            if backup.exists() and (stage/"geoshield").read_bytes() == (ROOT/"geoshield").read_bytes() and cfg == json.loads((ROOT/"config.json").read_text()):
                print("Requested binary and profile already installed")
                return
            if backup.exists():
                for name in ["geoshield","config.json"]:
                    if (backup/name).read_bytes() != (ROOT/name).read_bytes():
                        raise SystemExit("existing rollback backup differs from installed files")
            else:
                temp = stage / "rollback"
                temp.mkdir(mode=0o700)
                for name in ["geoshield","config.json"]:
                    shutil.copy2(ROOT/name,temp/name)
                temp.rename(backup)
            try:
                activate(stage)
            except BaseException:
                activate(backup)
                raise

if __name__ == "__main__":
    main()
