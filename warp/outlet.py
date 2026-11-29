"""Scoped, foreground usque adapter. The working directory belongs to the operator."""
import argparse
import json
import os
import pathlib
import secrets
import shutil
import socket
import stat
import subprocess
import sys

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("register", "run", "status"))
    parser.add_argument("--accept-tos", action="store_true")
    parser.add_argument("--http2", action="store_true")
    args = parser.parse_args()
    directory = pathlib.Path.cwd()
    info = directory.stat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        parser.error("use a private directory owned by this user")
    os.umask(0o077)
    executable = directory / "usque"
    identity = directory / "warp-identity.json"
    endpoint = directory / "warp-proxy.json"
    wrapper = []
    if os.geteuid() == 0:
        wrapper = [shutil.which("setpriv") or "setpriv", "--no-new-privs", "--bounding-set=-all",
                   "--inh-caps=-all", "--ambient-caps=-all"]
    command = wrapper + [str(executable), "-c", str(identity)]
    if args.action == "register":
        if identity.exists():
            print("existing identity loaded")
            return
        if not args.accept_tos:
            parser.error("explicit Cloudflare terms acceptance required to register")
        # Never issue a second registration after an ambiguous timeout.
        with open("warp-registration.attempt", "x") as marker:
            marker.write("one registration attempted\n")
        result = subprocess.run(command + ["register", "--accept-tos", "--name", "GeoShield-sandbox"],
                                stdin=subprocess.DEVNULL, timeout=35, check=False)
        sys.exit(result.returncode)
    if args.action == "status":
        if not endpoint.exists():
            print("proxy not started")
            return 1
        url = json.loads(endpoint.read_text())["url"]
        curl_config = 'noproxy = ""\nproxy = "' + url + '"\n'
        result = subprocess.run(["curl","-fsS","--max-time","10","-K","-",
                                 "https://www.cloudflare.com/cdn-cgi/trace"],
                                input=curl_config,text=True,capture_output=True)
        fields = dict(x.split("=",1) for x in result.stdout.splitlines() if "=" in x)
        print(json.dumps({k:fields.get(k) for k in ("ip","warp","loc","colo")}))
        return int(result.returncode != 0 or fields.get("warp") not in ("on","plus"))
    if not identity.is_file():
        parser.error("register or load an owned identity first")
    if endpoint.exists():
        data=json.loads(endpoint.read_text())
    else:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        password=secrets.token_hex(18)
        data=dict(port=port,password=password,url=f"http://gs:{password}@127.0.0.1:{port}")
        with endpoint.open("x") as out:
            json.dump(data,out)
    command += ["http-proxy","-b","127.0.0.1","-p",str(data["port"]),"-u","gs","-w",data["password"]]
    if args.http2:
        command += ["--http2"]
    os.execvp(command[0],command)
if __name__=="__main__":
    sys.exit(main())
