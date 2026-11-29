"""Export a FlClash profile on the GeoShield host to a new owner-only file."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import ssl
import subprocess

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    private = Path("/var/lib/geoshield-mobile")
    server_cert = (private / "server.crt").read_text()
    subprocess.run(["openssl", "verify", "-purpose", "sslserver", "-verify_ip", str(args.address), "-CAfile", str(private / "ca.crt"), str(private / "server.crt")], check=True, stdout=subprocess.DEVNULL)
    proxy = {"name": "GeoShield-JP", "type": "http", "server": str(args.address),
             "port": 28443, "tls": True, "udp": False, "username": "geo",
             "password": Path("/var/lib/geoshield-trial/client.password").read_text().strip(),
             "fingerprint": hashlib.sha256(ssl.PEM_cert_to_DER_cert(server_cert)).hexdigest(),
             "certificate": (private / "phone.crt").read_text(),
             "private-key": (private / "phone.key").read_text()}
    config = {"mixed-port": 7890, "allow-lan": False, "mode": "rule",
              "dns": {"enable": True, "enhanced-mode": "fake-ip",
                      "nameserver": ["https://dns.google/dns-query#GeoShield-JP"]},
              "sniffer": {"enable": True, "sniff": {"TLS": {"ports": [443], "override-destination": True}}},
              "proxies": [proxy], "proxy-groups": [{"name": "GeoShield", "type": "select", "proxies": ["GeoShield-JP"]}],
              "rules": ["NETWORK,UDP,REJECT", "MATCH,GeoShield"]}
    with os.fdopen(os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
        json.dump(config, f, indent=2)

if __name__ == "__main__":
    main()
