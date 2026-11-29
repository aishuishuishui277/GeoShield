#!/bin/sh
set -eu
umask 077
D=/var/lib/geoshield-mobile
U=/etc/systemd/system/geoshield-mobile.service
if [ "${1:-}" = uninstall ]; then
  test -f "$D/owned-v1" && grep -Fq "$D/server.crt" "$U"
  systemctl disable --now geoshield-mobile.service
  rm -f "$U"
  systemctl daemon-reload
  echo 'Listener removed. Private identity retained in /var/lib/geoshield-mobile.'
  exit 0
fi
ip=${1:?supply the local public IPv4}
ip -4 -o addr show | awk '{print $4}' | cut -d/ -f1 | grep -Fx "$ip" >/dev/null
test -S /run/geoshield-trial-entry/client.sock
test ! -e "$U"
test -z "$(ss -Hln 'sport = :28443')"
command -v socat >/dev/null
if test ! -e "$D"; then
  mkdir -m 700 "$D"
  cd "$D"
  for id in ca server phone; do openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$id.key"; done
  openssl req -new -x509 -sha256 -key ca.key -days 1095 -subj '/CN=GeoShield private mobile CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' -out ca.crt
  for id in server phone; do
    if test "$id" = server; then eku=serverAuth; else eku=clientAuth; fi
    { echo 'basicConstraints=critical,CA:FALSE'; echo 'keyUsage=critical,digitalSignature'; echo "extendedKeyUsage=$eku"; if test "$id" = server; then echo "subjectAltName=IP:$ip"; fi; } > "$id.ext"
    openssl req -new -key "$id.key" -subj "/CN=GeoShield-$id" -out "$id.csr"
    openssl x509 -req -in "$id.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 730 -sha256 -extfile "$id.ext" -out "$id.crt"
    rm -f "$id.ext" "$id.csr"
  done
  touch owned-v1
fi
cd "$D"
test -f owned-v1
openssl verify -purpose sslserver -verify_ip "$ip" -CAfile ca.crt server.crt
openssl verify -purpose sslclient -CAfile ca.crt phone.crt
cat >"$U" <<EOF
[Unit]
Description=GeoShield private mobile TLS entry
After=network-online.target geoshield-trial-entry.service
[Service]
ExecStart=/usr/bin/socat OPENSSL-LISTEN:28443,bind=$ip,reuseaddr,fork,max-children=80,cert=$D/server.crt,key=$D/server.key,cafile=$D/ca.crt,verify=1 UNIX-CONNECT:/run/geoshield-trial-entry/client.sock
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
RestrictAddressFamilies=AF_INET AF_UNIX
[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$U"
systemctl daemon-reload
systemctl enable --now geoshield-mobile.service
sleep 1
systemctl is-active geoshield-mobile.service
ss -Hltn 'sport = :28443' | grep -q ':28443'
