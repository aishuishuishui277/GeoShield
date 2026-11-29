from pathlib import Path
import tempfile,importlib.util,sys
from unittest.mock import patch
d=Path(__file__).resolve().parent
f=d.parent/'trial/link.py';spec=importlib.util.spec_from_file_location('target',f);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
own='from="192.0.2.1",restrict,command="/usr/bin/python3 -I /var/lib/geoshield-link/stdio_peer.py" ssh-ed25519 SAMPLE\n'
with tempfile.TemporaryDirectory() as t:
 p=Path(t);m.UNITS=p/'units';m.HOME=p/'home';m.owned_user=lambda:None;m.run=lambda *xs:None
 k=m.HOME/'.ssh/authorized_keys';k.parent.mkdir(parents=True)
 for rows in [own+'ssh-ed25519 OTHER\n',own]:
  k.write_text(rows)
  with patch.object(sys,'argv',['link.py','remove']):m.main()
  if rows!=own:assert k.exists() and k.read_text()==rows,'mixed authorized_keys removed'
  else:assert not k.exists()
