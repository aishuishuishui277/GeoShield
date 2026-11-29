"""Private SSH-forwarded standby. Fixed IPv4 source; accepts numeric public TLS destinations."""
import asyncio
import base64
import hmac
import grp
import ipaddress
import json
import os
from pathlib import Path
import socket
import sys

async def serve(config):
    settings=json.loads(Path(config).read_text())
    native=next(o for o in settings["Outlets"] if o["Role"]=="native" and o["Kind"]=="direct" and o["Family"]==4)
    secret=Path("/var/lib/geoshield-trial/peer.password").read_text().strip()
    expected=b"basic "+base64.b64encode(("peer:"+secret).encode())
    async def copy(reader,writer):
        while True:
            data=await reader.read(65536)
            if not data:break
            writer.write(data);await writer.drain()
        if writer.can_write_eof():writer.write_eof()
    async def accept(reader,writer):
        upstream=None
        try:
            data=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),8)
            first,*headers=data.split(b"\r\n")
            auth=next((v.strip() for line in headers for k,sep,v in [line.partition(b":")] if k.lower()==b"proxy-authorization"),b"")
            scheme,_,token=auth.partition(b" ")
            if not hmac.compare_digest(scheme.lower()+b" "+token,expected):
                writer.write(b"HTTP/1.1 407 Authentication Required\r\n\r\n");await writer.drain();return
            method,target,version=first.decode("ascii").split()
            host,port=target.rsplit(":",1);ip=ipaddress.IPv4Address(host)
            if method!="CONNECT" or port!="443" or not ip.is_global or ip.is_multicast:raise ValueError()
            sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            try:
                sock.setblocking(False);sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,native["Interface"].encode()+b"\0")
                sock.bind((native["Source"],0))
                await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock,(str(ip),443)),8)
                remote,upstream=await asyncio.open_connection(sock=sock)
            except BaseException:sock.close();raise
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n");await writer.drain()
            await asyncio.gather(copy(reader,upstream),copy(remote,writer))
        except (ValueError,OSError,asyncio.TimeoutError,asyncio.IncompleteReadError,asyncio.LimitOverrunError):
            if upstream is None:writer.write(b"HTTP/1.1 502 Connection Failed\r\n\r\n")
        finally:
            if upstream is not None:upstream.close()
            writer.close()
    path="/run/geoshield-trial-peer/peer.sock"
    sock=await asyncio.start_unix_server(accept,path,limit=8192)
    if settings.get("PeerGroup")=="geoshield-link":
        gid=grp.getgrnam("geoshield-link").gr_gid
        os.chown(os.path.dirname(path),0,gid);os.chmod(os.path.dirname(path),0o750)
        os.chown(path,0,gid);os.chmod(path,0o660)
    else:os.chmod(path,0o600)
    async with sock:await sock.serve_forever()
if __name__=="__main__":asyncio.run(serve(sys.argv[1]))
