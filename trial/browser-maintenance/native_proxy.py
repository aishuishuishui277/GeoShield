"""Ephemeral authenticated browser transport. Independent of production selection."""
import asyncio
import base64
import hmac
import ipaddress
import json
import socket
import sys
import time
from urllib.parse import urlsplit
import dns.message
import dns.query
import dns.rdatatype
import dns.flags
import dns.exception


def event(kind, **data):
    print(json.dumps(dict(at=time.time(), kind=kind, **data)), flush=True)


def bound_socket(config, kind):
    family = socket.AF_INET6 if config['family'] == 6 else socket.AF_INET
    sock = socket.socket(family, kind)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, config['interface'].encode() + b'\0')
        sock.bind((config['source'], 0))
        return sock
    except BaseException:
        sock.close()
        raise


def resolve(host, config):
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal:
        if literal.version != config['family']:
            raise ValueError('destination family mismatch')
        return [str(literal)]
    if ipaddress.ip_address(config['dns']).version != config['family']:
        raise ValueError('DNS family mismatch')
    kind = dns.rdatatype.AAAA if config['family'] == 6 else dns.rdatatype.A
    query = dns.message.make_query(host, kind)
    with bound_socket(config, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        reply = dns.query.udp(query, config['dns'], timeout=8, sock=sock)
        event('dns', local=sock.getsockname(), resolver=config['dns'], family=config['family'], host=host)
    if reply.flags & dns.flags.TC:
        with bound_socket(config, socket.SOCK_STREAM) as sock:
            sock.settimeout(8)
            sock.connect((config['dns'], 53))
            sock.setblocking(False)
            reply = dns.query.tcp(query, config['dns'], timeout=8, sock=sock)
    # Recursive resolver answers can contain CNAMEs followed by the requested RRset.
    return [str(item) for rrset in reply.answer if rrset.rdtype == kind for item in rrset]


async def connect(host, port, config):
    loop = asyncio.get_running_loop()
    addresses = await asyncio.to_thread(resolve, host, config)
    last = OSError('no address in configured family')
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global or ip.is_multicast:
            raise ValueError('destination must be public')
        sock = bound_socket(config, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            await asyncio.wait_for(loop.sock_connect(sock, (address, port)), 8)
            event('connection', local=sock.getsockname(), peer=sock.getpeername(),
                  interface=config['interface'], family=config['family'], host=host)
            return await asyncio.open_connection(sock=sock)
        except BaseException as exc:
            sock.close()
            if not isinstance(exc, OSError):
                raise
            last = exc
    raise last


async def serve(config):
    if ipaddress.ip_address(config['source']).version != config['family']:
        raise ValueError('source/family mismatch')
    expected = base64.b64encode(('geo:' + config['password']).encode())

    async def copy(reader, writer):
        while data := await asyncio.wait_for(reader.read(65536), 45):
            writer.write(data)
            await writer.drain()

    async def accept(reader, writer):
        upstream = None
        pumping = []
        connected = False
        try:
            data = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 10)
            first, *lines = data.split(b'\r\n')
            headers = dict((k.lower(), v.strip()) for line in lines
                           for k, sep, v in [line.partition(b':')] if sep)
            if not hmac.compare_digest(headers.get(b'proxy-authorization', b''), b'Basic ' + expected):
                writer.write(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="GeoShield"\r\nContent-Length: 0\r\n\r\n')
                await writer.drain()
                return
            method, target, version = first.decode('ascii').split()
            if method == 'CONNECT':
                uri = urlsplit('//' + target)
                if uri.port != 443:
                    raise ValueError('CONNECT supports HTTPS port 443')
            else:
                uri = urlsplit(target)
                if uri.scheme != 'http' or (uri.port or 80) != 80 or method not in ('GET', 'HEAD'):
                    raise ValueError('plain HTTP supports public GET/HEAD port 80')
            remote, upstream = await connect(uri.hostname, uri.port or 80, config)
            if method == 'CONNECT':
                writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                await writer.drain()
            else:
                path = uri.path or '/'
                if uri.query:
                    path += '?' + uri.query
                # Close after one response. Never pass proxy credentials to an origin.
                clean = [line for line in lines if line and line.partition(b':')[0].lower()
                         not in (b'proxy-authorization', b'proxy-connection', b'connection')]
                upstream.write(f'{method} {path} HTTP/1.1\r\n'.encode() +
                               b'\r\n'.join(clean) + b'\r\nConnection: close\r\n\r\n')
                await upstream.drain()
            connected = True
            pumping = [asyncio.create_task(copy(reader, upstream)), asyncio.create_task(copy(remote, writer))]
            done, _ = await asyncio.wait(pumping, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        except (OSError, ValueError, dns.exception.DNSException, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            event('error', stage='stream' if connected else 'connect', error=str(exc))
            if not connected:
                writer.write(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n')
        finally:
            for task in pumping:
                task.cancel()
            await asyncio.gather(*pumping, return_exceptions=True)
            if upstream:
                upstream.close()
            writer.close()

    server = await asyncio.start_server(accept, '::1' if config['family'] == 6 else '127.0.0.1', 0, limit=16384)
    host, port, *_ = server.sockets[0].getsockname()
    event('ready', server=f'http://[{host}]:{port}' if ':' in host else f'http://{host}:{port}')
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    asyncio.run(serve(json.loads(sys.stdin.readline())))
