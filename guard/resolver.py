import asyncio
import http.client
import os
import ssl
import struct
import threading
from concurrent.futures import ThreadPoolExecutor

ADDRESS = "127.66.0.53"
LIMIT = 32
DEFAULT_PORTS = (10808,)
_last_port = None
_SSL_CTX = ssl.create_default_context()
_LOCAL = threading.local()

def _close_local():
    conn = getattr(_LOCAL, "conn", None)
    _LOCAL.conn = None
    _LOCAL.port = None
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass

def _candidate_ports():
    forced = os.environ.get("CLAUDE_DOH_PROXY_PORT")
    if forced:
        return (int(forced),)
    if _last_port in DEFAULT_PORTS:
        return (_last_port,) + tuple(p for p in DEFAULT_PORTS if p != _last_port)
    return DEFAULT_PORTS

def lookup(query):
    global _last_port
    last_err = None
    mime = "application/dns-message"
    for port in _candidate_ports():
        for attempt in range(2):
            conn = getattr(_LOCAL, "conn", None)
            if conn is None or getattr(_LOCAL, "port", None) != port:
                _close_local()
                conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=8, context=_SSL_CTX)
                conn.set_tunnel("cloudflare-dns.com", 443)
                _LOCAL.conn = conn
                _LOCAL.port = port
            try:
                conn.request("POST", "/dns-query", body=query,
                             headers={"Host": "cloudflare-dns.com", "Content-Type": mime, "Accept": mime, "Connection": "keep-alive"})
                resp = conn.getresponse()
                if resp.status != 200 or resp.getheader("Content-Type", "").split(";")[0] != mime:
                    _close_local()
                    raise ValueError("DoH request rejected")
                data = resp.read(65536)
                if not 12 <= len(data) <= 65535 or data[:2] != query[:2] or not data[2] & 128:
                    _close_local()
                    raise ValueError("invalid DNS response")
                if resp.will_close:
                    _close_local()
                _last_port = port
                return data
            except (OSError, ValueError, http.client.HTTPException) as exc:
                _close_local()
                last_err = exc
    raise last_err or OSError("no DoH proxy available")

def short_reply(query, flags):
    # Preserve one ordinary question and discard additional records.
    pos = 12
    while pos < len(query) and 0 < query[pos] <= 63:
        pos += 1 + query[pos]
    if query[4:6] == b"\x00\x01" and pos + 5 <= len(query) and query[pos] == 0:
        return query[:2] + flags + b"\0\1" + bytes(6) + query[12:pos + 5]
    return query[:2] + flags + bytes(8)

async def answer(query, udp):
    if len(query) < 12:
        return b""
    try:
        data = await asyncio.get_running_loop().run_in_executor(None, lookup, query)
        if udp and len(data) > 512:
            return short_reply(query, b"\x83\x80")
        return data
    except (OSError, ValueError, http.client.HTTPException):
        return short_reply(query, b"\x81\x82")

class Datagram(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
        self.pending = set()

    def datagram_received(self, data, peer):
        if len(self.pending) < LIMIT and len(data) >= 12:
            task = asyncio.create_task(self.reply(data, peer))
            self.pending.add(task)
            task.add_done_callback(self.pending.discard)

    async def reply(self, data, peer):
        self.transport.sendto(await answer(data, True), peer)

async def stream(reader, writer):
    try:
        while True:
            head = await asyncio.wait_for(reader.readexactly(2), 10)
            size, = struct.unpack("!H", head)
            if size < 12:
                break
            query = await asyncio.wait_for(reader.readexactly(size), 10)
            data = await answer(query, False)
            writer.write(struct.pack("!H", len(data)) + data)
            await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
        pass
    finally:
        writer.close()

async def main():
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=12))
    server = await asyncio.start_server(stream, ADDRESS, 53)
    await loop.create_datagram_endpoint(Datagram, local_addr=(ADDRESS, 53))
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
