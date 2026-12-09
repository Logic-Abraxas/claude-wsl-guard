import asyncio
import re

_live=set()

async def pipe(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()

async def bridge(reader, writer, *, host_side, snapshot=None, authorize=None, connect_proxy=asyncio.open_connection):
    current=asyncio.current_task()
    _live.add(current)
    upstream = None
    try:
        if host_side:
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 12)
            if header==b"GUARD SNAPSHOT\r\n\r\n" and snapshot:
                import json
                evidence=await asyncio.to_thread(snapshot)
                evidence["offline"]=await outage_check()
                writer.write(json.dumps(evidence).encode()+b"\n")
                await writer.drain()
                return
            geo_req = re.fullmatch(rb"GUARD IPGEO ([0-9]{1,3}(?:\.[0-9]{1,3}){3})\r\n\r\n", header)
            if geo_req and snapshot:
                import json, panel
                try:
                    info = await asyncio.to_thread(panel.ip_geo, geo_req[1].decode("ascii"))
                except Exception:
                    info = {}
                writer.write(json.dumps(info).encode()+b"\n")
                await writer.drain()
                return
            match = re.fullmatch(rb"CONNECT ([a-zA-Z0-9.-]+):443 HTTP/1\.[01]", header.split(b"\r\n", 1)[0])
            if not match:
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            name = match[1].lower()
            if b"." not in name or not re.search(rb"[a-z]",name.rsplit(b".",1)[-1]) or name.endswith((b".localhost", b".local")):
                return
            from routing import destination, active_proxy, invalidate_proxy
            try:
                proxy = await asyncio.to_thread(active_proxy)
                name = (await asyncio.to_thread(destination, name)).encode("ascii")
            except (OSError, ValueError, KeyError, TimeoutError):
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            try:
                other, upstream = await asyncio.wait_for(connect_proxy(*proxy), 5)
            except OSError:
                if connect_proxy is asyncio.open_connection:
                    invalidate_proxy()
                raise
            upstream.write(b"CONNECT " + name + b":443 HTTP/1.1\r\nHost: " + name + b":443\r\n\r\n")
        else:
            header=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),10)
            if authorize and not await authorize(header):
                writer.write(b"HTTP/1.1 403 Guard blocked\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            other, upstream = await asyncio.open_unix_connection("/run/claude-bridge")
            upstream.write(header)
        pumps=[asyncio.create_task(pipe(reader, upstream)), asyncio.create_task(pipe(other, writer))]
        try:
            await asyncio.gather(*pumps)
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    finally:
        _live.discard(current)
        writer.close()
        if upstream:
            upstream.close()

async def outage_check():
    # Exercise the production CONNECT handler, substituting only a refused
    # upstream connection. Neither the user's proxy nor other sessions stop.
    attempts=[]
    async def refuse(host, port):
        attempts.append((host,port))
        raise ConnectionRefusedError()
    class Sink:
        received=b""
        def write(self,data): self.received+=data
        async def drain(self): pass
        def close(self): pass
    source=asyncio.StreamReader()
    source.feed_data(b"CONNECT www.cloudflare.com:443 HTTP/1.1\r\n\r\n")
    source.feed_eof()
    sink=Sink()
    from routing import active_proxy
    try:
        expected = await asyncio.to_thread(active_proxy)
    except OSError:
        return False
    await asyncio.create_task(bridge(source,sink,host_side=True,connect_proxy=refuse))
    return attempts==[expected] and b" 200 " not in sink.received
