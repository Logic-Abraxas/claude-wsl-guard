import asyncio
import json
import os
import re
import subprocess
from functools import partial
from pathlib import Path
from urllib.parse import quote,urlsplit

JS = "<body><script>document.body.textContent=JSON.stringify([Intl.DateTimeFormat().resolvedOptions().timeZone,navigator.language])</script>"
PROBE = "data:text/html,"+quote(JS)
PORT=18207

def cmd(zone,lang,url,offline=False):
    a=["/usr/bin/bwrap","--unshare-all"]
    if not offline:
        a.append("--share-net")
    a+=["--new-session","--die-with-parent","--clearenv","--ro-bind","/usr","/usr",
        "--symlink","usr/lib","/lib","--symlink","usr/lib64","/lib64","--symlink","usr/bin","/bin",
        "--ro-bind","/opt/google/chrome","/opt/google/chrome","--tmpfs","/tmp","--dev","/dev","--proc","/proc",
        "--dir","/home","--dir","/run","--dir","/etc","--chdir","/tmp",
        "--setenv","HOME","/tmp","--setenv","PATH","/usr/bin:/bin","--setenv","TZ",zone,"--setenv","LANG","C.UTF-8"]
    for f in ("ssl/certs/ca-certificates.crt","hosts","resolv.conf","passwd","group","ld.so.cache","fonts"):
        path="/etc/"+f
        if os.path.exists(path):
            a+=["--ro-bind",os.path.realpath(path),path]
    return a+["--","/opt/google/chrome/chrome","--headless","--disable-gpu","--no-first-run",
              "--disable-dev-shm-usage","--disable-background-networking","--disable-extensions",
              "--user-data-dir=/tmp/profile","--proxy-server=http://127.0.0.1:6960",
              "--proxy-bypass-list=<-loopback>","--lang="+lang,"--accept-lang="+lang,"--dump-dom",url]

def measure(zone,lang):
    result=subprocess.run(cmd(zone,lang,PROBE,True),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,check=True)
    match=re.search(rb"<body>(\[.*?\])</body>",result.stdout)
    if not match:
        raise ValueError("browser locale unavailable")
    return tuple(json.loads(match[1]))

async def serve(reader,writer,lock):
    proc=None
    try:
        url=(await asyncio.wait_for(reader.readline(),2)).decode().strip()
        probe=url=="--locale"
        u=urlsplit(url)
        if lock.locked() or (not probe and (len(url)>8192 or u.scheme!="https" or not u.hostname or u.username or u.password or u.port not in (None,443))):
            raise ValueError("HTTPS URL required or browser busy")
        async with lock:
            proc=await asyncio.create_subprocess_exec(*cmd(os.environ["SESSION_BROWSER_TZ"],os.environ["SESSION_BROWSER_LANG"],PROBE if probe else url),
                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL)
            async def collect():
                output=bytearray()
                while chunk:=await proc.stdout.read(65536):
                    output.extend(chunk)
                    if len(output)>2*1024*1024:
                        raise ValueError("page too large")
                if await proc.wait()!=0 or not output:
                    raise ValueError("browser failed")
                return output
            output=await asyncio.wait_for(collect(),18)
            if probe:
                match=re.search(rb"<body>(\[.*?\])</body>",output)
                if not match: raise ValueError("browser readback failed")
                output=match[1]+b"\n"
            writer.write(b"OK\n"+output)
    except (OSError,ValueError,TimeoutError):
        writer.write(b"ERROR: browser unavailable, busy or page out of bounds\n")
    finally:
        if proc and proc.returncode is None:
            proc.kill()
            await proc.wait()
        await writer.drain()
        writer.close()

async def start():
    return await asyncio.start_server(partial(serve,lock=asyncio.Lock()),"127.0.0.1",PORT)
