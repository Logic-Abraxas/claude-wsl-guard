import asyncio
import ctypes
import errno
import os
import signal
import socket
import sys
from functools import partial

sys.path.insert(0, "/opt/guard")
from bridge import bridge

def restrict_payload():
    # PID namespace isolation and socket-family restrictions also cover host
    # UNIX sockets accidentally present inside a shared project.
    from ctypes import c_uint, c_uint64, c_void_p, c_char_p, c_int, Structure
    class Arg(Structure):
        _fields_ = [("arg", c_uint), ("op", c_uint), ("a", c_uint64), ("b", c_uint64)]
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [c_uint]
    lib.seccomp_init.restype = c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [c_char_p]
    lib.seccomp_rule_add_array.argtypes = [c_void_p,c_uint,c_int,c_uint,ctypes.POINTER(Arg)]
    lib.seccomp_load.argtypes = [c_void_p]
    policy = lib.seccomp_init(0x7fff0000)
    if not policy:
        raise RuntimeError("seccomp_init")
    def deny(name, condition=None):
        nr = lib.seccomp_syscall_resolve_name(name.encode())
        if nr < 0 or lib.seccomp_rule_add_array(policy, 0x50000 | errno.EPERM, nr,
                    int(condition is not None), ctypes.byref(condition) if condition is not None else None):
            raise RuntimeError("seccomp: " + name)
    # AF_INET is the only socket family used for network connections. Local
    # socketpair IPC remains available. Do not allow alternate async socket APIs.
    deny("socket", Arg(0, 1, socket.AF_INET, 0))
    deny("socketpair", Arg(0, 1, socket.AF_UNIX, 0))
    # Only connected local stream pairs are needed for child-process IPC.
    for kind in (socket.SOCK_DGRAM, socket.SOCK_SEQPACKET, socket.SOCK_RAW, socket.SOCK_RDM):
        deny("socketpair", Arg(1, 7, 15, int(kind)))
    for name in ("io_uring_setup", "ptrace", "process_vm_writev", "pidfd_getfd"):
        deny(name)
    if lib.seccomp_load(policy):
        raise RuntimeError("seccomp_load")

async def wait_for_cli(child, monitor):
    if not os.isatty(1):
        return await child.wait()
    # bubblewrap starts a new session: the terminal updates TIOCGWINSZ but
    # sends SIGWINCH only to the outer foreground process group.
    from gate import compact_footer, short_status
    use_title=sys.argv[1:2]==["/opt/claude/claude"] and sys.stdin.isatty()
    async def forward_resize():
        previous=None
        title=None
        try:
            while child.returncode is None:
                size=os.get_terminal_size(1)
                if size != previous:
                    child.send_signal(signal.SIGWINCH)
                    previous=size
                if use_title and compact_footer():
                    state,_,count=short_status(monitor.items)
                    label=f"Claude Code · {state} {count}"
                    if label != title:
                        if title is None: os.write(1,b"\x1b[22;2t")
                        os.write(1,("\x1b]2;"+label+"\x07").encode())
                        title=label
                elif title is not None:
                    os.write(1,b"\x1b[23;2t")
                    title=None
                await asyncio.sleep(0.50)
        finally:
            if title is not None: os.write(1,b"\x1b[23;2t")
    watcher=asyncio.create_task(forward_resize())
    try:
        return await child.wait()
    finally:
        watcher.cancel()
        await asyncio.gather(watcher,return_exceptions=True)

def link_legacy_history():
    # 2.1.322 keys transcript directories by the UTF-16 form of the cwd.
    # Work inside the sandbox; never move or overwrite a transcript.
    from pathlib import Path
    import unicodedata
    projects=Path.home()/".claude/projects"
    if not (projects/"-workspace").is_dir():
        return
    raw=unicodedata.normalize("NFC",os.getcwd()).encode("utf-16le")
    units=[int.from_bytes(raw[i:i+2],"little") for i in range(0,len(raw),2)]
    name="".join(chr(n) if n<128 and chr(n).isalnum() else "-" for n in units)
    if len(name)>200:
        hash_value=0
        for n in units:
            hash_value=(hash_value*31+n)&0xffffffff
        value=abs(hash_value if hash_value<0x80000000 else hash_value-0x100000000)
        digits="0123456789abcdefghijklmnopqrstuvwxyz"
        suffix=""
        while value:
            value, digit=divmod(value,36)
            suffix=digits[digit]+suffix
        name=name[:200]+"-"+(suffix or "0")
    try:
        (projects/name).symlink_to("-workspace",target_is_directory=True)
    except FileExistsError:
        pass

async def main():
    def _log_loop_exc(_loop, context):
        try:
            with open("/tmp/guard-asyncio.log", "a", encoding="utf-8") as f:
                f.write(f"{context.get('message', '')}: {context.get('exception')!r}\n")
        except OSError:
            pass
    asyncio.get_running_loop().set_exception_handler(_log_loop_exc)
    if sys.argv[1:2]==["/opt/claude/claude"]:
        link_legacy_history()
    from browser import start
    from gate import FAIL_RETRY_SEC, Monitor, PORT, format_report
    import re, time
    monitor=Monitor(restrict_payload)
    async def authorize(header):
        words=header.split(b"\r\n",1)[0].split()
        if len(words)<2 or words[0]!=b"CONNECT":
            return True
        host=words[1].split(b":")[0].decode("ascii","ignore").lower()
        if not host or not re.search(r"[a-z]",host):
            return False
        if host=="cloudflare-dns.com":
            return True
        if host=="www.cloudflare.com" and monitor.lock.locked():
            return True
        age=time.monotonic()-monitor.checked
        failed=any(monitor.items)
        if monitor.checked==0 or age>900 or (failed and (age>=FAIL_RETRY_SEC or monitor.lock.locked())):
            if monitor.lock.locked():
                async with monitor.lock:
                    pass
            age=time.monotonic()-monitor.checked
            if monitor.checked==0 or age>900 or (any(monitor.items) and age>=FAIL_RETRY_SEC):
                await monitor.check(fast=(monitor.checked>0))
        elif age>300 and not monitor.lock.locked() and (monitor.refresh is None or monitor.refresh.done()):
            monitor.refresh=asyncio.create_task(monitor.check(fast=True))
        return not any(monitor.items)
    monitor_server=await asyncio.start_server(monitor.handle,"127.0.0.1",PORT)
    broker=await start() if os.getenv("SESSION_BROWSER_TZ") and os.path.exists("/opt/google/chrome/chrome") else None
    listener = await asyncio.start_server(partial(bridge, host_side=False,authorize=authorize), "127.0.0.1", 6960)
    dns = await asyncio.create_subprocess_exec("/usr/bin/python3", "-I", "/opt/guard/resolver.py", env={**os.environ, "CLAUDE_DOH_PROXY_PORT": "6960"})
    try:
        for _ in range(100):
            if dns.returncode is not None:
                raise RuntimeError("private DNS startup failed")
            try:
                reader, writer = await asyncio.open_connection("127.66.0.53", 53)
                writer.close()
                break
            except OSError:
                await asyncio.sleep(.02)
        else:
            raise RuntimeError("private DNS unavailable")
        if sys.argv[1:2]==["/opt/claude/claude"] and not any(x in sys.argv[2:] for x in ("--version","-v","--help","-h")):
            items=await monitor.check(fast=False)
            if any(items):
                print(f"已阻断启动：未通过全部 {len(items)} 项安全门禁，Claude Code 未启动，未发出任何 Claude 流量。",file=sys.stderr)
                print(format_report(items,monitor.meta),file=sys.stderr)
                return 2
        child = await asyncio.create_subprocess_exec(*sys.argv[1:], preexec_fn=restrict_payload)
        return await wait_for_cli(child,monitor)
    finally:
        if broker: broker.close()
        listener.close()
        if dns.returncode is None:
            dns.terminate()
        await dns.wait()

sys.exit(asyncio.run(main()))
