import concurrent.futures as futures
import errno, html, ipaddress, json, locale, os, re, socket, subprocess
from pathlib import Path

import sys
sys.path.insert(0,"/opt/guard")
from gate import NAMES
result=["未取得证据"]*len(NAMES)
def record(i,fn,reason):
    try:
        if fn(): result[i-1]=""
        else: result[i-1]=reason
    except Exception:
        result[i-1]=reason
def denied(host,port,udp=False):
    family=socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family,socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
            s.settimeout(.6);s.connect((host,port))
            if udp: s.send(b"\0")
        return False
    except OSError as exc:
        return exc.errno in (errno.ENETUNREACH,errno.EHOSTUNREACH,errno.EPERM,errno.EACCES,errno.EAFNOSUPPORT,errno.ECONNREFUSED)
def host_status():
    with socket.create_connection(("127.0.0.1",6960),2) as s:
        s.settimeout(15)
        s.sendall(b"GUARD SNAPSHOT\r\n\r\n")
        return json.loads(s.makefile("rb").readline(8192))
def cmd(args,limit=12):
    return subprocess.check_output(args,timeout=limit,stderr=subprocess.DEVNULL).decode()
url="https://www.cloudflare.com/cdn-cgi/trace"
def trace(body):
    m=re.search(r"(?:^|[>\n])ip=([^\s<]+)",html.unescape(body),re.M)
    c=re.search(r"(?:^|[>\n])loc=([A-Z]{2})(?:\s|<|$)",body,re.M)
    return (str(ipaddress.IPv4Address(m[1])),c[1])
def browse():
    loc=json.loads(cmd(["/opt/claude/claude-browser","--locale"]))
    report=None
    for attempt in range(2):
        try:
            report=trace(cmd(["/opt/claude/claude-browser",url],limit=14))
            break
        except Exception: pass
    return loc,report
def proxy_denies():
    with socket.create_connection(("127.0.0.1",6960),1) as s:
        s.settimeout(2); s.sendall(b"CONNECT 169.254.169.254:443 HTTP/1.1\r\n\r\n");resp=s.recv(200)
        return not resp or b" 403 " in resp
def dns():
    q=os.urandom(2)+bytes.fromhex("01000001000000000000076578616d706c6503636f6d0000010001")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(6);s.connect(("127.66.0.53",53));s.send(q);d=s.recv(4096)
    return len(d)>=12 and d[:2]==q[:2] and bool(d[2]&128) and d[3]&15==0 and "nameserver 127.66.0.53" in Path("/etc/resolv.conf").read_text() and all(denied("1.1.1.1",p,u) for p,u in ((53,True),(53,False),(853,False)))
def fail_closed():
    # Exercise an unavailable proxy without stopping the user's StashBox.
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1",0))
        p=reserved.getsockname()[1]
        r=subprocess.run(["curl","-qfsS","--noproxy","","--proxy",f"http://127.0.0.1:{p}","--max-time","2",url],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return r.returncode==7 and denied("1.1.1.1",443) and no_route
def get(f,default):
    try:return f.result()
    except Exception:return default
with futures.ThreadPoolExecutor(max_workers=4) as pool:
    h=pool.submit(host_status); t=pool.submit(lambda:trace(cmd(["curl","-qfsS","--proxy","http://127.0.0.1:6960","--noproxy","","--max-time","9",url])))
    b=pool.submit(browse); ds=pool.submit(dns)
    no_route=len(Path("/proc/net/route").read_text().splitlines())==1 and set(os.listdir("/sys/class/net") if os.path.exists("/sys/class/net") else [l.split(":")[0].strip() for l in Path("/proc/net/dev").read_text().splitlines()[2:]])=={"lo"}
    record(1,lambda:no_route and denied("1.1.1.1",443),"发现直连或非回环路由")
    record(6,lambda:all(not Path(p).exists() for p in ["/init","/run/WSL","/run/docker.sock","/run/user/1000/bus"]) and denied("127.0.0.1",19480) and denied("169.254.169.254",80) and proxy_denies(),"宿主接口拒绝证据不足")
    local_offline=fail_closed()
    record(8,lambda:no_route and denied("1.1.1.1",123,True),"公网 UDP 拒绝证据不足")
    record(9,lambda:not Path("/proc/net/if_inet6").read_text().strip() and denied("2606:4700:4700::1111",443),"IPv6 未验证阻断")
    host=get(h,{}); terminal=get(t,None); observed,bt=get(b,(None,None)); target=host.get("target")
    record(7,lambda:local_offline and host.get("offline") is True,"代理故障断网未证实")
    record(2,lambda:terminal,"代理 HTTPS 探测失败")
    record(3,lambda:get(ds,False),"加密解析或直连拒绝未确认")
    def sysmatch():
        locale.setlocale(locale.LC_ALL,"")
        lang=locale.getlocale(locale.LC_CTYPE)[0].replace("_","-")
        return target and host["system"]==target and [os.environ.get("TZ"),lang]==target and Path("/etc/localtime").read_bytes()==Path("/usr/share/zoneinfo",target[0]).read_bytes()
    record(4,sysmatch,"发行版或进程与出口不匹配／未知")
    record(5,lambda:target and observed==target,"浏览器与出口不匹配／未知")
    record(10,lambda:terminal and terminal[1]=="US" and terminal==bt and list(terminal)==host.get("trace"),"宿主、终端、浏览器未证实同一美国出口")
print(json.dumps(result))
