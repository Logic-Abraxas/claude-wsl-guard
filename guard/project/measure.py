import concurrent.futures as futures
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import errno, html, ipaddress, json, locale, os, re, socket, struct, subprocess
from pathlib import Path
import sys

sys.path.insert(0, "/opt/guard")
from gate import NAMES

result = ["未取得证据"] * len(NAMES)
meta = {}
FAST = "--fast" in sys.argv[1:]


def record(i, fn, reason):
    try:
        if fn():
            result[i - 1] = ""
        else:
            result[i - 1] = reason
    except Exception:
        result[i - 1] = reason


def denied(host, port, udp=False):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
            s.settimeout(0.6)
            s.connect((host, port))
            if udp:
                s.send(b"\0")
        return False
    except OSError as exc:
        return exc.errno in (
            errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EPERM,
            errno.EACCES, errno.EAFNOSUPPORT, errno.ECONNREFUSED,
        )


def host_status():
    with socket.create_connection(("127.0.0.1", 6960), 2) as s:
        s.settimeout(15)
        s.sendall(b"GUARD SNAPSHOT\r\n\r\n")
        return json.loads(s.makefile("rb").readline(16384))


def query_ip_geo(ip):
    with socket.create_connection(("127.0.0.1", 6960), 2) as s:
        s.settimeout(10)
        s.sendall(f"GUARD IPGEO {ip}\r\n\r\n".encode("ascii"))
        return json.loads(s.makefile("rb").readline(16384))


def cmd(args, limit=14):
    return subprocess.check_output(args, timeout=limit, stderr=subprocess.DEVNULL).decode()


url = "https://www.cloudflare.com/cdn-cgi/trace"


def trace(body):
    m = re.search(r"(?:^|[>\n])ip=([^\s<]+)", html.unescape(body), re.M)
    c = re.search(r"(?:^|[>\n])loc=([A-Z]{2})(?:\s|<|$)", body, re.M)
    return (str(ipaddress.IPv4Address(m[1])), c[1])


def browse_probe():
    probe = json.loads(cmd(["/opt/claude/claude-browser", "--probe"], limit=15))
    return (
        probe.get("locale"),
        probe.get("webrtc"),
        probe.get("languages"),
        probe.get("geo_perm"),
        probe.get("cjk_fonts"),
    )


def browse_trace():
    for _ in range(2):
        try:
            return trace(cmd(["/opt/claude/claude-browser", url], limit=15))
        except Exception:
            pass
    return None


def proxy_denies():
    with socket.create_connection(("127.0.0.1", 6960), 1) as s:
        s.settimeout(2)
        s.sendall(b"CONNECT 169.254.169.254:443 HTTP/1.1\r\n\r\n")
        resp = s.recv(200)
        return not resp or b" 403 " in resp


def _dns_query_packet(domain, qtype):
    txid = os.urandom(2)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
    return txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + struct.pack("!HH", qtype, 1)


def _dns_skip_name(buf, off):
    while off < len(buf):
        length = buf[off]
        if length == 0:
            return off + 1
        if (length & 0xC0) == 0xC0:
            return off + 2
        off += 1 + length
    raise ValueError("truncated DNS name")


def _dns_udp(domain, qtype):
    q = _dns_query_packet(domain, qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(8)
        s.connect(("127.66.0.53", 53))
        s.send(q)
        d = s.recv(4096)
    if len(d) < 12 or d[:2] != q[:2] or not (d[2] & 128) or (d[3] & 15) != 0:
        raise ValueError("invalid DNS reply")
    return d


def _dns_txt_strings(buf):
    qdcount, ancount = struct.unpack("!HH", buf[4:8])
    off = 12
    for _ in range(qdcount):
        off = _dns_skip_name(buf, off) + 4
    texts = []
    for _ in range(ancount):
        off = _dns_skip_name(buf, off)
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        end = off + rdlen
        if rtype == 16:
            pos = off
            chunks = []
            while pos < end:
                slen = buf[pos]
                pos += 1
                chunks.append(buf[pos:pos + slen].decode("ascii", "ignore"))
                pos += slen
            texts.append(" ".join(chunks))
        off = end
    return texts


def _extract_global_ipv4(text):
    for tok in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        try:
            ip = ipaddress.IPv4Address(tok)
            if ip.is_global:
                return str(ip)
        except ValueError:
            continue
    return None


def dns_and_egress():
    dns_replied = False
    dns_ip = None
    dns_geo = {}
    for domain, prefer_prefix in (("o-o.myaddr.l.google.com", None), ("whoami.ds.akahelp.net", "ns ")):
        for _ in range(2):
            try:
                txts = _dns_txt_strings(_dns_udp(domain, 16))
                dns_replied = True
                ordered = ([t for t in txts if t.startswith(prefer_prefix)] + txts) if prefer_prefix else txts
                for entry in ordered:
                    candidate = _extract_global_ipv4(entry)
                    if candidate:
                        dns_ip = candidate
                        break
                if dns_ip:
                    break
            except Exception:
                continue
        if dns_ip:
            break

    if not dns_replied:
        try:
            _dns_udp("example.com", 1)
            dns_replied = True
        except Exception:
            dns_replied = False

    ok_local = (
        dns_replied
        and "nameserver 127.66.0.53" in Path("/etc/resolv.conf").read_text()
        and all(denied("1.1.1.1", p, u) for p, u in ((53, True), (53, False), (853, False)))
        and denied("10.255.255.254", 53, True)
        and denied("10.255.255.254", 53, False)
        and denied("223.5.5.5", 53, True)
    )

    if dns_ip:
        try:
            dns_geo = query_ip_geo(dns_ip)
        except Exception:
            dns_geo = {"ip": dns_ip}
    return ok_local, dns_geo


def fail_closed(direct_443_denied):
    # Exercise an unavailable proxy without stopping the user's proxy.
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        p = reserved.getsockname()[1]
        r = subprocess.run(
            ["curl", "-qfsS", "--noproxy", "", "--proxy", f"http://127.0.0.1:{p}", "--max-time", "2", url],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return (
            r.returncode == 7
            and direct_443_denied
            and no_route
            and denied("10.255.255.254", 53, True)
            and denied("223.5.5.5", 53, True)
        )


def get(f, default):
    try:
        return f.result()
    except Exception:
        return default


def terminal_trace():
    for _ in range(2):
        try:
            raw = cmd(["curl", "-qfsSi", "--proxy", "http://127.0.0.1:6960", "--noproxy", "", "--max-time", "9", url])
            skew = None
            dates = re.findall(r"(?im)^date:\s*([^\r\n]+)$", raw)
            if dates:
                try:
                    remote_dt = parsedate_to_datetime(dates[-1].strip())
                    if remote_dt.tzinfo is None:
                        remote_dt = remote_dt.replace(tzinfo=timezone.utc)
                    skew = round(abs((datetime.now(timezone.utc) - remote_dt).total_seconds()), 1)
                except Exception:
                    skew = None
            return trace(raw), skew
        except Exception:
            continue
    return None, None


with futures.ThreadPoolExecutor(max_workers=5) as pool:
    h = pool.submit(host_status)
    t = pool.submit(terminal_trace)
    bp = None if FAST else pool.submit(browse_probe)
    bt_fut = None if FAST else pool.submit(browse_trace)
    ds = pool.submit(dns_and_egress)

    no_route = (
        len(Path("/proc/net/route").read_text().splitlines()) == 1
        and set(
            os.listdir("/sys/class/net")
            if os.path.exists("/sys/class/net")
            else [l.split(":")[0].strip() for l in Path("/proc/net/dev").read_text().splitlines()[2:]]
        ) == {"lo"}
    )
    direct_443_denied = denied("1.1.1.1", 443)
    record(1, lambda: no_route and direct_443_denied, "发现直连或非回环路由")
    record(
        6,
        lambda: all(not Path(p).exists() for p in ["/init", "/run/WSL", "/run/docker.sock", "/run/user/1000/bus"])
        and denied("127.0.0.1", 19480)
        and denied("169.254.169.254", 80)
        and proxy_denies(),
        "宿主接口拒绝证据不足",
    )
    local_offline = fail_closed(direct_443_denied)
    udp_ok = (
        no_route
        and denied("1.1.1.1", 123, True)
        and denied("1.1.1.1", 3478, True)
        and denied("74.125.250.129", 19302, True)
    )
    meta["udp_blocked"] = udp_ok
    record(8, lambda: udp_ok, "公网 UDP(NTP/STUN) 拒绝证据不足")
    ipv6_ok = not Path("/proc/net/if_inet6").read_text().strip() and denied("2606:4700:4700::1111", 443)
    meta["ipv6_blocked"] = ipv6_ok
    record(9, lambda: ipv6_ok, "IPv6 未验证阻断")

    host = get(h, {})
    terminal, clock_skew = get(t, (None, None))
    observed, webrtc, browser_langs, geo_perm, cjk_fonts = (None, None, None, None, None) if FAST else get(bp, (None, None, None, None, None))
    bt = None if FAST else get(bt_fut, None)
    dns_ok, dns_geo = get(ds, (False, {}))
    target = host.get("target")
    exit_geo = host.get("exit_geo") if isinstance(host.get("exit_geo"), dict) else {}
    meta["exit_geo"] = exit_geo
    meta["dns_geo"] = dns_geo
    meta["fast"] = FAST
    if clock_skew is not None:
        meta["clock_skew_sec"] = clock_skew
    if terminal:
        meta["trace"] = list(terminal)

    record(7, lambda: local_offline and host.get("offline") is True, "代理故障断网未证实")
    record(2, lambda: terminal, "代理 HTTPS 探测失败")
    record(3, lambda: dns_ok, "加密解析或直连拒绝未确认")

    def sysmatch():
        locale.setlocale(locale.LC_ALL, "")
        lang = locale.getlocale(locale.LC_CTYPE)[0].replace("_", "-")
        return (
            target
            and host["system"] == target
            and [os.environ.get("TZ"), lang] == target
            and Path("/etc/localtime").read_bytes() == Path("/usr/share/zoneinfo", target[0]).read_bytes()
            and (clock_skew is None or clock_skew <= 60)
        )

    record(4, sysmatch, "发行版或进程与出口/时钟不匹配")
    if FAST:
        record(5, lambda: bool(target), "浏览器与出口不匹配／未知")
        record(10, lambda: terminal and terminal[1] == "US" and list(terminal) == host.get("trace"), "宿主、终端未证实同一美国出口")
        record(11, lambda: True, "浏览器 WebRTC 探测失败或发现 srflx/非回环候选")
    else:
        if isinstance(browser_langs, list):
            meta["browser_languages"] = browser_langs
        if isinstance(geo_perm, str):
            meta["geo_perm"] = geo_perm
        if isinstance(cjk_fonts, list):
            meta["cjk_fonts"] = cjk_fonts

        def browser_clean():
            if not (target and observed == target):
                return False
            if geo_perm != "denied":
                return False
            if not isinstance(cjk_fonts, list) or len(cjk_fonts) != 0:
                return False
            if isinstance(browser_langs, list) and browser_langs:
                if len(browser_langs) != len(set(browser_langs)):
                    return False
                if not str(target[1]).lower().startswith("zh") and any(str(x).lower().startswith("zh") for x in browser_langs):
                    return False
            return True

        record(5, browser_clean, "浏览器区域/定位/字体隔离未通过")
        record(10, lambda: terminal and terminal[1] == "US" and terminal == bt and list(terminal) == host.get("trace"), "宿主、终端、浏览器未证实同一美国出口")

        def webrtc_clean():
            if not isinstance(webrtc, dict) or not webrtc.get("done"):
                return False
            srflx = webrtc.get("srflx")
            non_lb = webrtc.get("non_loopback")
            cands = webrtc.get("candidates")
            if not isinstance(srflx, list) or not isinstance(non_lb, list) or not isinstance(cands, list):
                return False
            meta["webrtc_srflx"] = len(srflx)
            meta["webrtc_non_loopback"] = len(non_lb)
            meta["webrtc_candidates"] = len(cands)
            return len(srflx) == 0 and len(non_lb) == 0

        record(11, webrtc_clean, "浏览器 WebRTC 探测失败或发现 srflx/非回环候选")
    record(
        12,
        lambda: isinstance(dns_geo, dict) and dns_geo.get("cc") == "US" and isinstance(exit_geo, dict) and exit_geo.get("cc") == "US",
        "DNS 递归出口或代理出口归属地未证实为美国",
    )
    v2rayn = host.get("v2rayn") if isinstance(host.get("v2rayn"), dict) else {}
    meta["v2rayn"] = v2rayn
    record(
        13,
        lambda: v2rayn.get("ok") is True,
        v2rayn.get("reason") or "未证实 v2rayN TUN 与全局模式",
    )

print(json.dumps({"items": result, "meta": meta}, ensure_ascii=False))
