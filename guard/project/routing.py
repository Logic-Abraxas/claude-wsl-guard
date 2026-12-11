import asyncio
import glob
import http.client
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import ssl
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

V2RAYN_PORT = 10808
STASHBOX_PORT = 6960
PROXY = ("127.0.0.1", V2RAYN_PORT)
STRICT_V2RAYN = os.environ.get("CLAUDE_GUARD_ALLOW_OTHER_PROXY", "") != "1"
_CACHE = {}
_PROXY_CACHE = (0.0, None)
_NETS_CACHE = (0.0, None)
_V2RAYN_CACHE = (0.0, None)
_V2RAYN_DIR = None
_V2RAYN_LOCK = threading.Lock()
_DNS_LOCK = threading.Lock()
_SSL_CTX = ssl.create_default_context()
_DOH_CONN = None
_DOH_CONN_KEY = None
_DOH_ENDPOINTS = (
    ("cloudflare-dns.com", "cloudflare-dns.com", "/dns-query?name={host}&type=A"),
    ("1.0.0.1", "cloudflare-dns.com", "/dns-query?name={host}&type=A"),
    ("1.1.1.1", "cloudflare-dns.com", "/dns-query?name={host}&type=A"),
    ("dns.google", "dns.google", "/resolve?name={host}&type=A"),
)
_LAST_DOH = None


def _tcp_open(host, port, timeout=0.35):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _parse_local_proxy(raw):
    if not raw:
        return None
    raw = raw.replace("\r", "").strip()
    if not raw:
        return None
    if "=" in raw and "://" not in raw:
        chosen = ""
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith("http="):
                chosen = part[5:].strip()
                break
            if part.startswith("https=") and not chosen:
                chosen = part[6:].strip()
        raw = chosen
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    u = urlsplit(raw)
    host = (u.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        return None
    try:
        port = u.port
    except ValueError:
        return None
    if not port or not (1 <= port <= 65535):
        return None
    return ("127.0.0.1", port)


def _win_sys_proxy():
    reg_exe = "/mnt/c/Windows/System32/reg.exe"
    if not os.access(reg_exe, os.X_OK):
        return None
    try:
        out = subprocess.check_output(
            [reg_exe, "query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            text=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    enabled = False
    server = ""
    for line in out.splitlines():
        line = line.replace("\r", "")
        if "ProxyEnable" in line and "REG_DWORD" in line:
            val = line.split("REG_DWORD", 1)[1].strip().lower()
            enabled = val in ("0x1", "1")
        elif "ProxyServer" in line and "REG_SZ" in line:
            server = line.split("REG_SZ", 1)[1].strip()
    if not enabled:
        return None
    return _parse_local_proxy(server)


def _close_doh_conn():
    global _DOH_CONN, _DOH_CONN_KEY
    conn = _DOH_CONN
    _DOH_CONN = None
    _DOH_CONN_KEY = None
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def invalidate_proxy():
    global _PROXY_CACHE, _V2RAYN_CACHE
    _PROXY_CACHE = (0.0, None)
    _V2RAYN_CACHE = (0.0, None)
    _close_doh_conn()


def _find_v2rayn_dir():
    global _V2RAYN_DIR
    if _V2RAYN_DIR is not None and (_V2RAYN_DIR / "guiConfigs/guiNConfig.json").is_file():
        return _V2RAYN_DIR
    env_dir = os.environ.get("CLAUDE_V2RAYN_DIR", "").strip()
    patterns = [env_dir] if env_dir else []
    patterns.extend([
        "/mnt/c/Users/*/Desktop/v2rayN*",
        "/mnt/c/Users/*/Downloads/v2rayN*",
        "/mnt/c/Users/*/AppData/Roaming/v2rayN*",
        "/mnt/c/v2rayN*",
        "/mnt/d/v2rayN*",
        "/mnt/c/Program Files*/v2rayN*",
    ])
    for pat in patterns:
        if not pat:
            continue
        for match in sorted(glob.glob(pat)):
            p = Path(match)
            if (p / "guiConfigs/guiNConfig.json").is_file():
                _V2RAYN_DIR = p
                return p
    return None


def _windows_tun_up():
    netsh = "/mnt/c/Windows/System32/netsh.exe"
    if not os.access(netsh, os.X_OK):
        return False, ""
    try:
        raw = subprocess.check_output(
            [netsh, "interface", "show", "interface"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return False, ""
    for enc in ("utf-8", "gbk"):
        text = raw.decode(enc, "ignore")
        for line in text.splitlines():
            low = line.lower()
            if "singbox_tun" in low or "sing-tun" in low or "wintun" in low:
                if ("connected" in low and "disconnected" not in low) or ("已连接" in line and "已断开" not in line):
                    name = line.strip().split()[-1]
                    return True, name
    return False, ""


def v2rayn_state(refresh=False):
    global _V2RAYN_CACHE
    now = time.monotonic()
    if not refresh and _V2RAYN_CACHE[1] is not None and now < _V2RAYN_CACHE[0]:
        return _V2RAYN_CACHE[1]
    with _V2RAYN_LOCK:
        now = time.monotonic()
        if not refresh and _V2RAYN_CACHE[1] is not None and now < _V2RAYN_CACHE[0]:
            return _V2RAYN_CACHE[1]
        return _v2rayn_state_locked(now)


def _v2rayn_state_locked(now):
    global _V2RAYN_CACHE

    info = {
        "strict": STRICT_V2RAYN,
        "ok": False,
        "port": V2RAYN_PORT,
        "port_open": False,
        "enable_tun": False,
        "tun_up": False,
        "tun_iface": "",
        "routing": "",
        "is_global": False,
        "reason": "",
    }
    if not STRICT_V2RAYN:
        info["ok"] = True
        _V2RAYN_CACHE = (now + 30.0, info)
        return info

    vdir = _find_v2rayn_dir()
    if vdir is None:
        info["reason"] = "未找到 v2rayN 配置目录（可设 CLAUDE_V2RAYN_DIR）"
        _V2RAYN_CACHE = (now + 10.0, info)
        return info

    try:
        cfg = json.loads((vdir / "guiConfigs/guiNConfig.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        info["reason"] = "无法读取 v2rayN guiNConfig.json"
        _V2RAYN_CACHE = (now + 10.0, info)
        return info

    inbounds = cfg.get("Inbound") or []
    if inbounds and isinstance(inbounds[0], dict) and isinstance(inbounds[0].get("LocalPort"), int):
        info["port"] = inbounds[0]["LocalPort"]

    info["port_open"] = _tcp_open("127.0.0.1", info["port"])
    info["enable_tun"] = bool((cfg.get("TunModeItem") or {}).get("EnableTun"))
    routing_id = str((cfg.get("RoutingBasicItem") or {}).get("RoutingIndexId") or "")

    db_path = vdir / "guiConfigs/guiNDB.db"
    if routing_id and db_path.is_file():
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.5)
            try:
                row = con.execute("SELECT Remarks FROM RoutingItem WHERE Id = ?", (routing_id,)).fetchone()
                if row and row[0]:
                    info["routing"] = str(row[0])
            finally:
                con.close()
        except sqlite3.Error:
            pass

    rlow = info["routing"].lower()
    info["is_global"] = ("global" in rlow) or ("全局" in info["routing"])
    info["tun_up"], info["tun_iface"] = _windows_tun_up()

    reasons = []
    if not info["port_open"]:
        reasons.append(f"v2rayN 端口 {info['port']} 未监听")
    if not info["enable_tun"]:
        reasons.append("v2rayN 配置未开启 TUN 模式")
    if not info["tun_up"]:
        reasons.append("Windows TUN 网卡(singbox_tun)未连接")
    if not info["is_global"]:
        cur = info["routing"] or "未知"
        reasons.append(f"v2rayN 路由非全局（当前：{cur}）")

    info["ok"] = not reasons
    info["reason"] = "；".join(reasons)
    _V2RAYN_CACHE = (now + (15.0 if info["ok"] else 3.0), info)
    return info


def active_proxy(refresh=False):
    global _PROXY_CACHE
    now = time.monotonic()
    if not refresh and _PROXY_CACHE[1] is not None and now < _PROXY_CACHE[0]:
        return _PROXY_CACHE[1]

    if STRICT_V2RAYN:
        st = v2rayn_state(refresh=refresh)
        cand = ("127.0.0.1", st["port"])
        if st["port_open"]:
            _PROXY_CACHE = (now + 60.0, cand)
            return cand
        invalidate_proxy()
        raise OSError(f"v2rayN proxy ({cand[1]}) unavailable")

    candidates = []
    win = _win_sys_proxy()
    if win:
        candidates.append(win)
    for port in (V2RAYN_PORT, STASHBOX_PORT):
        c = ("127.0.0.1", port)
        if c not in candidates:
            candidates.append(c)
    for env_key in ("https_proxy", "http_proxy", "HTTPS_PROXY", "HTTP_PROXY"):
        c = _parse_local_proxy(os.environ.get(env_key, ""))
        if c and c not in candidates:
            candidates.append(c)

    for cand in candidates:
        if _tcp_open(*cand):
            _PROXY_CACHE = (now + 60.0, cand)
            return cand

    invalidate_proxy()
    raise OSError("no active local proxy available")


def proxy_label(proxy=None):
    if proxy is None:
        proxy = active_proxy()
    port = proxy[1]
    if port == V2RAYN_PORT:
        return f"v2rayN ({port})"
    if port == STASHBOX_PORT:
        return f"Stashbox ({port})"
    return f"本地代理 ({port})"


# Keep bootstrap independent of the DNS service being protected.
def tunnel(ip, host, path, timeout=6):
    proxy = active_proxy()
    conn = http.client.HTTPConnection(*proxy, timeout=timeout)
    try:
        conn.set_tunnel(ip, 443)
        conn.connect()
        conn.sock = _SSL_CTX.wrap_socket(conn.sock, server_hostname=host)
        conn.request("GET", path, headers={"Host":host,"Accept":("application/dns-json" if ("/dns-query?" in path or "/resolve?" in path) else "*/*")})
        r=conn.getresponse()
        if r.status != 200:
            raise ValueError("upstream HTTP status")
        data=r.read(65537)
        if len(data)>65536:
            raise ValueError("oversize reply")
        return data
    except OSError:
        invalidate_proxy()
        raise
    finally:
        conn.close()


def _doh_json(connect_target, sni_host, path, timeout=6):
    global _DOH_CONN, _DOH_CONN_KEY
    proxy = active_proxy()
    key = (proxy, connect_target, sni_host)
    for attempt in range(2):
        if _DOH_CONN is None or _DOH_CONN_KEY != key:
            _close_doh_conn()
            conn = http.client.HTTPConnection(*proxy, timeout=timeout)
            try:
                conn.set_tunnel(connect_target, 443)
                conn.connect()
                conn.sock = _SSL_CTX.wrap_socket(conn.sock, server_hostname=sni_host)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                if isinstance(sys.exc_info()[1], OSError):
                    invalidate_proxy()
                raise
            _DOH_CONN = conn
            _DOH_CONN_KEY = key
        try:
            _DOH_CONN.request(
                "GET",
                path,
                headers={
                    "Host": sni_host,
                    "Accept": "application/dns-json",
                    "Connection": "keep-alive",
                },
            )
            r = _DOH_CONN.getresponse()
            if r.status != 200:
                _close_doh_conn()
                raise ValueError("upstream HTTP status")
            data = r.read(65537)
            if len(data) > 65536:
                _close_doh_conn()
                raise ValueError("oversize reply")
            if r.will_close:
                _close_doh_conn()
            return json.loads(data)
        except (OSError, http.client.HTTPException):
            _close_doh_conn()
            if attempt == 1:
                invalidate_proxy()
                raise

def local_networks():
    # Include addresses on locally connected networks even if they use
    # globally routable space in the host's network configuration.
    global _NETS_CACHE
    now = time.monotonic()
    if _NETS_CACHE[1] is not None and now < _NETS_CACHE[0]:
        return _NETS_CACHE[1]
    result=[]
    data=json.loads(subprocess.check_output(["/usr/sbin/ip","-j","-4","addr","show"],stdin=subprocess.DEVNULL,timeout=2))
    for iface in data:
        for addr in iface.get("addr_info",[]):
            result.append(ipaddress.ip_network((addr["local"],addr["prefixlen"]),strict=False))
    _NETS_CACHE = (now + 60.0, result)
    return result

def destination(name):
    host=name.decode("ascii").lower()
    if len(host)>253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",host):
        raise ValueError("DNS hostname required")
    if host.endswith((".localhost",".local",".internal",".home.arpa",".test",".invalid",".onion")):
        raise ValueError("private hostname")
    entry=_CACHE.get(host)
    if entry and time.monotonic()<entry[0]:
        if any(ipaddress.IPv4Address(entry[1]) in network for network in local_networks()):
            raise ValueError("destination on host network")
        return entry[1]
    with _DNS_LOCK:
        entry=_CACHE.get(host)
        if entry and time.monotonic()<entry[0]:
            if any(ipaddress.IPv4Address(entry[1]) in network for network in local_networks()):
                raise ValueError("destination on host network")
            return entry[1]
        global _LAST_DOH
        endpoints = _DOH_ENDPOINTS
        if _LAST_DOH in _DOH_ENDPOINTS:
            endpoints = (_LAST_DOH,) + tuple(e for e in _DOH_ENDPOINTS if e != _LAST_DOH)
        last_err = None
        answer = None
        for connect_target, sni_host, path_tmpl in endpoints:
            try:
                answer = _doh_json(connect_target, sni_host, path_tmpl.format(host=quote(host)))
                _LAST_DOH = (connect_target, sni_host, path_tmpl)
                break
            except (OSError, ValueError, http.client.HTTPException) as exc:
                last_err = exc
        if answer is None:
            raise last_err or OSError("DoH bootstrap failed")
        records=[r for r in answer.get("Answer",[]) if r.get("type")==1]
        if answer.get("Status") != 0 or not records:
            raise ValueError("no public address")
        ips=[ipaddress.IPv4Address(r["data"]) for r in records]
        nets=local_networks()
        if any(not ip.is_global or ip.is_multicast or ip.is_reserved or any(ip in net for net in nets) for ip in ips):
            raise ValueError("non-public destination")
        if len(_CACHE)>256:
            _CACHE.clear()
        _CACHE[host]=(time.monotonic()+min(300,max(60,min(int(r["TTL"]) for r in records))),str(ips[0]))
        return str(ips[0])


def prefetch_dns(hosts):
    for h in hosts:
        try:
            destination(h.encode("ascii") if isinstance(h, str) else h)
        except Exception:
            pass
