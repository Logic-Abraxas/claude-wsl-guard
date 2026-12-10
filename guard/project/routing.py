import asyncio
import http.client
import ipaddress
import json
import os
import re
import socket
import subprocess
import ssl
import time
from urllib.parse import quote, urlsplit

V2RAYN_PORT = 10808
STASHBOX_PORT = 6960
PROXY = ("127.0.0.1", V2RAYN_PORT)
_CACHE = {}
_PROXY_CACHE = (0.0, None)
_NETS_CACHE = (0.0, None)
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


def invalidate_proxy():
    global _PROXY_CACHE
    _PROXY_CACHE = (0.0, None)


def active_proxy(refresh=False):
    global _PROXY_CACHE
    now = time.monotonic()
    if not refresh and _PROXY_CACHE[1] is not None and now < _PROXY_CACHE[0]:
        return _PROXY_CACHE[1]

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
        conn.sock = ssl.create_default_context().wrap_socket(conn.sock, server_hostname=host)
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
    global _LAST_DOH
    endpoints = _DOH_ENDPOINTS
    if _LAST_DOH in _DOH_ENDPOINTS:
        endpoints = (_LAST_DOH,) + tuple(e for e in _DOH_ENDPOINTS if e != _LAST_DOH)
    last_err = None
    answer = None
    for connect_target, sni_host, path_tmpl in endpoints:
        try:
            answer = json.loads(tunnel(connect_target, sni_host, path_tmpl.format(host=quote(host))))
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
