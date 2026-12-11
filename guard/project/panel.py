import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo
import browser
from routing import destination,tunnel,proxy_label,prefetch_dns,v2rayn_state

def geo(api):
    import threading
    threading.Thread(target=lambda: v2rayn_state(refresh=True), daemon=True).start()
    try:
        ref_source=proxy_label()+" 参考出口"
    except Exception:
        ref_source="代理参考出口"
    api_host = urlsplit(api).hostname or "api.anthropic.com"
    domains=[(api_host,"API 域名"),("www.cloudflare.com",ref_source)]
    prefetched = False
    for host,source in domains:
        try:
            ip_dst = destination(host.encode())
            if not prefetched:
                prefetched = True
                threading.Thread(target=prefetch_dns, args=(("ipwho.is", "www.cloudflare.com"),), daemon=True).start()
            trace=tunnel(ip_dst,host,"/cdn-cgi/trace").decode()
            fields=dict(s.split("=",1) for s in trace.splitlines() if "=" in s)
            ip=ipaddress.IPv4Address(fields["ip"])
            if not ip.is_global:
                continue
            return locate(ip,fields["loc"]),f"{source} {ip} ({fields['loc']}，语言按地区推定)"
        except Exception:
            continue
    return None,"出口未知"

_geo_cache={}
_ip_geo_cache={}
def ip_geo(ip):
    import time
    addr=ipaddress.IPv4Address(str(ip))
    if not addr.is_global:
        raise ValueError("non-global IP")
    key=str(addr)
    old=_ip_geo_cache.get(key)
    if old and time.monotonic()-old[0]<600:
        return old[1]
    service="ipwho.is"
    loc=json.loads(tunnel(destination(service.encode()),service,"/"+key))
    cc=loc.get("country_code","")
    if not loc.get("success") or loc.get("ip")!=key or not re.fullmatch("[A-Z]{2}",cc):
        raise ValueError("unverified geography")
    tz=(loc.get("timezone") or {}).get("id","")
    ZoneInfo(tz)
    info={
        "ip":key,
        "cc":cc,
        "country":str(loc.get("country") or ""),
        "region":str(loc.get("region") or ""),
        "city":str(loc.get("city") or ""),
        "tz":tz,
        "isp":str((loc.get("connection") or {}).get("isp") or ""),
    }
    if len(_ip_geo_cache)>128: _ip_geo_cache.clear()
    _ip_geo_cache[key]=(time.monotonic(),info)
    return info

_COMMON_LANG = {
    "US": "en", "GB": "en", "CA": "en", "AU": "en", "NZ": "en", "SG": "en",
    "IE": "en", "JP": "ja", "KR": "ko", "DE": "de", "FR": "fr", "NL": "nl",
    "ES": "es", "IT": "it", "SE": "sv", "CH": "de", "CN": "zh", "TW": "zh", "HK": "zh",
}

def locate(ip,cc):
    import time
    key=(str(ip),cc)
    old=_geo_cache.get(key)
    if old and time.monotonic()-old[0]<600:
        return old[1]
    info=ip_geo(ip)
    if cc!=info["cc"] or not re.fullmatch("[A-Z]{2}",cc):
        raise ValueError("unverified geography")
    zone=info["tz"]
    lang=_COMMON_LANG.get(cc)
    if not lang:
        lang=subprocess.check_output(["/usr/bin/node","-e","console.log(new Intl.Locale('und-'+process.argv[1]).maximize().language)",cc],stdin=subprocess.DEVNULL,text=True).strip()
    pair=valid((zone,lang+"-"+cc))
    if len(_geo_cache)>128: _geo_cache.clear()
    _geo_cache[key]=(time.monotonic(),pair)
    return pair

def system_default():
    file=Path("/etc/localtime").resolve()
    try:
        zone=str(file.relative_to("/usr/share/zoneinfo"))
        ZoneInfo(zone)
    except (ValueError,KeyError):
        zone="Etc/UTC"
    raw=Path("/etc/default/locale").read_text()
    match=re.search(r"^LANG=([a-zA-Z_]+)",raw.replace(chr(34),"").replace(chr(39),""),re.M)
    lang=match[1].replace("_","-") if match else "C"
    return zone,lang

def valid(pair):
    zone,lang=pair
    ZoneInfo(zone)
    if not re.fullmatch(r"(?:[a-z]{2,3}-[A-Z]{2}|C|POSIX)",lang):
        raise ValueError("invalid language")
    return zone,lang

def same(a,b):
    return a and b and Path("/usr/share/zoneinfo",a[0]).resolve()==Path("/usr/share/zoneinfo",b[0]).resolve() and a[1].lower()==b[1].lower()

def locale_dir(root,lang):
    name=lang.replace("-","_")
    if name in ("C","POSIX"):
        return None
    supported=subprocess.check_output(["locale","-a"],text=True).lower().splitlines()
    if name.lower()+".utf8" in supported:
        return None
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    target=root/(name+".UTF-8")
    if not target.is_dir():
        with tempfile.TemporaryDirectory(dir=root) as d:
            tmp=Path(d)/target.name
            subprocess.run(["/usr/bin/localedef","--no-archive","-i",name,"-f","UTF-8",str(tmp)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
            try: tmp.rename(target)
            except OSError:
                if not target.is_dir(): raise
    return root

def show(cwd,api,interactive):
    root=Path.home()/".local/state/claude-session-regions"/hashlib.sha256(os.fsencode(cwd)).hexdigest()
    cfg=root/"preferences.json"
    default=system_default()
    try: saved=json.loads(cfg.read_text())
    except FileNotFoundError: saved={}
    system=valid(default)
    # Chrome defaults to en-US in a fresh profile when WSL uses the C locale.
    browser_cfg=valid(saved.get("browser",(default[0],"en-US" if default[1] in ("C","POSIX") else default[1])))
    target,source=geo(api)
    if target and not same(system,target):
        try:
            subprocess.run(["/usr/bin/sudo","-n","/usr/local/lib/claude-dns-guard/project/distro-region"],input=json.dumps(target),text=True,timeout=70,check=True)
        except (OSError, subprocess.SubprocessError):
            print("Ubuntu 全局区域设置未能更新。",file=sys.stderr)
        system=system_default()
        if "browser" not in saved:
            browser_cfg=system
    while True:
        if target and same(browser_cfg, target):
            # Already aligned with exit target; skip redundant pre-sandbox Chrome
            # launch because inner.py's pre-launch 13/13 gate empirically verifies
            # real Chrome locale/WebRTC/exit-IP before Claude starts.
            observed = browser_cfg
        else:
            try: observed=browser.measure(*browser_cfg)
            except (ValueError,OSError,subprocess.SubprocessError): observed=None
        def line(label,value):
            state="未知" if not target or not value else ("匹配" if same(value,target) else "不匹配")
            return label+"  "+(" / ".join(value) if value else "未取得读数")+"  ["+state+"]"
        message="\n".join([source+"  "+(" / ".join(target) if target else "未获得可信时区与地区"),
                          line("系统",system),line("浏览器",observed)])
        choices=["continue","进入 Claude"]

        if target and observed and not same(observed,target): choices+=["browser","将本项目的浏览器时区与语言对齐"]
        if not interactive or len(choices)==2 or not os.path.exists("/usr/bin/whiptail"):
            print(message,file=sys.stderr)
            break
        with open("/dev/tty","rb",buffering=0) as inp, open("/dev/tty","wb",buffering=0) as out:
            menu=subprocess.run(["/usr/bin/whiptail","--title","Claude 会话环境","--ok-button","选择","--cancel-button","继续",
                "--menu",message, "17","74","4",*choices],stdin=inp,stdout=out,stderr=subprocess.PIPE,text=True)
        key=menu.stderr.strip()
        if menu.returncode or key not in choices[2::2]:
            break
        try:
            if key=="system":
                locale_dir(root/"locales",target[1])
            elif not same(browser.measure(*target),target):
                raise ValueError("browser readback mismatch")
            root.mkdir(parents=True,mode=0o700,exist_ok=True)
            import fcntl
            with (root/"lock").open("a") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                current=json.loads(cfg.read_text()) if cfg.is_file() else {}
                current[key]=target
                with tempfile.NamedTemporaryFile(mode="w",dir=root,delete=False) as out:
                    json.dump(current,out)
                os.replace(out.name,cfg)
            if key=="system": system=target
            else: browser_cfg=target
        except (OSError,ValueError,subprocess.SubprocessError):
            print("设置未能通过验证，保留原设置。",file=sys.stderr)
            break
    return system,browser_cfg,locale_dir(root/"locales",system[1])
