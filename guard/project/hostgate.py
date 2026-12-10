import fcntl, ipaddress,json,os,tempfile
from pathlib import Path
import panel
from routing import destination,tunnel,v2rayn_state
def snapshot():
    data={"system": panel.system_default(), "v2rayn": v2rayn_state(refresh=False)}
    for attempt in range(2):
        try:
            domain="www.cloudflare.com"
            trace=dict(l.split("=",1) for l in tunnel(destination(domain.encode()),domain,"/cdn-cgi/trace").decode().splitlines() if "=" in l)
            ip=str(ipaddress.IPv4Address(trace["ip"]))
            data["trace"]=[ip,trace["loc"]]
            data["exit_geo"]=panel.ip_geo(ip)
            data["target"]=panel.locate(ip,trace["loc"])
            break
        except Exception: continue
    return data

def seed(home):
    # Copy only onboarding and appearance. Never copy project trust, keys or history.
    real=Path.home()
    roots=[real,*sorted((real/".local/share/claude-project-homes").iterdir(),key=lambda p:p.stat().st_mtime,reverse=True)]
    def read(p,root):
        if not p.is_file() or not p.resolve().is_relative_to(root): return {}
        try: return json.loads(p.read_text())
        except (ValueError,OSError):return {}
    def merge(relative,values):
        if not values:return
        p=home/relative
        if p.is_symlink() or not p.resolve().is_relative_to(home):return
        d=read(p,home)
        missing={k:v for k,v in values.items() if k not in d}
        if not missing or (p.exists() and not d and p.read_text().strip()!="{}"):return
        p.parent.mkdir(mode=0o700,exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w",dir=p.parent,delete=False) as f:
            json.dump({**d,**missing},f)
        os.replace(f.name,p)
    picks={};theme=None
    for root in roots:
        if root.is_symlink() or not root.is_dir():continue
        d=read(root/".claude.json",root)
        if d.get("hasCompletedOnboarding") is True and not picks:
            picks={"hasCompletedOnboarding":True}
            if isinstance(d.get("lastOnboardingVersion"),str):picks["lastOnboardingVersion"]=d["lastOnboardingVersion"]
        t=read(root/".claude/settings.json",root).get("theme")
        if not theme and t in ("auto","dark","light","dark-daltonized","light-daltonized","dark-ansi","light-ansi"):theme=t
        if picks and theme:break
    lock=real/".local/state/claude-session-regions/seed.lock"
    lock.parent.mkdir(parents=True,exist_ok=True)
    with lock.open("a") as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        # Reuse the original user decision for precisely the API key already
        # supplied to this CLI. Never approve an unknown or changed credential.
        decisions=read(real/".claude.json",real).get("customApiKeyResponses",{})
        key=os.getenv("ANTHROPIC_API_KEY","")
        if not key:
            key=read(real/".claude/settings.json",real).get("env",{}).get("ANTHROPIC_API_KEY","")
        if isinstance(decisions,dict) and isinstance(key,str) and key:
            for decision in ("rejected","approved"):
                matches=[s for s in decisions.get(decision,[]) if isinstance(s,str) and len(s)>=16 and key.endswith(s)]
                if matches:
                    picks["customApiKeyResponses"]={"approved":[],"rejected":[],decision:matches}
                    break
        merge(".claude.json",picks)
        merge(".claude/settings.json",{"theme":theme} if theme else {})
