import asyncio
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from functools import partial
from pathlib import Path
sys.path.insert(0, "/usr/local/lib/claude-dns-guard/project")
from bridge import bridge
import panel
import hostgate

BASE = Path("/usr/local/lib/claude-dns-guard")
HOME = Path.home()
cwd = Path.cwd().resolve()
_DEFAULT_CLI = "/home/ubuntu/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"


def _resolve_real_cli():
    pkg_dir = HOME / ".npm-global/lib/node_modules/@anthropic-ai/claude-code"
    pkg_json = pkg_dir / "package.json"
    if pkg_json.is_file():
        try:
            bin_rel = (json.loads(pkg_json.read_text()).get("bin") or {}).get("claude")
            if bin_rel:
                cand = (pkg_dir / bin_rel).resolve(strict=True)
                if cand != BASE / "entry":
                    return cand
        except (OSError, ValueError):
            pass
    for raw in (sys.argv[1] if len(sys.argv) > 1 else "", _DEFAULT_CLI, str(HOME / ".npm-global/bin/claude")):
        if not raw:
            continue
        try:
            cand = Path(raw).resolve(strict=True)
            if cand != BASE / "entry":
                return cand
        except OSError:
            continue
    raise SystemExit("找不到真实的 Claude Code 二进制文件。")


def relock_npm_shim():
    """Keep ~/.npm-global/bin/claude pointed at claude-dns-guard/entry (no sudo needed)."""
    npm_bin = HOME / ".npm-global/bin/claude"
    entry_path = BASE / "entry"
    entry = str(entry_path)
    try:
        # Safety: never re-link if installed entry still invokes ~/.npm-global/bin/claude (avoids exec loop).
        if not entry_path.is_file() or "/.npm-global/bin/claude" in entry_path.read_text(errors="ignore"):
            return
        if npm_bin.is_symlink() and os.readlink(npm_bin) != entry:
            target = str(npm_bin.resolve(strict=False))
            if "@anthropic-ai/claude-code" in target:
                tmp = npm_bin.with_name(".claude.guard-link.tmp")
                try:
                    tmp.unlink()
                except FileNotFoundError:
                    pass
                tmp.symlink_to(entry)
                os.replace(tmp, npm_bin)
    except OSError:
        pass


def handle_self_update():
    from routing import active_proxy, v2rayn_state
    st = v2rayn_state(refresh=True)
    if not st.get("ok"):
        print(f"已阻断升级：v2rayN 策略未通过（{st.get('reason') or '未知'}）。", file=sys.stderr)
        return 2
    host, port = active_proxy(refresh=True)
    proxy_url = f"http://{host}:{port}"
    npm_bin = shutil.which("npm") or "/usr/bin/npm"
    env = dict(os.environ)
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        env[k] = proxy_url
    env.pop("all_proxy", None)
    env.pop("ALL_PROXY", None)
    print(f"正在通过守卫代理 ({proxy_url}) 升级 @anthropic-ai/claude-code ...", file=sys.stderr)
    try:
        res = subprocess.run([npm_bin, "install", "-g", "@anthropic-ai/claude-code@latest"], env=env)
    finally:
        relock_npm_shim()
    if res.returncode != 0:
        return res.returncode
    ver = ""
    pkg_json = HOME / ".npm-global/lib/node_modules/@anthropic-ai/claude-code/package.json"
    if pkg_json.is_file():
        try:
            ver = json.loads(pkg_json.read_text()).get("version", "")
        except (OSError, ValueError):
            pass
    print(f"升级完成{(' (v' + ver + ')') if ver else ''}，已自动重新锁定 ~/.npm-global/bin/claude -> {BASE / 'entry'}。", file=sys.stderr)
    return 0


cli = _resolve_real_cli()
state = HOME / ".local/share/claude-project-homes"
info = sys.argv[2:] in (["--version"], ["-v"], ["--help"], ["-h"])
def validate_project():
    allowed = False
    if cwd == HOME or cwd in (Path('/srv'), Path('/var/www')):
        allowed = True
    elif cwd.is_relative_to('/srv') or cwd.is_relative_to('/var/www'):
        allowed = True
    elif cwd.is_relative_to(HOME):
        allowed = not cwd.relative_to(HOME).parts[0].startswith(".")
    elif cwd.is_relative_to("/tmp") and cwd != Path("/tmp"):
        allowed = True
    elif re.fullmatch("/mnt/[a-z]", str(Path(*cwd.parts[:3]))) and len(cwd.parts) >= 4:
        parts = [p.casefold() for p in cwd.parts[3:]]
        blocked = {"windows","program files","program files (x86)","programdata","system volume information","recovery","$recycle.bin","appdata","wsl","windowsapps"}
        allowed = not any(p in blocked or p.startswith(".") for p in parts)
        if parts[0] == "users" and len(parts) < 3:
            allowed = False
    if not allowed:
        raise SystemExit("请先 cd 到具体项目目录，再运行 claude。")
    # Bind mounts include existing nested mounts. Reject them before attaching.
    if cwd == HOME:
        return  # The real home is never mounted wholesale.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        p = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), line.split()[4]))
        if p != cwd and p.is_relative_to(cwd):
            raise SystemExit("项目包含子挂载，请选择范围更小的目录。")

def share_wsl_data(opt):
    # Keep the per-project home for CLI history and settings. Overlay normal
    # WSL data at its real path so ~/Documents and pasted paths both work.
    mounts = set()
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mounts.add(Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1],8)), line.split()[4])))
    paths = [p for p in HOME.iterdir() if not p.name.startswith(".")]
    paths.extend((Path("/srv"), Path("/var/www")))
    for p in paths:
        if p.is_symlink() or not (p.is_dir() or p.is_file()) or not os.access(p, os.R_OK):
            continue
        if p in mounts:
            continue
        opt.extend(["--ro-bind", str(p), str(p)])
        # A user data folder can contain a mounted Windows drive or another
        # external filesystem. Hide these submounts in the read-only view.
        nested = sorted((m for m in mounts if p in m.parents),key=lambda m:len(m.parts))
        hidden=[]
        for m in nested:
            if any(parent in m.parents for parent in hidden):
                continue
            if m.is_dir(): opt.extend(["--tmpfs", str(m)])
            else: opt.extend(["--ro-bind", "/dev/null", str(m)])
            hidden.append(m)

def args(sock, private_home, cmd, region):
    opt = ["--unshare-all","--share-net","--uid","1000","--gid","1000","--cap-drop","ALL",
           "--new-session","--die-with-parent","--proc","/proc","--dev","/dev",
           "--tmpfs","/tmp","--dir","/run","--dir","/etc","--dir","/home",
           "--bind",str(private_home),"/home/ubuntu"]
    for p in ("bin","sbin","lib","lib32","lib64","libx32","libexec","include","share"):
        path = "/usr/"+p
        if os.path.isdir(path):
            opt.extend(["--ro-bind",path,path])
        if os.path.islink("/"+p):
            opt.extend(["--symlink","usr/"+p,"/"+p])
    for p in ("ssl/certs/ca-certificates.crt","localtime","os-release","ld.so.cache"):
        if Path("/etc",p).is_file():
            opt.extend(["--ro-bind",os.path.realpath("/etc/"+p),"/etc/"+p])
    for p in ("hosts","passwd","group"):
        opt.extend(["--ro-bind",str(BASE/"project"/p),"/etc/"+p])
    for p in ("resolv.conf","nsswitch.conf"):
        opt.extend(["--ro-bind",str(BASE/p),"/etc/"+p])
    for p in ("bridge.py","inner.py","browser.py","gate.py","gate-client","measure.py"):
        opt.extend(["--ro-bind",str(BASE/"project"/p),"/opt/guard/"+p])
    for p in ("fonts.conf","fontcache","chrome-policy.json"):
        if (BASE/"project"/p).exists():
            opt.extend(["--ro-bind",str(BASE/"project"/p),"/opt/guard/"+p])
    opt.extend(["--ro-bind",str(BASE/"resolver.py"),"/opt/guard/resolver.py",
                "--ro-bind",str(cli),"/opt/claude/claude","--ro-bind",sock,"/run/claude-bridge"])
    if Path("/opt/google/chrome/chrome").is_file():
        opt.extend(["--ro-bind","/opt/google/chrome","/opt/google/chrome","--ro-bind",str(BASE/"project/claude-browser"),"/opt/claude/claude-browser"])
    opt.extend(["--ro-bind",str(BASE/"project/managed.json"),"/etc/claude-code/managed-settings.json"])
    if info:
        opt.extend(["--dir","/workspace"])
    else:
        share_wsl_data(opt)
        if cwd == HOME:
            opt.extend(["--symlink",str(cwd),"/workspace"])
        else:
            # Keep /workspace as an alias for paths recorded in older sessions.
            opt.extend(["--bind",str(cwd),str(cwd),"--bind",str(cwd),"/workspace"])
    env = dict(HOME="/home/ubuntu",USER="ubuntu",LOGNAME="ubuntu",PATH="/opt/claude:/usr/bin:/bin:/home/ubuntu/.local/bin",
               TMPDIR="/tmp",SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt",
               DISABLE_AUTOUPDATER="1",
               LANG=os.environ.get("LANG","C.UTF-8"),TERM=os.environ.get("TERM","xterm-256color"))
    if region:
        system,browser_cfg,locales=region
        env.update(TZ=system[0],LANG=system[1].replace("-","_")+".UTF-8",
                   SESSION_BROWSER_TZ=browser_cfg[0],SESSION_BROWSER_LANG=browser_cfg[1])
        if system[1]=="POSIX": env["LANG"]="C.UTF-8"
        env["LC_ALL"]=env["LANG"]
        opt.extend(["--ro-bind",str(Path("/usr/share/zoneinfo")/system[0]),"/etc/localtime"])
        if locales:
            opt.extend(["--ro-bind",str(locales),"/opt/session-locales"])
            env["LOCPATH"]="/opt/session-locales"
    settings = HOME/".claude/settings.json"
    local = json.loads(settings.read_text()).get("env",{}) if settings.is_file() else {}
    for k,v in {**local, **os.environ}.items():
        if isinstance(v,str) and (k.startswith("ANTHROPIC_") or k in {"API_TIMEOUT_MS","DISABLE_TELEMETRY","DISABLE_ERROR_REPORTING","DISABLE_AUTOUPDATER","CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC","CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR","COLORTERM"}):
            env[k]=v
    for k in ("https_proxy","http_proxy","HTTPS_PROXY","HTTP_PROXY"):
        env[k]="http://127.0.0.1:6960"
    return env, ["/usr/bin/unshare","--map-root-user","--net","--",str(BASE/"project/network"),*opt,
            "--chdir","/workspace" if info else str(cwd),"--","/usr/bin/python3","-I","/opt/guard/inner.py",*cmd]

async def main():
    relock_npm_shim()
    command=sys.argv[1:]
    if "--bare" in command[1:]:
        raise SystemExit("此入口要求每条消息执行安全钩子，不支持 --bare。")
    is_cli_cmd = (
        command[0] in ("/opt/claude/claude", str(cli))
        or command[0].endswith(("/bin/claude", "/bin/claude.exe"))
        or (Path(command[0]).exists() and Path(command[0]).resolve() == cli)
    )
    if is_cli_cmd and command[1:2] == ["update"]:
        return handle_self_update()
    if not info:
        validate_project()
    if is_cli_cmd:
        command[0]="/opt/claude/claude"
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="claude-session-") as temp:
        private_home=Path(temp)/"home" if info else state/hashlib.sha256(os.fsencode(cwd)).hexdigest()
        private_home.mkdir(mode=0o700, parents=True,exist_ok=True)
        if private_home.resolve() != private_home:
            raise SystemExit("Unsafe session home path")
        if not info:
            hostgate.seed(private_home)
            # Keep sandbox ~/.local/bin/claude -> ~/.local/share/claude/versions/current -> /opt/claude/claude (0 bytes)
            # so Claude's native-install diagnostics report "No installation issues found." without 500MB duplicate downloads.
            sb_bin = private_home / ".local/bin"
            sb_ver = private_home / ".local/share/claude/versions"
            sb_bin.mkdir(mode=0o700, parents=True, exist_ok=True)
            sb_ver.mkdir(mode=0o700, parents=True, exist_ok=True)
            sb_cur = sb_ver / "current"
            if not sb_cur.is_symlink() or os.readlink(sb_cur) != "/opt/claude/claude":
                if sb_cur.exists() or sb_cur.is_symlink():
                    sb_cur.unlink()
                sb_cur.symlink_to("/opt/claude/claude")
            sb_claude = sb_bin / "claude"
            target_link = str(HOME / ".local/share/claude/versions/current")
            if not sb_claude.is_symlink() or os.readlink(sb_claude) != target_link:
                if sb_claude.exists() or sb_claude.is_symlink():
                    sb_claude.unlink()
                sb_claude.symlink_to(target_link)
        sock=temp+"/bridge"
        server=await asyncio.start_unix_server(partial(bridge,host_side=True,snapshot=hostgate.snapshot),sock)
        async with server:
            region=None
            if not info:
                is_cli=command[0]=="/opt/claude/claude"
                prefs=HOME/".claude/settings.json"
                api=os.environ.get("ANTHROPIC_BASE_URL") or (json.loads(prefs.read_text()).get("env",{}).get("ANTHROPIC_BASE_URL") if prefs.is_file() else "") or "https://api.anthropic.com"
                normal=not command[1:] or command[1] not in ("auth","mcp","doctor","plugin","install","update")
                interactive=is_cli and normal and sys.stdin.isatty() and sys.stderr.isatty() and os.getenv("TERM","dumb")!="dumb" and not any(x in command for x in ("-p","--print","--output-format","--input-format"))
                if is_cli:
                    region=await asyncio.to_thread(panel.show,cwd,api,interactive)
                    if command[1:]==["--session-check"]: command=["/opt/guard/gate-client","report"]
                else:
                    default=panel.system_default()
                    root=HOME/".local/state/claude-session-regions"/private_home.name
                    pref=root/"preferences.json"
                    selected=json.loads(pref.read_text()) if pref.is_file() else {}
                    system=panel.valid(default)
                    bc=panel.valid(selected.get("browser",(default[0],"en-US" if default[1] in ("C","POSIX") else default[1])))
                    region=(system,bc,panel.locale_dir(root/"locales",system[1]))
            environment, argv=args(sock,private_home,command,region)
            proc=await asyncio.create_subprocess_exec(*argv, env=environment)
            return await proc.wait()
if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
