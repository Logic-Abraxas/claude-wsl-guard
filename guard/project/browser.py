import asyncio
import ipaddress
import json
import os
import re
import subprocess
from functools import partial
from pathlib import Path
from urllib.parse import quote, urlsplit

LOCALE_JS = "<body><script>document.body.textContent=JSON.stringify([Intl.DateTimeFormat().resolvedOptions().timeZone,navigator.language])</script>"
WEBRTC_JS = """<body><script>
(async () => {
  const locale = [Intl.DateTimeFormat().resolvedOptions().timeZone, navigator.language];
  const languages = Array.from(navigator.languages || []);
  let geo_perm = 'unknown';
  try {
    const perm = await navigator.permissions.query({name: 'geolocation'});
    geo_perm = perm.state;
  } catch (e) {
    geo_perm = 'denied';
  }
  let cjk_fonts = [];
  try {
    const ctx = document.createElement('canvas').getContext('2d');
    const measure = (f) => { ctx.font = '48px ' + f; return ctx.measureText('测试中文Abc123').width; };
    const base = measure('sans-serif');
    cjk_fonts = ['Microsoft YaHei', 'Noto Sans CJK SC', 'PingFang SC', 'SimSun', 'AR PL UMing CN']
      .filter((f) => measure(String.fromCharCode(34) + f + String.fromCharCode(34) + ', sans-serif') !== base);
  } catch (e) {}
  const candidates = [];
  let state = 'init';
  let error = '';
  try {
    const pc = new RTCPeerConnection({
      iceServers: [
        {urls: 'stun:stun.l.google.com:19302'},
        {urls: 'stun:stun.cloudflare.com:3478'}
      ]
    });
    pc.createDataChannel('guard-probe');
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, 300);
      pc.onicecandidate = (e) => {
        if (e.candidate && e.candidate.candidate) {
          candidates.push(e.candidate.candidate);
        } else if (!e.candidate) {
          clearTimeout(timer);
          resolve();
        }
      };
      pc.createOffer().then(o => pc.setLocalDescription(o)).catch((err) => {
        error = String(err);
        clearTimeout(timer);
        resolve();
      });
    });
    state = pc.iceGatheringState || 'done';
    pc.close();
  } catch (e) {
    state = 'error';
    error = String(e);
  }
  document.body.textContent = JSON.stringify({locale, languages, geo_perm, cjk_fonts, webrtc: {done: !error, state, error, candidates}});
})();
</script></body>"""

PROBE = "data:text/html," + quote(LOCALE_JS)
WEBRTC_PROBE = "data:text/html," + quote(WEBRTC_JS)
PORT = 18207
_GUARD_DIR = Path(__file__).resolve().parent


def analyze_webrtc(raw):
    cands = raw.get("candidates") if isinstance(raw, dict) else None
    if not isinstance(cands, list):
        raise ValueError("invalid webrtc probe output")
    srflx = []
    non_loopback = []
    for line in cands:
        if not isinstance(line, str):
            continue
        tokens = line.split()
        for idx, tok in enumerate(tokens):
            if tok == "typ" and idx + 1 < len(tokens) and tokens[idx + 1] in ("srflx", "prflx", "relay"):
                srflx.append(line)
            cleaned = tok.strip("[]")
            try:
                ip = ipaddress.ip_address(cleaned)
            except ValueError:
                continue
            if not ip.is_loopback and not ip.is_unspecified:
                non_loopback.append(str(ip))
    return {
        "done": bool(raw.get("done")),
        "state": str(raw.get("state", "")),
        "error": str(raw.get("error", "")),
        "candidates": cands,
        "srflx": srflx,
        "non_loopback": sorted(set(non_loopback)),
    }


def cmd(zone, lang, url, offline=False, virtual_time_ms=None):
    a = ["/usr/bin/bwrap", "--unshare-all"]
    if not offline:
        a.append("--share-net")
    a += [
        "--new-session", "--die-with-parent", "--clearenv", "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
        "--ro-bind", "/opt/google/chrome", "/opt/google/chrome", "--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc",
        "--dir", "/home", "--dir", "/run", "--dir", "/etc", "--chdir", "/tmp",
        "--setenv", "HOME", "/tmp", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "TZ", zone, "--setenv", "LANG", "C.UTF-8",
    ]
    fonts_conf = _GUARD_DIR / "fonts.conf"
    font_cache = _GUARD_DIR / "fontcache"
    latin_dirs = [sub for sub in ("/usr/share/fonts/truetype/liberation", "/usr/share/fonts/truetype/dejavu") if os.path.isdir(sub)]
    if fonts_conf.is_file() and latin_dirs:
        a += ["--tmpfs", "/usr/share/fonts"]
        for sub in latin_dirs:
            a += ["--ro-bind", sub, sub]
        a += ["--dir", "/etc/fonts", "--ro-bind", str(fonts_conf), "/etc/fonts/fonts.conf", "--setenv", "FONTCONFIG_FILE", "/etc/fonts/fonts.conf"]
        if font_cache.is_dir():
            a += ["--dir", "/opt/guard", "--ro-bind", str(font_cache), "/opt/guard/fontcache"]
    else:
        if os.path.exists("/etc/fonts"):
            a += ["--ro-bind", os.path.realpath("/etc/fonts"), "/etc/fonts"]
    policy_file = _GUARD_DIR / "chrome-policy.json"
    if policy_file.is_file():
        a += ["--dir", "/etc/opt/chrome/policies/managed", "--ro-bind", str(policy_file), "/etc/opt/chrome/policies/managed/guard.json"]
    for f in ("ssl/certs/ca-certificates.crt", "hosts", "resolv.conf", "passwd", "group", "ld.so.cache"):
        path = "/etc/" + f
        if os.path.exists(path):
            a += ["--ro-bind", os.path.realpath(path), path]
    chrome_args = [
        "/opt/google/chrome/chrome", "--headless", "--disable-gpu", "--disable-software-rasterizer",
        "--no-first-run", "--no-default-browser-check", "--disable-dev-shm-usage",
        "--disable-background-networking", "--disable-extensions", "--disable-component-update",
        "--disable-sync", "--disable-translate", "--disable-default-apps",
        "--metrics-recording-only", "--mute-audio", "--blink-settings=imagesEnabled=false",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--enforce-webrtc-ip-permission-check",
        "--user-data-dir=/tmp/profile", "--proxy-server=http://127.0.0.1:6960",
        "--proxy-bypass-list=<-loopback>", "--lang=" + lang, "--accept-lang=" + lang,
    ]
    if virtual_time_ms:
        chrome_args.append(f"--virtual-time-budget={int(virtual_time_ms)}")
    chrome_args.extend(["--dump-dom", url])
    return a + ["--"] + chrome_args


def measure(zone, lang):
    result = subprocess.run(cmd(zone, lang, PROBE, True), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=True)
    match = re.search(rb"<body>(\[.*?\])</body>", result.stdout)
    if not match:
        raise ValueError("browser locale unavailable")
    return tuple(json.loads(match[1]))


async def serve(reader, writer, sem):
    proc = None
    try:
        url = (await asyncio.wait_for(reader.readline(), 2)).decode().strip()
        mode = url if url in ("--locale", "--webrtc", "--probe") else "url"
        u = urlsplit(url)
        if sem.locked() or (mode == "url" and (len(url) > 8192 or u.scheme != "https" or not u.hostname or u.username or u.password or u.port not in (None, 443))):
            raise ValueError("HTTPS URL required or browser busy")
        async with sem:
            target_url = PROBE if mode == "--locale" else (WEBRTC_PROBE if mode in ("--webrtc", "--probe") else url)
            vtime = 600 if mode in ("--webrtc", "--probe") else None
            offline = mode == "--locale"
            proc = await asyncio.create_subprocess_exec(
                *cmd(os.environ["SESSION_BROWSER_TZ"], os.environ["SESSION_BROWSER_LANG"], target_url, offline=offline, virtual_time_ms=vtime),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
            )

            async def collect():
                output = bytearray()
                while chunk := await proc.stdout.read(65536):
                    output.extend(chunk)
                    if len(output) > 2 * 1024 * 1024:
                        raise ValueError("page too large")
                if await proc.wait() != 0 or not output:
                    raise ValueError("browser failed")
                return output

            output = await asyncio.wait_for(collect(), 14)
            if mode == "--locale":
                match = re.search(rb"<body>(\[.*?\])</body>", output)
                if not match:
                    raise ValueError("browser readback failed")
                output = match[1] + b"\n"
            elif mode in ("--webrtc", "--probe"):
                match = re.search(rb"<body>(\{.*\})</body>", output, re.S)
                if not match:
                    raise ValueError("browser probe readback failed")
                payload = json.loads(match[1])
                webrtc = analyze_webrtc(payload.get("webrtc"))
                if mode == "--webrtc":
                    output = json.dumps(webrtc).encode() + b"\n"
                else:
                    output = json.dumps({
                        "locale": payload.get("locale"),
                        "languages": payload.get("languages"),
                        "geo_perm": payload.get("geo_perm"),
                        "cjk_fonts": payload.get("cjk_fonts"),
                        "webrtc": webrtc,
                    }).encode() + b"\n"
            writer.write(b"OK\n" + output)
    except (OSError, ValueError, TimeoutError, asyncio.TimeoutError):
        writer.write(b"ERROR: browser unavailable, busy or page out of bounds\n")
    finally:
        if proc and proc.returncode is None:
            proc.kill()
            await proc.wait()
        try:
            await writer.drain()
        except OSError:
            pass
        writer.close()


async def start():
    return await asyncio.start_server(partial(serve, sem=asyncio.Semaphore(2)), "127.0.0.1", PORT)
