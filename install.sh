#!/usr/bin/env bash
set -euo pipefail

# Claude WSL Guard Installer
# Installs the cgroup/netns/bubblewrap/seccomp/DoH/region-sync/13-point-gate guard for Claude Code CLI on WSL2 Ubuntu.

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_BASE="/usr/local/lib/claude-dns-guard"

TARGET_USER="${SUDO_USER:-${USER:-}}"
CLAUDE_REAL_BIN=""
INSTALL_DEPS=0
SKIP_WSL_CONF=0

usage() {
  cat <<'EOF'
Usage: sudo ./install.sh [options]

Options:
  --user <username>       Target WSL Linux username (default: $SUDO_USER)
  --claude-bin <path>     Path to the real Claude Code CLI binary
                          (default: auto-detect ~/.npm-global/bin/claude or existing binary)
  --install-deps          Install missing apt packages (bubblewrap, iptables, whiptail, curl, locales, libseccomp2)
  --skip-wsl-conf         Do not touch /etc/wsl.conf
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user)
      TARGET_USER="${2:?--user requires a value}"
      shift 2
      ;;
    --claude-bin)
      CLAUDE_REAL_BIN="${2:?--claude-bin requires a value}"
      shift 2
      ;;
    --install-deps)
      INSTALL_DEPS=1
      shift
      ;;
    --skip-wsl-conf)
      SKIP_WSL_CONF=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Please run with sudo: sudo $0 $*" >&2
  exit 1
fi

if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
  echo "Unable to determine non-root target WSL user. Specify --user <username>." >&2
  exit 1
fi

if ! id "$TARGET_USER" >/dev/null 2>&1; then
  echo "User '$TARGET_USER' does not exist." >&2
  exit 1
fi

TARGET_UID="$(id -u "$TARGET_USER")"
TARGET_GID="$(id -g "$TARGET_USER")"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
TARGET_SHELL="$(getent passwd "$TARGET_USER" | cut -d: -f7)"
TARGET_SHELL="${TARGET_SHELL:-/bin/bash}"

echo "==> Target user : $TARGET_USER (uid=$TARGET_UID, gid=$TARGET_GID, home=$TARGET_HOME)"

# 1. Optional dependency installation
if [[ "$INSTALL_DEPS" -eq 1 ]]; then
  echo "==> Installing system dependencies via apt..."
  apt-get update -y
  apt-get install -y --no-install-recommends \
    bubblewrap iptables whiptail curl ca-certificates locales libseccomp2 python3 iproute2 util-linux \
    fontconfig fonts-liberation fonts-dejavu-core
fi

# 2. Check core prerequisites
missing=()
for bin in bwrap iptables-legacy ip6tables-legacy unshare python3 node curl whiptail localedef timedatectl ip; do
  command -v "$bin" >/dev/null 2>&1 || missing+=("$bin")
done
if ! python3 -c 'import ctypes; ctypes.CDLL("libseccomp.so.2")' 2>/dev/null; then
  missing+=("libseccomp.so.2 (pkg: libseccomp2)")
fi
if [[ ${#missing[@]} -gt 0 ]]; then
  echo "ERROR: Missing required commands/libraries: ${missing[*]}" >&2
  echo "Install them first (e.g. re-run with --install-deps, and install Node.js >= 18)." >&2
  exit 1
fi

if [[ ! -x /opt/google/chrome/chrome ]]; then
  echo "WARNING: /opt/google/chrome/chrome not found." >&2
  echo "         Guard check #5 (browser timezone/language) & #10 (browser exit IP consistency) require Google Chrome." >&2
  echo "         Install google-chrome-stable on WSL Ubuntu before running 'claude --session-check'." >&2
fi

# 3. Locate the real Claude Code CLI binary
detect_claude_bin() {
  local cand real pkg_dir pkg_bin
  local candidates=()
  pkg_dir="$TARGET_HOME/.npm-global/lib/node_modules/@anthropic-ai/claude-code"
  if [[ -f "$pkg_dir/package.json" ]]; then
    pkg_bin="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d.get("bin") or {}).get("claude",""))' "$pkg_dir/package.json" 2>/dev/null || true)"
    if [[ -n "$pkg_bin" ]]; then
      candidates+=("$pkg_dir/$pkg_bin")
    fi
  fi
  candidates+=(
    "$pkg_dir/bin/claude.exe"
    "$TARGET_HOME/.npm-global/bin/claude"
    "/usr/local/bin/claude"
    "/usr/bin/claude"
  )
  # Also check native installer versions directory if present
  if [[ -d "$TARGET_HOME/.local/share/claude/versions" ]]; then
    local latest_native
    latest_native="$(ls -1t "$TARGET_HOME/.local/share/claude/versions" 2>/dev/null | head -n 1 || true)"
    if [[ -n "$latest_native" ]]; then
      candidates+=("$TARGET_HOME/.local/share/claude/versions/$latest_native")
    fi
  fi
  for cand in "${candidates[@]}"; do
    if [[ -e "$cand" ]]; then
      real="$(readlink -f "$cand" 2>/dev/null || true)"
      if [[ -n "$real" && "$real" != "$INSTALL_BASE/entry" && -x "$real" ]]; then
        printf '%s\n' "$real"
        return 0
      fi
    fi
  done
  return 1
}

if [[ -z "$CLAUDE_REAL_BIN" ]]; then
  if CLAUDE_REAL_BIN="$(detect_claude_bin)"; then
    echo "==> Detected Claude Code CLI: $CLAUDE_REAL_BIN"
  else
    echo "ERROR: Could not find the real Claude Code CLI binary." >&2
    echo "Install Claude Code CLI first (e.g. npm install -g @anthropic-ai/claude-code) or pass --claude-bin <path>." >&2
    exit 1
  fi
else
  CLAUDE_REAL_BIN="$(readlink -f "$CLAUDE_REAL_BIN" 2>/dev/null || echo "$CLAUDE_REAL_BIN")"
  if [[ ! -x "$CLAUDE_REAL_BIN" ]]; then
    echo "ERROR: Specified --claude-bin is not executable: $CLAUDE_REAL_BIN" >&2
    exit 1
  fi
fi

if [[ "$(readlink -f "$CLAUDE_REAL_BIN")" == "$INSTALL_BASE/entry" ]]; then
  echo "ERROR: --claude-bin points to the guard wrapper itself ($INSTALL_BASE/entry)." >&2
  echo "Pass the path to the underlying real Claude binary instead." >&2
  exit 1
fi

# 4. Install guard files to /usr/local/lib/claude-dns-guard
echo "==> Installing guard files to $INSTALL_BASE..."
install -d -m 0755 -o root -g root "$INSTALL_BASE" "$INSTALL_BASE/project"

cp -f \
  "$REPO_DIR/guard/entry" \
  "$REPO_DIR/guard/launch" \
  "$REPO_DIR/guard/rules" \
  "$REPO_DIR/guard/resolver.py" \
  "$REPO_DIR/guard/resolv.conf" \
  "$REPO_DIR/guard/nsswitch.conf" \
  "$REPO_DIR/guard/claude-dns-guard.service" \
  "$REPO_DIR/guard/claude-doh.service" \
  "$REPO_DIR/guard/claudedns.slice" \
  "$INSTALL_BASE/"

cp -f \
  "$REPO_DIR/guard/project/bridge.py" \
  "$REPO_DIR/guard/project/browser.py" \
  "$REPO_DIR/guard/project/chrome-policy.json" \
  "$REPO_DIR/guard/project/claude-browser" \
  "$REPO_DIR/guard/project/distro-region" \
  "$REPO_DIR/guard/project/fonts.conf" \
  "$REPO_DIR/guard/project/gate-client" \
  "$REPO_DIR/guard/project/gate.py" \
  "$REPO_DIR/guard/project/group" \
  "$REPO_DIR/guard/project/hostgate.py" \
  "$REPO_DIR/guard/project/hosts" \
  "$REPO_DIR/guard/project/inner.py" \
  "$REPO_DIR/guard/project/managed.json" \
  "$REPO_DIR/guard/project/measure.py" \
  "$REPO_DIR/guard/project/network" \
  "$REPO_DIR/guard/project/outer.py" \
  "$REPO_DIR/guard/project/panel.py" \
  "$REPO_DIR/guard/project/passwd" \
  "$REPO_DIR/guard/project/routing.py" \
  "$INSTALL_BASE/project/"

# Build pre-warmed Latin-only fontconfig cache for fast, zero-CJK headless Chrome startups
if command -v fc-cache >/dev/null 2>&1 && [[ -f "$INSTALL_BASE/project/fonts.conf" ]]; then
  rm -rf "$INSTALL_BASE/project/fontcache"
  install -d -m 0755 -o root -g root "$INSTALL_BASE/project/fontcache"
  tmp_fc="$(mktemp)"
  sed "s|/opt/guard/fontcache|$INSTALL_BASE/project/fontcache|g" "$INSTALL_BASE/project/fonts.conf" > "$tmp_fc"
  FONTCONFIG_FILE="$tmp_fc" fc-cache -f >/dev/null 2>&1 || true
  rm -f "$tmp_fc"
fi

# Adapt user / UID / GID / HOME / CLAUDE_REAL_BIN if different from default ubuntu(1000) + ~/.npm-global/bin/claude
python3 - "$INSTALL_BASE" "$TARGET_USER" "$TARGET_UID" "$TARGET_GID" "$TARGET_HOME" "$TARGET_SHELL" "$CLAUDE_REAL_BIN" <<'PY'
import sys
from pathlib import Path

base = Path(sys.argv[1])
user, uid, gid, home, shell, claude_bin = sys.argv[2:8]

def patch(rel, replacements):
    p = base / rel
    text = p.read_text()
    for old, new in replacements:
        text = text.replace(old, new)
    p.write_text(text)

if (user, uid, gid, home, claude_bin) != ("ubuntu", "1000", "1000", "/home/ubuntu", "/home/ubuntu/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"):
    patch("entry", [("/home/ubuntu/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", claude_bin)])
    patch("launch", [
        ("user-1000.slice/user@1000.service", f"user-{uid}.slice/user@{uid}.service"),
    ])
    patch("rules", [
        ("user-1000.slice/user@1000.service", f"user-{uid}.slice/user@{uid}.service"),
        ("runuser -u ubuntu -- env XDG_RUNTIME_DIR=/run/user/1000", f"runuser -u {user} -- env XDG_RUNTIME_DIR=/run/user/{uid}"),
    ])
    patch("claude-dns-guard.service", [("user@1000.service", f"user@{uid}.service")])
    patch("project/outer.py", [
        ('_DEFAULT_CLI = "/home/ubuntu/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"', f'_DEFAULT_CLI = {claude_bin!r}'),
        ('"--uid","1000","--gid","1000"', f'"--uid",{uid!r},"--gid",{gid!r}'),
        ('"--bind",str(private_home),"/home/ubuntu"', f'"--bind",str(private_home),{home!r}'),
        ('HOME="/home/ubuntu",USER="ubuntu",LOGNAME="ubuntu",PATH="/opt/claude:/usr/bin:/bin:/home/ubuntu/.local/bin"', f'HOME={home!r},USER={user!r},LOGNAME={user!r},PATH="/opt/claude:/usr/bin:/bin:{home}/.local/bin"'),
    ])
    patch("project/measure.py", [("/run/user/1000/bus", f"/run/user/{uid}/bus")])
    (base / "project/passwd").write_text(
        f"root:x:0:0:root:/root:/bin/sh\n{user}:x:{uid}:{gid}:{user}:{home}:{shell}\n"
    )
    (base / "project/group").write_text(
        f"root:x:0:\n{user}:x:{gid}:\n"
    )
PY

chown -R root:root "$INSTALL_BASE"
find "$INSTALL_BASE" -type d -exec chmod 0755 {} +
find "$INSTALL_BASE" -type f -exec chmod 0644 {} +
chmod 0755 \
  "$INSTALL_BASE/entry" \
  "$INSTALL_BASE/launch" \
  "$INSTALL_BASE/rules" \
  "$INSTALL_BASE/project/claude-browser" \
  "$INSTALL_BASE/project/distro-region" \
  "$INSTALL_BASE/project/gate-client" \
  "$INSTALL_BASE/project/network"
/usr/bin/python3 -I -m py_compile "$INSTALL_BASE/resolver.py" "$INSTALL_BASE/project/"*.py >/dev/null 2>&1 || true

# 5. Install systemd units, profile.d script, and sudoers whitelist
echo "==> Installing systemd units, profile.d locale hook, and sudoers whitelist..."
install -m 0644 -o root -g root "$INSTALL_BASE/claude-doh.service" /etc/systemd/system/claude-doh.service
install -m 0644 -o root -g root "$INSTALL_BASE/claude-dns-guard.service" /etc/systemd/system/claude-dns-guard.service
install -d -m 0755 -o root -g root /etc/systemd/user
install -m 0644 -o root -g root "$INSTALL_BASE/claudedns.slice" /etc/systemd/user/claudedns.slice
install -m 0644 -o root -g root "$REPO_DIR/system/claude-distro-locale.sh" /etc/profile.d/claude-distro-locale.sh

tmp_sudoers="$(mktemp)"
sed "s/__USER__/${TARGET_USER}/g" "$REPO_DIR/system/claude-distro-region.sudoers" > "$tmp_sudoers"
chmod 0440 "$tmp_sudoers"
if visudo -cf "$tmp_sudoers" >/dev/null 2>&1; then
  install -m 0440 -o root -g root "$tmp_sudoers" /etc/sudoers.d/claude-distro-region
else
  rm -f "$tmp_sudoers"
  echo "ERROR: Generated sudoers file failed visudo syntax check." >&2
  exit 1
fi
rm -f "$tmp_sudoers"

# 6. Ensure /etc/wsl.conf enables systemd and disables Windows timezone override
WSL_CONF_CHANGED=0
if [[ "$SKIP_WSL_CONF" -eq 0 ]]; then
  echo "==> Checking /etc/wsl.conf..."
  WSL_CONF_CHANGED="$(python3 - <<'PY'
from pathlib import Path
import configparser

p = Path("/etc/wsl.conf")
cp = configparser.ConfigParser(interpolation=None)
cp.optionxform = str
if p.exists():
    cp.read(p)

changed = False
for section, key, val in (
    ("boot", "systemd", "true"),
    ("time", "useWindowsTimezone", "false"),
):
    if not cp.has_section(section):
        cp.add_section(section)
    if cp.get(section, key, fallback="").strip().lower() != val.lower():
        cp.set(section, key, val)
        changed = True

if changed:
    with p.open("w") as f:
        cp.write(f, space_around_delimiters=False)
    print("1")
else:
    print("0")
PY
)"
fi

# 7. Link ~/.local/bin/claude (and ~/.npm-global/bin/claude shim) -> /usr/local/lib/claude-dns-guard/entry
echo "==> Linking $TARGET_HOME/.local/bin/claude -> $INSTALL_BASE/entry..."
install -d -m 0755 -o "$TARGET_USER" -g "$TARGET_USER" "$TARGET_HOME/.local/bin"
LINK_PATH="$TARGET_HOME/.local/bin/claude"
if [[ -e "$LINK_PATH" && ! -L "$LINK_PATH" ]]; then
  mv "$LINK_PATH" "${LINK_PATH}.pre-guard.bak"
  echo "    Backed up existing regular file to ${LINK_PATH}.pre-guard.bak"
fi
ln -sfn "$INSTALL_BASE/entry" "$LINK_PATH"
chown -h "$TARGET_USER:$TARGET_USER" "$LINK_PATH"

NPM_LINK_PATH="$TARGET_HOME/.npm-global/bin/claude"
if [[ "$CLAUDE_REAL_BIN" == *"@anthropic-ai/claude-code"* && -d "$TARGET_HOME/.npm-global/bin" ]]; then
  echo "==> Locking $NPM_LINK_PATH -> $INSTALL_BASE/entry (eliminates bare bypass in PATH)..."
  ln -sfn "$INSTALL_BASE/entry" "$NPM_LINK_PATH"
  chown -h "$TARGET_USER:$TARGET_USER" "$NPM_LINK_PATH"
fi

# 8. Enable and start systemd services
if [[ -d /run/systemd/system ]]; then
  echo "==> Reloading systemd and starting claude-doh.service & claude-dns-guard.service..."
  systemctl daemon-reload
  systemctl enable claude-doh.service claude-dns-guard.service
  systemctl restart claude-doh.service
  systemctl restart claude-dns-guard.service
else
  echo "WARNING: systemd is not currently PID 1 in this WSL session." >&2
  echo "         Run 'wsl --shutdown' in Windows PowerShell, reopen WSL, then run:" >&2
  echo "         sudo systemctl enable --now claude-doh.service claude-dns-guard.service" >&2
fi

echo ""
echo "============================================================"
echo "Claude WSL Guard installation complete!"
echo "============================================================"
if [[ "$WSL_CONF_CHANGED" == "1" ]]; then
  echo "NOTE: /etc/wsl.conf was updated (systemd=true, useWindowsTimezone=false)."
  echo "      Run 'wsl --shutdown' in Windows PowerShell and reopen WSL to apply."
fi
echo "Ensure '$TARGET_HOME/.local/bin' comes BEFORE '$(dirname "$CLAUDE_REAL_BIN")' in your PATH:"
echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
echo ""
echo "Verify everything with:"
echo "  which claude"
echo "  claude --version"
echo "  claude --session-check"
