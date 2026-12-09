#!/usr/bin/env bash
set -euo pipefail

# Claude WSL Guard Uninstaller
# Cleanly removes systemd services, cgroup firewall rules, wrapper symlink, and guard files.

INSTALL_BASE="/usr/local/lib/claude-dns-guard"
TARGET_USER="${SUDO_USER:-${USER:-}}"

if [[ $# -ge 2 && "$1" == "--user" ]]; then
  TARGET_USER="$2"
fi

if [[ $EUID -ne 0 ]]; then
  echo "Please run with sudo: sudo $0 $*" >&2
  exit 1
fi

if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
  echo "Specify --user <username> when running directly as root." >&2
  exit 1
fi

TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"

echo "==> Stopping and disabling systemd services..."
if [[ -d /run/systemd/system ]]; then
  systemctl disable --now claude-dns-guard.service claude-doh.service 2>/dev/null || true
fi

echo "==> Removing claude-dns-guard iptables/ip6tables rules..."
for tool in iptables-legacy ip6tables-legacy; do
  if command -v "$tool" >/dev/null 2>&1; then
    while read -r rule_spec; do
      [[ -n "$rule_spec" ]] || continue
      # shellcheck disable=SC2086
      "$tool" -w -D ${rule_spec#-A } 2>/dev/null || true
    done < <("$tool" -w -S OUTPUT 2>/dev/null | grep 'claude-dns-guard' || true)
  fi
done

echo "==> Removing installed guard files and system hooks..."
rm -f \
  /etc/systemd/system/claude-dns-guard.service \
  /etc/systemd/system/claude-doh.service \
  /etc/systemd/user/claudedns.slice \
  /etc/profile.d/claude-distro-locale.sh \
  /etc/sudoers.d/claude-distro-region
rm -rf "$INSTALL_BASE" /run/claude-dns-guard

if [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload
fi

LINK_PATH="$TARGET_HOME/.local/bin/claude"
if [[ -L "$LINK_PATH" && "$(readlink "$LINK_PATH")" == "$INSTALL_BASE/entry" ]]; then
  rm -f "$LINK_PATH"
  echo "==> Removed guard wrapper symlink: $LINK_PATH"
fi

echo ""
echo "Claude WSL Guard has been uninstalled."
echo "Note: /etc/wsl.conf, ~/.local/share/claude-project-homes, and ~/.local/state/claude-session-regions were preserved."
