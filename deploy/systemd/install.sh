#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
# Install or remove the Kavach systemd units. Run as root on the target host.
#   install.sh install server|agent [path/to/kavach]
#   install.sh uninstall server|agent [--purge]
# Does not create TLS material or tokens: put the token in /etc/kavach/<role>.env yourself.
set -euo pipefail

usage() { echo "usage: $0 install server|agent [binary] | uninstall server|agent [--purge]" >&2; exit 2; }
[ $# -ge 2 ] || usage
action=$1 role=$2
case "$role" in server|agent) ;; *) usage ;; esac
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
unit="kavach-$role.service"

case "$action" in
install)
  bin=${3:-./kavach}
  [ -x "$bin" ] || { echo "binary not found or not executable: $bin" >&2; exit 1; }
  install -m 0755 "$bin" /usr/local/bin/kavach
  install -d -m 0750 /etc/kavach
  if [ "$role" = server ]; then
    getent group kavach >/dev/null || groupadd --system kavach
    id kavach >/dev/null 2>&1 || useradd --system --gid kavach --no-create-home --shell /usr/sbin/nologin kavach
    chown root:kavach /etc/kavach
    install -d -m 0750 -o root -g kavach /etc/kavach/tls
  fi
  if [ ! -e "/etc/kavach/$role.env" ]; then
    install -m 0600 "$here/../env/$role.env.example" "/etc/kavach/$role.env"
    [ "$role" = server ] && chown root:root "/etc/kavach/$role.env"
    echo "created /etc/kavach/$role.env with a placeholder: set KAVACH_TOKEN before starting"
  fi
  install -m 0644 "$here/$unit" "/etc/systemd/system/$unit"
  systemctl daemon-reload
  echo "installed $unit. Review ExecStart (URL, TLS paths), then: systemctl enable --now $unit"
  ;;
uninstall)
  systemctl disable --now "$unit" 2>/dev/null || true
  rm -f "/etc/systemd/system/$unit"
  systemctl daemon-reload
  if [ "${3:-}" = "--purge" ]; then
    rm -f "/etc/kavach/$role.env"
    if [ "$role" = server ]; then rm -rf /var/lib/kavach; else rm -rf /var/lib/kavach-agent; fi
    echo "purged /etc/kavach/$role.env and its state directory (/var/lib/kavach for the server, /var/lib/kavach-agent for the agent) (the binary and /etc/kavach/tls are left)"
  fi
  echo "removed $unit"
  ;;
*) usage ;;
esac
