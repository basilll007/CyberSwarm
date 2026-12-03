#!/usr/bin/env bash
# CyberSwarm v2 — one-time hardening of the Ubuntu defender VM.
#
# RUN THIS YOURSELF, INSIDE THE VM, WITH SUDO (preferably from the VirtualBox console window).
# CyberSwarm never runs it automatically. It only changes this dedicated lab VM:
#   1. static addresses for the two NICs (no gateway, no DNS)  -> the VM has no route anywhere else
#   2. host firewall (ufw): management NIC accepts SSH only; lab NIC accepts the lab ports only;
#      everything else is REJECTED; the VM may not open new outbound connections at all
#   3. SSH hardening drop-in (no root login, no forwarding; optionally no passwords)
#
#   sudo bash vm_setup.sh --mgmt-if enp0s3 --lab-if enp0s8 --lab-ip 10.56.0.10/24 [--dry-run]
#   sudo bash vm_setup.sh --single-host --mgmt-if enp0s3          (v1 layout: one host-only NIC)
#
# Options:
#   --mgmt-if IF          host-only (management) interface; carries admin SSH from the defender laptop
#   --mgmt-ip CIDR        management address (default: the address currently on --mgmt-if)
#   --lab-if IF           bridged interface on the dedicated lab cable (two-node mode)
#   --lab-ip CIDR         lab-link address, e.g. 10.56.0.10/24 (RFC 1918 only)
#   --referee-port N      referee port (default 9090)
#   --disable-password-ssh  turn off SSH password login (only if a cyberswarm admin key is installed)
#   --single-host         one NIC (v1 layout): lab ports + SSH on --mgmt-if
#   --dry-run             print what would be done, change nothing
set -euo pipefail

MGMT_IF="" MGMT_IP="" LAB_IF="" LAB_IP="" REFEREE_PORT=9090
NO_PASSWORDS=0 SINGLE=0 DRY=0
LAB_PORTS="8080 3030"

die() { echo "vm_setup: ERROR: $*" >&2; exit 1; }
say() { echo "vm_setup: $*"; }
run() { if [ "$DRY" = 1 ]; then echo "  [dry-run] $*"; else "$@"; fi; }

while [ $# -gt 0 ]; do
  case "$1" in
    --mgmt-if) MGMT_IF="${2:-}"; shift 2 ;;
    --mgmt-ip) MGMT_IP="${2:-}"; shift 2 ;;
    --lab-if) LAB_IF="${2:-}"; shift 2 ;;
    --lab-ip) LAB_IP="${2:-}"; shift 2 ;;
    --referee-port) REFEREE_PORT="${2:-}"; shift 2 ;;
    --disable-password-ssh) NO_PASSWORDS=1; shift ;;
    --single-host) SINGLE=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done

valid_if() { [[ "$1" =~ ^[A-Za-z0-9._-]{1,15}$ ]]; }
private_cidr() {  # RFC 1918 host address with prefix /16../30
  [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]] || return 1
  local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} p=${BASH_REMATCH[5]}
  for o in "${BASH_REMATCH[@]:1:4}"; do [ "$o" -le 255 ] || return 1; done
  [ "$p" -ge 16 ] && [ "$p" -le 30 ] || return 1
  [ "$a" = 10 ] || { [ "$a" = 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ]; } || { [ "$a" = 192 ] && [ "$b" = 168 ]; }
}

[ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || die "run with sudo (or use --dry-run)"
grep -qi '^ID=ubuntu' /etc/os-release 2>/dev/null || die "this script is for the Ubuntu defender VM only"
valid_if "$MGMT_IF" || die "--mgmt-if is required"
[ -e "/sys/class/net/$MGMT_IF" ] || [ "$DRY" = 1 ] || die "interface $MGMT_IF does not exist"
[[ "$REFEREE_PORT" =~ ^[0-9]{4,5}$ ]] && [ "$REFEREE_PORT" -ge 1024 ] && [ "$REFEREE_PORT" -le 65535 ] \
  || die "--referee-port must be 1024-65535"
case " 22 $LAB_PORTS 8099 " in *" $REFEREE_PORT "*) die "--referee-port collides with a lab port" ;; esac

CURRENT_MGMT="$(ip -4 -o addr show dev "$MGMT_IF" 2>/dev/null | awk '{print $4}' | head -n1 || true)"
if [ -z "$MGMT_IP" ]; then
  MGMT_IP="$CURRENT_MGMT"
fi
private_cidr "$MGMT_IP" || die "management address '$MGMT_IP' must be an RFC 1918 CIDR (use --mgmt-ip)"

# Lock-out guard: changing the management address drops an SSH session in the middle of the script
# (after netplan, before the firewall and sshd steps). sudo may strip SSH_CONNECTION, so also ask `who -m`.
VIA_SSH=0
if [ -n "${SSH_CONNECTION:-}" ] || who -m 2>/dev/null | grep -q '([0-9A-Fa-f.:]*)'; then VIA_SSH=1; fi
if [ "$VIA_SSH" = 1 ] && [ "$DRY" = 0 ] && [ "${MGMT_IP%/*}" != "${CURRENT_MGMT%/*}" ]; then
  die "you are connected over SSH and the management address would change from ${CURRENT_MGMT:-none} to $MGMT_IP;
  the session would drop half-way. Run this in the VirtualBox console window instead, or keep the current
  address by omitting --mgmt-ip. Nothing was changed."
fi

if [ "$SINGLE" = 1 ]; then
  LAB_IF="$MGMT_IF"
else
  valid_if "$LAB_IF" || die "--lab-if is required in two-node mode"
  [ "$LAB_IF" != "$MGMT_IF" ] || die "--lab-if must differ from --mgmt-if"
  [ -e "/sys/class/net/$LAB_IF" ] || [ "$DRY" = 1 ] || die "interface $LAB_IF does not exist"
  private_cidr "$LAB_IP" || die "--lab-ip must be an RFC 1918 CIDR such as 10.56.0.10/24"
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
say "management: $MGMT_IF $MGMT_IP | lab: $LAB_IF ${LAB_IP:-(same NIC)} | referee port $REFEREE_PORT"

# ------------------------------------------------------------------ 0. prerequisites (before ANY change)
MISSING=""
for tool in netplan ufw sshd systemctl; do
  command -v "$tool" >/dev/null 2>&1 || MISSING="$MISSING $tool"
done
if [ -n "$MISSING" ]; then
  if [ "$DRY" = 1 ]; then
    say "WARNING: missing on this system:$MISSING (dry run continues)"
  else
    die "missing:$MISSING. Nothing was changed. (ufw and openssh-server are part of Ubuntu Server.)"
  fi
fi

# ------------------------------------------------------------------ 1. addresses (no routes, no DNS)
NETPLAN=/etc/netplan/60-cyberswarm.yaml
{
  echo "# CyberSwarm lab VM: static addresses only. No gateway, no DNS: this VM routes nowhere."
  echo "network:"
  echo "  version: 2"
  echo "  renderer: networkd"
  echo "  ethernets:"
  echo "    $MGMT_IF:"
  echo "      dhcp4: false"
  echo "      dhcp6: false"
  echo "      accept-ra: false"
  echo "      addresses: [$MGMT_IP]"
  echo "      optional: true"
  if [ "$SINGLE" = 0 ]; then
    echo "    $LAB_IF:"
    echo "      dhcp4: false"
    echo "      dhcp6: false"
    echo "      accept-ra: false"
    echo "      addresses: [$LAB_IP]"
    echo "      optional: true"
  fi
} > "/tmp/cyberswarm-netplan.$$"
say "netplan configuration:"; sed 's/^/    /' "/tmp/cyberswarm-netplan.$$"
if ls /etc/netplan/*.yaml >/dev/null 2>&1; then
  say "existing netplan files are moved to /etc/netplan/backup-cyberswarm-$STAMP/ (restore by moving them back)"
  run mkdir -p "/etc/netplan/backup-cyberswarm-$STAMP"
  for f in /etc/netplan/*.yaml; do run mv "$f" "/etc/netplan/backup-cyberswarm-$STAMP/"; done
fi
run install -m 600 "/tmp/cyberswarm-netplan.$$" "$NETPLAN"
rm -f "/tmp/cyberswarm-netplan.$$"
if [ -d /etc/cloud/cloud.cfg.d ]; then
  [ "$DRY" = 1 ] && echo "  [dry-run] disable cloud-init network rewriting" || \
    echo "network: {config: disabled}" > /etc/cloud/cloud.cfg.d/99-cyberswarm-no-network.cfg
fi
run netplan generate
run netplan apply

# ------------------------------------------------------------------ 2. firewall
run ufw --force reset
run ufw default reject incoming
run ufw default deny outgoing
run ufw default deny routed
run ufw allow in on "$MGMT_IF" proto tcp to any port 22 comment "cyberswarm admin ssh (management NIC)"
for p in $LAB_PORTS "$REFEREE_PORT"; do
  run ufw allow in on "$LAB_IF" proto tcp to any port "$p" comment "cyberswarm lab port"
done
run ufw --force enable

# ------------------------------------------------------------------ 3. ssh hardening
DROPIN=/etc/ssh/sshd_config.d/10-cyberswarm.conf
{
  echo "# CyberSwarm lab VM hardening (first value wins in sshd, so this file sorts first)"
  echo "PermitRootLogin no"
  echo "X11Forwarding no"
  echo "AllowAgentForwarding no"
  echo "AllowTcpForwarding no"
  echo "PermitTunnel no"
  echo "KbdInteractiveAuthentication no"
} > "/tmp/cyberswarm-sshd.$$"
if [ "$NO_PASSWORDS" = 1 ]; then
  USER_HOME="$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)"
  if grep -q "cyberswarm-vm-admin" "$USER_HOME/.ssh/authorized_keys" 2>/dev/null; then
    echo "PasswordAuthentication no" >> "/tmp/cyberswarm-sshd.$$"
    say "SSH password login will be disabled (the cyberswarm admin key is installed)"
  else
    say "WARNING: no cyberswarm admin key in $USER_HOME/.ssh/authorized_keys; passwords stay enabled"
  fi
fi
run install -m 644 "/tmp/cyberswarm-sshd.$$" "$DROPIN"
rm -f "/tmp/cyberswarm-sshd.$$"
run mkdir -p /run/sshd   # sshd -t needs its privilege-separation dir (absent while ssh is socket-activated)
run sshd -t
run systemctl try-reload-or-restart ssh  # no-op when ssh is socket-activated and idle

# ------------------------------------------------------------------ report
say "done. Current state:"
ip -4 -brief addr || true
echo "route table:"; ip -4 route || true
[ "$DRY" = 1 ] || ufw status verbose || true
echo "Verify from the defender laptop:  uv run python -m cyberswarm defender preflight"
