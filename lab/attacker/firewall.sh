#!/bin/sh
# CyberSwarm attacker-container egress firewall (applied by root at start-up).
# Default deny in every direction. Allowed:
#   * inbound TCP/22 (SSH from the orchestrator via the published loopback port)
#   * replies on established connections
#   * outbound TCP to the single designated lab target (the defender VM),
#     EXCEPT the referee port (lab infrastructure for the orchestrator, never for the agents)
# Docker's embedded DNS (127.0.0.11) is explicitly rejected so no name
# resolution can leave the container. IPv6 is dropped entirely.
set -eu
TARGET="$1"
REFEREE_PORT="$2"
case "$REFEREE_PORT" in
  ''|*[!0-9]*) echo "[firewall] FATAL: referee port must be numeric" >&2; exit 1 ;;
esac

iptables -F
iptables -X
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT DROP

iptables -A OUTPUT -d 127.0.0.11 -j REJECT
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT
iptables -A OUTPUT -p tcp -d "$TARGET" --dport "$REFEREE_PORT" -j REJECT --reject-with icmp-admin-prohibited
iptables -A OUTPUT -p tcp -d "$TARGET" -m conntrack --ctstate NEW -j ACCEPT
iptables -A OUTPUT -j REJECT --reject-with icmp-admin-prohibited

if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -F || true
  ip6tables -P INPUT DROP || true
  ip6tables -P FORWARD DROP || true
  ip6tables -P OUTPUT DROP || true
  ip6tables -A INPUT -i lo -j ACCEPT || true
  ip6tables -A OUTPUT -o lo -j ACCEPT || true
fi

echo "[firewall] egress restricted to tcp -> ${TARGET} (referee port ${REFEREE_PORT} rejected)"
iptables -S
