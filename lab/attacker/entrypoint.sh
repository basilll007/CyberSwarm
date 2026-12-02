#!/bin/sh
# Fail closed: if any step fails the container exits and no sshd is started.
set -eu
python3 /opt/cyberswarm/setup_container.py
/opt/cyberswarm/firewall.sh "${LAB_TARGET_IP}" "${LAB_REFEREE_PORT}"
if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then
  ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
fi
mkdir -p /run/sshd
chmod 0755 /run/sshd
echo "[entrypoint] firewall active, starting sshd"
exec /usr/sbin/sshd -D -e
