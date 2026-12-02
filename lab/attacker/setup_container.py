#!/usr/bin/env python3
"""Root-only container initialisation (runs from the entrypoint before sshd).

Validates the environment, writes the root-owned gate configuration and the
agent's authorized_keys entry (restricted + forced command). Fails closed:
the target must be a host address inside an RFC 1918 lab subnet.
"""
import ipaddress
import json
import os
import re
import sys

NAME_RE = re.compile(r"^attacker[0-9]{1,2}$")
KEY_RE = re.compile(r"^ssh-ed25519 [A-Za-z0-9+/=]{60,100}( [A-Za-z0-9@._-]{1,64})?$")
GATE_CMD = "/usr/bin/python3 /opt/cyberswarm/gate.py"
RFC1918 = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
RESERVED_PORTS = (22, 3030, 8080, 8099)


def fail(msg):
    print("[setup] FATAL: " + msg, file=sys.stderr)
    sys.exit(1)


def main():
    name = os.environ.get("AGENT_NAME", "")
    target = os.environ.get("LAB_TARGET_IP", "")
    subnet = os.environ.get("LAB_ALLOWED_SUBNET", "")
    referee = os.environ.get("LAB_REFEREE_PORT", "")
    pubkey = os.environ.get("AGENT_PUBKEY", "").strip()

    if not NAME_RE.fullmatch(name):
        fail("AGENT_NAME invalid")
    try:
        target_ip = ipaddress.IPv4Address(target)
        allowed = ipaddress.IPv4Network(subnet)
    except ValueError:
        fail("LAB_TARGET_IP / LAB_ALLOWED_SUBNET invalid")
    if not any(allowed.subnet_of(n) for n in RFC1918) or allowed.prefixlen < 16:
        fail("lab subnet %s is not an RFC 1918 private network (/16 or longer)" % allowed)
    if target_ip not in allowed or target_ip in (allowed.network_address, allowed.broadcast_address):
        fail("target %s is outside the authorised lab subnet %s" % (target_ip, allowed))
    if not referee.isdigit() or not 1024 <= int(referee) <= 65535 or int(referee) in RESERVED_PORTS:
        fail("LAB_REFEREE_PORT invalid")
    if not KEY_RE.fullmatch(pubkey):
        fail("AGENT_PUBKEY must be a single ssh-ed25519 public key")

    os.makedirs("/etc/cyberswarm", exist_ok=True)
    with open("/etc/cyberswarm/gate.json", "w", encoding="utf-8") as fh:
        json.dump({"agent": name, "target": str(target_ip), "subnet": str(allowed)}, fh)
    os.chmod("/etc/cyberswarm/gate.json", 0o644)

    os.makedirs("/etc/ssh/authorized_keys", exist_ok=True)
    line = 'restrict,command="%s" %s\n' % (GATE_CMD, pubkey)
    with open("/etc/ssh/authorized_keys/agent", "w", encoding="utf-8") as fh:
        fh.write(line)
    os.chmod("/etc/ssh/authorized_keys/agent", 0o644)
    print("[setup] agent=%s target=%s gate configured" % (name, target_ip))


if __name__ == "__main__":
    main()
