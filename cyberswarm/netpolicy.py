"""Host-side egress allowlist: an orchestrator only talks to loopback and its configured lab networks.

* attacker laptop: loopback (Ollama, container SSH) + the lab link (referee on the defender VM)
* defender laptop: loopback (Ollama) + the VirtualBox host-only management network (VM SSH)

Hostnames are rejected outright (no DNS lookups are ever performed for lab endpoints), and only
RFC 1918 networks can be allowlisted.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


class EgressViolation(RuntimeError):
    pass


class NetPolicy:
    def __init__(self, *lab_subnets: str):
        nets = [ipaddress.ip_network(s) for s in lab_subnets]
        for n in nets:
            if not any(n.subnet_of(p) for p in RFC1918):
                raise EgressViolation(f"lab network {n} is not an RFC 1918 private network")
        self.allowed = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")] + nets

    def check_host(self, host: str) -> str:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            raise EgressViolation(f"endpoint '{host}' must be an IP literal inside the lab policy")
        if not any(ip.version == net.version and ip in net for net in self.allowed):
            raise EgressViolation(f"endpoint {ip} is outside the lab egress policy {self.allowed}")
        return str(ip)

    def check_url(self, url: str) -> str:
        host = urlparse(url).hostname or ""
        self.check_host(host)
        return url
