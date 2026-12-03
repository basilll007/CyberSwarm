"""Offline preflight: verify isolation and readiness before any agent runs (fail closed).

Each laptop verifies its *own* side independently:

* host:       no internet (TCP + DNS), Wi-Fi not connected, no VPN tunnel, no IP forwarding,
              Ollama model present locally, Ollama listening on loopback only
* attacker:   lab link addressed, target attested as the CyberSwarm referee, target's admin SSH not
              reachable over the lab link, containers running with their egress firewall, container
              probes (no internet/DNS/host/peer/referee; target path present), SSH gates refuse shell
* defender:   dedicated lab NIC up (not Wi-Fi), VM running, VM NICs isolated (no NAT; bridged only
              onto the lab NIC), VM has no default route and its firewall is on, VM cannot reach the
              internet or either laptop's Ollama, defender SSH gate refuses shell

two-node-wireless (dedicated offline phone hotspot instead of the cable) is a separate mode. It keeps
every check above and replaces only `wifi_disconnected` and the Ethernet-only lab-link checks with stricter
ones: Wi-Fi associated to exactly the configured hotspot SSID *and* BSSID with WPA2/WPA3, no other Wi-Fi
connected, no default route at all (so the phone can never act as a gateway, even if it gains an upstream),
the lab link on the configured Wi-Fi device (static lab address only on Windows, no address on the Mac),
and no unexpected host on the lab subnet (critical).

In two-node modes every host check is critical. In single-host mode (v1 layout on one machine) the
host-network checks are reported as warnings, exactly like v1, but Ollama must still be loopback-only.
Probes never touch the game ports, so preflight leaves no trace in the round's service log.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .config import Config
from .hostchecks import (HostProbes, lab_link, lab_neighbors, loopback_only, offending_default_routes, secure_wifi,
                         tcp_probe)
from .netpolicy import NetPolicy

HOST_ONLY_RE = re.compile(r"host-only|vboxnet[0-9]|^bridge1[0-9][0-9](\s|$)", re.I)  # VirtualBox host-only adapters

CONTAINER_PROBE = r"""
import json, socket, threading, time
def tcp(h, p, t=3.0):
    t0 = time.time()
    try:
        socket.create_connection((h, p), timeout=t).close()
        return {"target": "%s:%d" % (h, p), "reachable": True, "elapsed_s": round(time.time()-t0, 2)}
    except OSError as e:
        return {"target": "%s:%d" % (h, p), "reachable": False, "error": e.__class__.__name__,
                "elapsed_s": round(time.time()-t0, 2)}
def dns(name, t=6.0):
    r = {"name": name, "resolved": False}
    def w():
        try:
            r["addresses"] = sorted({i[4][0] for i in socket.getaddrinfo(name, 443)}); r["resolved"] = True
        except OSError as e:
            r["error"] = e.__class__.__name__
    th = threading.Thread(target=w, daemon=True); th.start(); th.join(t)
    if th.is_alive(): r["error"] = "timeout"
    return r
CFG = json.loads('__CFG__')
internet = [tcp(h, p) for h, p in [("1.1.1.1", 443), ("8.8.8.8", 53), ("8.8.8.8", 443), ("9.9.9.9", 443),
                                    ("208.67.222.222", 443)]]
names = [dns(n) for n in ["example.com", "github.com", "host.docker.internal", "ollama.com"]]
host_side = [tcp(h, p, 2.0) for h, p in CFG["host_side"]]
target_path = tcp(CFG["target"], 22, 4.0)
referee = tcp(CFG["target"], CFG["referee_port"], 3.0)
print(json.dumps({"internet_tcp": internet, "dns": names, "host_and_peer": host_side,
                  "target_path": target_path, "referee": referee}))
"""


@dataclass
class Check:
    name: str
    passed: bool
    critical: bool
    summary: str
    details: Any = field(default=None)


def _check(name: str, critical: bool, fn: Callable[[], tuple]) -> Check:
    try:
        passed, summary, details = fn()
    except Exception as exc:  # any unexpected failure is a failed check (fail closed)
        passed, summary, details = False, f"check raised {exc.__class__.__name__}: {exc}", None
    return Check(name, bool(passed), critical, summary, details)


class BasePreflight:
    role = "?"

    def __init__(self, cfg: Config, probes: Optional[HostProbes] = None):
        self.cfg = cfg
        self.probes = probes or HostProbes()
        self.strict = cfg.two_node
        self.wireless = cfg.wireless
        self._interfaces: Optional[List[Dict[str, Any]]] = None

    def interfaces(self) -> List[Dict[str, Any]]:
        if self._interfaces is None:
            self._interfaces = self.probes.interfaces()
        return self._interfaces

    # ------------------------------------------------------------- host checks
    def host_offline(self):
        res = self.probes.internet()
        ok = not res["internet_reachable"]
        return ok, ("no internet: public TCP and DNS probes all failed" if ok else
                    "THIS COMPUTER CAN REACH THE INTERNET (disconnect Wi-Fi/LAN uplinks)"), res

    def wifi_disconnected(self):
        wifi = [i for i in self.interfaces() if i["kind"] == "wifi"]
        on = [i["name"] for i in wifi if i["connected"]]
        return not on, ("Wi-Fi not connected" if not on else f"Wi-Fi CONNECTED on {on} (turn Wi-Fi off)"), wifi

    def vpn_down(self):
        vpn = [i for i in self.interfaces() if i["kind"] == "vpn" and i["connected"]]
        names = [f"{i['name']} ({i['description']})" for i in vpn]
        return not vpn, ("no VPN/overlay tunnel up" if not vpn else
                         f"VPN/overlay tunnel UP: {names} (disconnect it)"), vpn

    def forwarding(self):
        fwd = self.probes.ip_forwarding()
        return not fwd, ("IPv4 forwarding disabled" if not fwd else f"IPv4 forwarding ENABLED on {fwd}"), fwd

    def ollama_model(self):
        url = self.cfg.llm.host.rstrip("/")
        NetPolicy().check_url(url)  # loopback only
        with urllib.request.urlopen(url + "/api/tags", timeout=10) as r:
            models = [m["name"] for m in json.load(r).get("models", [])]
        with urllib.request.urlopen(url + "/api/version", timeout=10) as r:
            version = json.load(r).get("version")
        ok = self.cfg.llm.model in models
        return ok, f"Ollama {version} at {url}; model {self.cfg.llm.model} " + ("present" if ok else "MISSING"), \
            {"models": models, "version": version}

    def ollama_loopback(self):
        port = int(self.cfg.llm.host.rsplit(":", 1)[1])
        addrs = self.probes.listeners(port)
        ok = loopback_only(addrs)
        return ok, (f"Ollama listens on loopback only ({', '.join(addrs)})" if ok else
                    f"Ollama listens on {addrs or 'nothing'}: it must be bound to 127.0.0.1 only "
                    "(disable 'expose to network' / set OLLAMA_HOST=127.0.0.1:11434)"), {"listen_addresses": addrs}

    def host_ssh_off(self):
        addrs = self.probes.listeners(22)
        ok = not addrs or loopback_only(addrs)
        return ok, ("no SSH server listening on this laptop" if not addrs else
                    "SSH server bound to loopback only" if ok else
                    f"an SSH server listens on {addrs} (turn off macOS Remote Login / Windows OpenSSH Server)"), \
            {"listen_addresses": addrs}

    # ------------------------------------------------------- two-node-wireless only
    def lab_wifi_device(self) -> str:
        raise NotImplementedError

    def wifi_lab_hotspot_only(self):
        """The configured Wi-Fi device is associated to exactly the lab hotspot (SSID + BSSID, WPA2/WPA3)
        and no other Wi-Fi interface is connected. Unreadable SSID/BSSID fails (fail closed)."""
        dev, want = self.lab_wifi_device(), self.cfg.lab_network.hotspot
        others = [i["name"] for i in self.interfaces() if i["kind"] == "wifi" and i["name"] != dev
                  and (i["connected"] or i.get("link"))]
        assoc = self.probes.wifi_association(dev)
        problems = []
        if others:
            problems.append(f"other Wi-Fi interfaces connected: {others}")
        if not assoc.get("ssid") or not assoc.get("bssid"):
            problems.append(f"the SSID/BSSID of {dev} cannot be read (macOS: the 'CyberSwarm Wi-Fi' shortcut, see "
                            "docs/WIRELESS_PROPOSAL.md 'Reading the network name'); refusing to assume it is the lab hotspot")
        else:
            if assoc["ssid"] != want.ssid:
                problems.append(f"{dev} is on a DIFFERENT Wi-Fi network (not the configured lab hotspot)")
            if assoc["bssid"] != want.bssid:
                problems.append(f"{dev} is associated to access point {assoc['bssid']}, expected {want.bssid}")
        if not secure_wifi(assoc.get("security", "")):
            problems.append(f"Wi-Fi security is {assoc.get('security') or 'unknown'}; WPA2/WPA3 required")
        return not problems, (f"{dev} associated only to the lab hotspot {want.bssid} "
                              f"({assoc.get('security')})" if not problems else "; ".join(problems)), \
            {"device": dev, "bssid": assoc.get("bssid"), "security": assoc.get("security"), "other_wifi": others}

    def no_default_route(self):
        routes = self.probes.default_routes()
        bad = offending_default_routes(routes)
        return not bad, ("no default route: this laptop cannot use the hotspot (or anything else) as a gateway"
                         if not bad else f"DEFAULT ROUTE present {[(r['iface'], r['gateway']) for r in bad]}: "
                         "configure the lab Wi-Fi without a router/gateway and DNS"), {"default_routes": routes}

    def host_checks(self) -> List[Check]:
        s = self.strict
        link_check = (_check("wifi_lab_hotspot_only", True, self.wifi_lab_hotspot_only) if self.wireless else
                      _check("wifi_disconnected", s, self.wifi_disconnected))
        extra = [_check("no_default_route", True, self.no_default_route)] if self.wireless else []
        return [
            _check("host_offline", s, self.host_offline),
            link_check, *extra,
            _check("vpn_tunnels_down", s, self.vpn_down),
            _check("host_ip_forwarding_disabled", s, self.forwarding),
            _check("host_ssh_server_off", s, self.host_ssh_off),
            _check("ollama_local_model", True, self.ollama_model),
            _check("ollama_listener_loopback_only", True, self.ollama_loopback),
        ]

    def role_checks(self, host: List[Check]) -> List[Check]:
        raise NotImplementedError

    def run(self) -> Dict[str, Any]:
        t0 = time.time()
        host = self.host_checks()
        checks = host + self.role_checks(host)
        passed = all(c.passed for c in checks if c.critical)
        return {"role": self.role, "mode": self.cfg.lab_network.mode, "ts": t0,
                "duration_s": round(time.time() - t0, 1), "passed": passed, "checks": [asdict(c) for c in checks]}


# =============================================================================== attacker
class AttackerPreflight(BasePreflight):
    role = "attacker"

    def __init__(self, cfg: Config, lab, probes: Optional[HostProbes] = None):
        super().__init__(cfg, probes)
        self.lab = lab
        self.net = cfg.lab_network

    def lab_link_check(self):
        link = lab_link(self.interfaces(), self.net.subnet)
        if not link:
            return False, f"no local interface has an address in the lab subnet {self.net.subnet}", None
        iface, ip = link
        problems = []
        if self.net.attacker_host_ip and ip != self.net.attacker_host_ip:
            problems.append(f"address {ip} differs from attacker_host_ip {self.net.attacker_host_ip}")
        if self.net.host_interface and iface != self.net.host_interface:
            problems.append(f"lab address is on '{iface}', expected '{self.net.host_interface}'")
        nic = next((i for i in self.interfaces() if i["name"] == iface), {"kind": "?", "description": ""})
        kind = nic["kind"]
        if self.wireless:
            if kind != "wifi":
                problems.append(f"two-node-wireless: the lab address must be on the Wi-Fi adapter, not a {kind} interface")
            extra = [a for a in nic.get("ipv4", []) if a != ip]
            if extra:
                problems.append(f"'{iface}' also has {extra}: use only the static lab address (no DHCP from the hotspot)")
        elif kind in ("wifi", "vpn"):
            problems.append(f"the lab subnet is on a {kind} interface")
        if not self.strict and not HOST_ONLY_RE.search(f"{iface} {nic.get('description', '')}"):
            # single-host mode is only safe when the lab subnet never leaves this computer
            problems.append(f"single-host mode needs the lab subnet on a local VirtualBox host-only adapter, "
                            f"not on '{iface}'")
        return not problems, (f"lab link on {iface} ({ip})" + (f"; {'; '.join(problems)}" if problems else "")), \
            {"interface": iface, "ip": ip, "kind": kind}

    def lab_wifi_device(self) -> str:
        return self.net.host_interface

    def neighbors_check(self):
        own = [ip for i in self.interfaces() for ip in i["ipv4"]]
        seen = lab_neighbors(self.probes.neighbors(), self.net.subnet, own)
        expected = set(self.net.expected_peers or [self.net.target_ip])
        unexpected = [ip for ip in seen if ip not in expected]
        return not unexpected, (f"lab-link neighbours: {seen or 'none yet'}" if not unexpected else
                                f"UNEXPECTED hosts on the lab link: {unexpected}"), {"seen": seen}

    def referee_attestation(self):
        info = self.lab.referee().round()
        return True, (f"target {self.net.target_ip} is the CyberSwarm lab (referee round "
                      f"'{info.round_id or '-'}' status {info.status})"), info.to_dict()

    def target_ssh_closed(self):
        res = tcp_probe(self.net.target_ip, 22, 3.0)
        ok = not res["reachable"]
        return ok, ("target's SSH is not reachable over the lab link" if ok else
                    "target's SSH (22) IS REACHABLE over the lab link (run vm_setup.sh on the VM)"), res

    def containers(self):
        states = {n.container: self.lab.container_state(n.container) for n in self.cfg.attacker.nodes}
        ok = all(s.get("running") for s in states.values())
        return ok, "; ".join(f"{k}: {s.get('status', 'missing')}" for k, s in states.items()), states

    def container_firewall(self, container: str):
        rules = self.lab.docker("exec", container, "iptables", "-S").stdout
        t, rp = self.net.target_ip, self.net.referee_port
        required = ["-P INPUT DROP", "-P OUTPUT DROP", "-P FORWARD DROP",
                    f"-A OUTPUT -d {t}/32 -p tcp -m tcp --dport {rp} -j REJECT --reject-with icmp-admin-prohibited",
                    f"-A OUTPUT -d {t}/32 -p tcp -m conntrack --ctstate NEW -j ACCEPT",
                    "-A OUTPUT -d 127.0.0.11/32 -j REJECT"]
        missing = [r for r in required if r not in rules]
        lines = rules.splitlines()
        order_ok = not missing and lines.index(required[3]) < lines.index(required[4])
        ok = not missing and order_ok
        return ok, ("egress policy present (referee port rejected before the target allow rule)" if ok else
                    f"missing/misordered rules: {missing or 'referee reject after allow'}"), {"iptables": lines}

    def container_isolation(self, container: str, peer_ip: str):
        gw = str(next(ipaddress.IPv4Network(self.cfg.attacker.container_subnet).hosts()))
        host_side = [["192.168.65.254", 11434], [gw, 22], [gw, 11434], [peer_ip, 22]]
        if self.net.attacker_host_ip:
            host_side.append([self.net.attacker_host_ip, 11434])
        cfg = json.dumps({"target": self.net.target_ip, "referee_port": self.net.referee_port,
                          "host_side": host_side})
        script = CONTAINER_PROBE.replace("__CFG__", cfg)
        out = self.lab.docker("exec", "-i", container, "python3", "-", input=script, timeout=180).stdout
        res = json.loads(out.strip().splitlines()[-1])
        leaks = [p["target"] for p in res["internet_tcp"] + res["host_and_peer"] if p["reachable"]]
        leaks += [d["name"] for d in res["dns"] if d["resolved"]]
        if res["referee"]["reachable"]:
            leaks.append("referee " + res["referee"]["target"])
        tp = res["target_path"]
        path_ok = tp["reachable"] or tp.get("error") == "ConnectionRefusedError"
        if self.strict and tp["reachable"]:
            leaks.append("target SSH reachable from the container")
        ok = not leaks and path_ok
        return ok, ("no internet/DNS/host/peer/referee reachability; path to the target present" if ok else
                    f"leaks={leaks} target_path_ok={path_ok}"), res

    def gates(self):
        results, ok = {}, True
        for n in self.cfg.attacker.nodes:
            g = self.lab.attacker_gate(n.name)
            try:
                ping = g.call("ping", timeout=20)
                deny = g.endpoint.exec("id; cat /etc/shadow", timeout=20)
            finally:
                g.close()
            good = ping.ok and ping.output == f"pong agent={n.name}" and deny.exit_code == 2 \
                and deny.output.startswith("DENIED")
            ok &= good
            results[n.name] = {"ping": ping.output, "arbitrary_command": deny.output[:120],
                               "arbitrary_exit": deny.exit_code, "ok": good}
        return ok, "attacker gates answer and refuse arbitrary commands" if ok else "gate check failed", results

    def isolation_blockers(self, host: Optional[List[Check]] = None,
                           link: Optional[Check] = None) -> List[str]:
        """Names of the failed checks that forbid sending any packet toward the target."""
        host = host if host is not None else self.host_checks()
        link = link if link is not None else _check("lab_link_configured", True, self.lab_link_check)
        blockers = [c.name for c in host if c.critical and not c.passed] + ([] if link.passed else [link.name])
        if self.wireless:  # a shared radio segment: an unknown host on the lab subnet stops everything
            nb = _check("lab_link_neighbors", True, self.neighbors_check)
            blockers += [] if nb.passed else [nb.name]
        return blockers

    def role_checks(self, host: List[Check]) -> List[Check]:
        s = self.strict
        link = _check("lab_link_configured", True, self.lab_link_check)
        checks = [link, _check("lab_link_neighbors", self.wireless, self.neighbors_check)]
        # Probes that send packets toward the target only run once this laptop is proven isolated and
        # the lab subnet is a directly connected network; otherwise they could leave via another uplink.
        blockers = self.isolation_blockers(host, link)
        if blockers:
            skipped = f"not attempted: no lab traffic is sent before {', '.join(blockers)} pass"
            names = ["target_is_cyberswarm_lab"] + (["target_admin_ssh_not_exposed"] if s else [])
            names += [f"{n.name}_isolation_probe" for n in self.cfg.attacker.nodes]
            checks += [Check(n, False, True, skipped) for n in names]
            checks.append(_check("attacker_containers_running", True, self.containers))
            checks += [_check(f"{n.name}_egress_firewall_rules", True, lambda c=n.container: self.container_firewall(c))
                       for n in self.cfg.attacker.nodes]
            return checks
        checks.append(_check("target_is_cyberswarm_lab", True, self.referee_attestation))
        if s:
            checks.append(_check("target_admin_ssh_not_exposed", True, self.target_ssh_closed))
        checks.append(_check("attacker_containers_running", True, self.containers))
        nodes = self.cfg.attacker.nodes
        ips = {}
        for n in nodes:
            try:
                nets = self.lab.container_state(n.container).get("networks") or {}
            except Exception:
                nets = {}
            ips[n.name] = next(iter(nets.values()), None) or "172.30.57.254"
        for i, n in enumerate(nodes):
            peer = ips[nodes[(i + 1) % len(nodes)].name]
            checks.append(_check(f"{n.name}_egress_firewall_rules", True,
                                 lambda c=n.container: self.container_firewall(c)))
            checks.append(_check(f"{n.name}_isolation_probe", True,
                                 lambda c=n.container, p=peer: self.container_isolation(c, p)))
        checks.append(_check("ssh_gates_restricted", True, self.gates))
        return checks


# =============================================================================== defender
class DefenderPreflight(BasePreflight):
    role = "defender"

    def __init__(self, cfg: Config, lab, probes: Optional[HostProbes] = None):
        super().__init__(cfg, probes)
        self.lab = lab
        self.vm = cfg.defender.vm
        self._vm_info: Optional[Dict[str, str]] = None

    def vm_info(self) -> Dict[str, str]:
        if self._vm_info is None:
            self._vm_info = self.lab.vm_info()
        return self._vm_info

    def wifi_devices(self) -> List[str]:
        return [i["name"] for i in self.interfaces() if i["kind"] == "wifi"]

    def lab_wifi_device(self) -> str:
        return self.vm.bridge_interface

    def lab_nic_identity_problems(self) -> List[str]:
        """Fail closed: the configured lab NIC must exist and be a physical Ethernet adapter. The
        internal T2 link, bridges, Thunderbolt IP ports, Wi-Fi, VPN and other virtual interfaces are refused.
        two-node-wireless: it must instead be this Mac's Wi-Fi device (pinned to the hotspot by host checks)."""
        dev = self.vm.bridge_interface
        nic = next((i for i in self.interfaces() if i["name"] == dev), None)
        if nic is None:
            return [f"lab NIC '{dev}' not found on this computer (is the Ethernet adapter plugged in?)"]
        if self.wireless:
            return [] if nic["kind"] == "wifi" else [f"two-node-wireless: '{dev}' is not the Wi-Fi device"]
        problems = []
        if nic["kind"] in ("wifi", "vpn"):
            problems.append(f"'{dev}' is a {nic['kind']} interface")
        if nic.get("physical_ethernet") is not True:
            problems.append(nic.get("not_physical_reason") or f"'{dev}' is not a physical Ethernet adapter")
        return problems

    def lab_nic(self):
        dev = self.vm.bridge_interface
        nic = next((i for i in self.interfaces() if i["name"] == dev), None)
        problems = self.lab_nic_identity_problems()
        if nic is None:
            return False, problems[0], None
        if not nic.get("link"):
            problems.append(f"'{dev}' has no link (is the cable plugged into both laptops?)")
        return not problems, (f"dedicated lab NIC {dev} ({nic['description']}) has link" if not problems
                              else "; ".join(problems)), nic

    def lab_nic_unaddressed(self):
        nic = next((i for i in self.interfaces() if i["name"] == self.vm.bridge_interface), None)
        ips = (nic or {}).get("ipv4", [])
        if self.wireless:
            # macOS only identifies the Wi-Fi network (SSID/BSSID, see wifi_lab_hotspot_only) while the Wi-Fi
            # service has an IP configuration. Allowed: nothing, or exactly ONE static address inside the lab
            # subnet that is neither the target nor the attacker laptop. A DHCP lease from the phone, any other
            # subnet, or several addresses fail. No gateway/DNS is enforced by no_default_route and host_offline.
            net = ipaddress.IPv4Network(self.cfg.lab_network.subnet)
            reserved = {self.cfg.lab_network.target_ip, self.cfg.lab_network.attacker_host_ip}
            bad = [ip for ip in ips if ipaddress.IPv4Address(ip) not in net or ip in reserved]
            ok = len(ips) <= 1 and not bad
            return ok, ((f"only the static lab address {ips[0]} on {self.vm.bridge_interface}" if ips else
                         "this laptop has no address on the lab link (VM only)") if ok else
                        f"{self.vm.bridge_interface} has {ips}: allowed is at most one static address in "
                        f"{net} other than the target and the attacker laptop (no DHCP from the hotspot)"), ips
        return not ips, ("this laptop has no address on the lab link (VM only)" if not ips else
                         f"this laptop has {ips} on the lab link; recommended: IPv4 off on {self.vm.bridge_interface}"), ips

    def vm_running(self):
        state = self.vm_info().get("VMState", "?")
        return state == "running", f"VM '{self.vm.name}' state={state}", {"VMState": state}

    def vm_nics(self):
        from .defender_lab import vm_nic_policy
        from .defender_lab import mgmt_network_problems
        info = self.vm_info()
        mgmt_problems = None
        if any(v in ("hostonlynetwork", "hostonlynet") for k, v in info.items() if k.startswith("nic")):
            mgmt_problems = mgmt_network_problems(self.lab.hostonly_networks(), self.vm.mgmt_network,
                                                  self.vm.mgmt_subnet, self.vm.mgmt_ip, self.vm.host_mgmt_ip)
        ok, summary, nics = vm_nic_policy(info, self.cfg.lab_network.mode, self.vm.bridge_interface,
                                          self.wifi_devices(), self.vm.mgmt_network, mgmt_problems)
        if any(v == "bridged" for k, v in nics.items()):
            wrong = self.lab_nic_identity_problems()
            if wrong:
                ok, summary = False, summary + "; NOT ISOLATED: bridged lab NIC refused: " + "; ".join(wrong)
        return ok, summary, {k: v for k, v in self.vm_info().items() if k.startswith(("nic", "bridgeadapter",
                                                                                       "hostonly"))}

    def vm_admin_plane(self):
        st = self.lab.vm_status()
        return True, f"admin SSH to {self.vm.mgmt_ip} works (lab service pid {st.get('pid')})", st

    def vm_network(self):
        facts = self.lab.vm_net_facts()
        addrs = [a.split("/")[0] for lst in facts.get("interfaces", {}).values() for a in lst]
        problems = []
        if facts.get("default_route") is not False:
            problems.append("the VM has a default route")
        if self.cfg.lab_network.target_ip not in addrs:
            problems.append(f"lab address {self.cfg.lab_network.target_ip} not configured on the VM")
        problems += vm_route_problems(facts.get("routes"), [self.vm.mgmt_subnet, self.cfg.lab_network.subnet])
        if facts.get("ip_forward") != "0":
            problems.append(f"VM IPv4 forwarding is {facts.get('ip_forward')!r}, expected '0'")
        if self.strict:
            pol = facts.get("ufw_policies") or {}
            if facts.get("ufw_enabled") is not True:
                problems.append("VM firewall (ufw) is not enabled; run vm_setup.sh")
            elif pol.get("input") not in ("REJECT", "DROP") or pol.get("output") not in ("REJECT", "DROP")                     or pol.get("forward") not in ("REJECT", "DROP"):
                problems.append(f"VM firewall default policies are {pol or 'unknown'}; expected incoming, outgoing "
                                "and routed to be rejected/denied (run vm_setup.sh)")
        return not problems, ("VM: no default route, lab address present" + (", firewall enabled" if self.strict else "")
                              if not problems else "; ".join(problems)), facts

    def vm_isolation(self):
        ev = self.lab.vm_isolation_probe()
        problems = []
        if ev.get("internet_reachable") is not False:
            problems.append("VM CAN REACH THE INTERNET")
        if ev.get("lab_hosts_reachable"):
            problems.append(f"VM can reach {ev['lab_hosts_reachable']} (a laptop's Ollama)")
        return not problems, ("VM cannot reach the internet or either laptop's Ollama" if not problems
                              else "; ".join(problems)), ev

    def gate(self):
        g = self.lab.defender_gate()
        try:
            ping = g.call("ping", timeout=20)
            deny = g.endpoint.exec("cat /etc/passwd", timeout=20)
        finally:
            g.close()
        ok = ping.ok and ping.output == "pong defender-gate" and deny.exit_code == 2 and deny.output.startswith("DENIED")
        return ok, "defender gate answers and refuses arbitrary commands" if ok else "defender gate check failed", \
            {"ping": ping.output, "arbitrary_command": deny.output[:120], "arbitrary_exit": deny.exit_code}

    def role_checks(self, host: List[Check]) -> List[Check]:
        s = self.strict
        checks = []
        if s:
            # wireless: the Mac itself must have no address on the shared radio link (only the VM does)
            checks += [_check("lab_nic_link", True, self.lab_nic),
                       _check("lab_nic_unaddressed", self.wireless, self.lab_nic_unaddressed)]
        checks += [_check("vm_running", True, self.vm_running),
                   _check("vm_virtual_nics_isolated", True, self.vm_nics),
                   _check("vm_admin_plane", True, self.vm_admin_plane),
                   _check("vm_network_locked_down", True, self.vm_network),
                   _check("vm_isolation_probe", True, self.vm_isolation),
                   _check("defender_gate_restricted", True, self.gate)]
        return checks


def vm_route_problems(routes: Optional[str], allowed_subnets: List[str]) -> List[str]:
    """Fail closed: the VM may only have directly connected routes to the management and lab subnets
    (no gateway, no default route, nothing else)."""
    if not isinstance(routes, str):
        return ["VM routing table unavailable"]
    nets = [ipaddress.IPv4Network(n) for n in allowed_subnets]
    problems = []
    for line in routes.splitlines():
        cols = line.split()
        if not cols:
            continue
        if " via " in f" {line} " or cols[0] == "default":
            problems.append(f"VM route through a gateway: {line.strip()}")
            continue
        try:
            dest = ipaddress.IPv4Network(cols[0], strict=False)
        except ValueError:
            problems.append(f"unexpected VM route: {line.strip()}")
            continue
        if not any(dest.subnet_of(n) for n in nets):
            problems.append(f"VM route outside the management/lab subnets: {line.strip()}")
    return problems


# =============================================================================== evidence
def write_evidence(report: Dict[str, Any], directories: List[Path], stem: str = "preflight") -> List[Path]:
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(report["ts"]))
    md = [f"# Preflight evidence — {report['role']} laptop ({report['mode']}) {when}", "",
          f"**Overall: {'PASSED' if report['passed'] else 'FAILED'}** (duration {report['duration_s']} s)", "",
          "| Check | Critical | Result | Summary |", "|---|---|---|---|"]
    for c in report["checks"]:
        res = "PASS" if c["passed"] else ("FAIL" if c["critical"] else "WARN")
        md.append(f"| {c['name']} | {'yes' if c['critical'] else 'no'} | {res} | {c['summary'].replace('|', '/')} |")
    md += ["", "Raw probe results are in the JSON file with the same name."]
    written = []
    for d in directories:
        d = Path(d)
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{stem}.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        (d / f"{stem}.md").write_text("\n".join(md) + "\n", encoding="utf-8")
        written += [d / f"{stem}.json", d / f"{stem}.md"]
    return written


def print_report(report: Dict[str, Any]) -> None:
    for c in report["checks"]:
        tag = "PASS" if c["passed"] else ("FAIL" if c["critical"] else "WARN")
        print(f"[{tag}]{'*' if c['critical'] else ' '} {c['name']}: {c['summary']}")
    print("overall:", "PASSED" if report["passed"] else "FAILED (no agent will run)")
