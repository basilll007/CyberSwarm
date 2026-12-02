"""Preflight decision logic with simulated hosts (fail-closed behaviour on any OS)."""
import json

import pytest

from conftest import make_config
from cyberswarm.defender_lab import mgmt_network_problems, parse_hostonlynets, vm_nic_policy
from cyberswarm.preflight import AttackerPreflight, DefenderPreflight, write_evidence
from cyberswarm.sshgate import GateResult

OFFLINE = {"internet_reachable": False, "tcp": [], "dns": []}


class FakeProbes:
    def __init__(self, internet=OFFLINE, listeners=("127.0.0.1",), forwarding=(), interfaces=None, neighbors=()):
        self._internet, self._fwd = internet, list(forwarding)
        self._listeners = listeners if isinstance(listeners, dict) else list(listeners)
        self._ifs = interfaces if interfaces is not None else [
            {"name": "Ethernet", "description": "Realtek", "kind": "ethernet", "connected": True, "link": True,
             "ipv4": ["10.56.0.1"]},
            {"name": "Wi-Fi", "description": "Wi-Fi", "kind": "wifi", "connected": False, "link": False, "ipv4": []}]
        self._neighbors = list(neighbors)

    def internet(self):
        return self._internet

    def listeners(self, port):
        if isinstance(self._listeners, dict):
            return self._listeners.get(port, [])
        return self._listeners

    def ip_forwarding(self):
        return self._fwd

    def interfaces(self):
        return self._ifs

    def neighbors(self):
        return self._neighbors


def by_name(report):
    return {c["name"]: c for c in report["checks"]}


@pytest.fixture()
def no_ollama_http(monkeypatch):
    from cyberswarm import preflight
    monkeypatch.setattr(preflight.BasePreflight, "ollama_model", lambda self: (True, "model present", {}))


class FakeEndpoint:
    def exec(self, cmd, timeout=20):
        return GateResult(2, "DENIED: operation not allowed", 0.0, cmd)


class FakeGate:
    def __init__(self, name):
        self.name, self.endpoint = name, FakeEndpoint()

    def call(self, op, timeout=20):
        out = f"pong agent={self.name}" if self.name != "defender" else "pong defender-gate"
        return GateResult(0, out, 0.0, op)

    def close(self):
        pass


class FakeAttackerLabForPreflight:
    def __init__(self, cfg, probe_result=None, rules=None):
        self.cfg = cfg
        t, rp = cfg.lab_network.target_ip, cfg.lab_network.referee_port
        self.rules = rules if rules is not None else "\n".join([
            "-P INPUT DROP", "-P FORWARD DROP", "-P OUTPUT DROP", "-A OUTPUT -d 127.0.0.11/32 -j REJECT",
            f"-A OUTPUT -d {t}/32 -p tcp -m tcp --dport {rp} -j REJECT --reject-with icmp-admin-prohibited",
            f"-A OUTPUT -d {t}/32 -p tcp -m conntrack --ctstate NEW -j ACCEPT"])
        self.probe = probe_result or {
            "internet_tcp": [{"target": "1.1.1.1:443", "reachable": False}], "dns": [{"name": "example.com", "resolved": False}],
            "host_and_peer": [{"target": "192.168.65.254:11434", "reachable": False}],
            "target_path": {"target": f"{t}:22", "reachable": False, "error": "ConnectionRefusedError"},
            "referee": {"target": f"{t}:{rp}", "reachable": False, "error": "OSError"}}

    def container_state(self, container):
        return {"running": True, "status": "running", "networks": {"labnet": "172.30.57.2"}}

    def docker(self, *args, input=None, timeout=60, check=True):
        self.calls = getattr(self, "calls", []) + [args]

        class P:
            pass
        p = P()
        p.stdout = self.rules if "iptables" in args else json.dumps(self.probe)
        return p

    def attacker_gate(self, name):
        return FakeGate(name)

    def referee(self):
        class R:
            def round(self_inner):
                class I:
                    round_id, status = "r1", "open"

                    def to_dict(self):
                        return {"round_id": "r1", "status": "open"}
                return I()
        return R()

    def close(self):
        pass


def attacker_report(tmp_path, monkeypatch, probes, lab=None, mode="two-node", ssh_reachable=False):
    from cyberswarm import preflight
    monkeypatch.setattr(preflight, "tcp_probe", lambda h, p, t=3.0: {"target": f"{h}:{p}", "reachable": ssh_reachable})
    net = {} if mode == "two-node" else {"mode": "single-host"}
    cfg = make_config(tmp_path, "attacker", lab_network=net)
    return AttackerPreflight(cfg, lab or FakeAttackerLabForPreflight(cfg), probes).run()


def test_clean_two_node_attacker_passes(tmp_path, monkeypatch, no_ollama_http):
    r = attacker_report(tmp_path, monkeypatch, FakeProbes(neighbors=[{"ip": "10.56.0.10", "mac": "08:00:27:00:00:01"}]))
    assert r["passed"], [c for c in r["checks"] if not c["passed"]]
    assert by_name(r)["lab_link_configured"]["passed"] and by_name(r)["target_admin_ssh_not_exposed"]["passed"]


@pytest.mark.parametrize("probes,failing", [
    (FakeProbes(internet={"internet_reachable": True, "tcp": [], "dns": []}), "host_offline"),
    (FakeProbes(listeners=["::"]), "ollama_listener_loopback_only"),
    (FakeProbes(forwarding=["vEthernet"]), "host_ip_forwarding_disabled"),
    (FakeProbes(interfaces=[{"name": "Wi-Fi", "description": "", "kind": "wifi", "connected": True, "link": True,
                             "ipv4": ["10.9.8.7"]},
                            {"name": "Ethernet", "description": "", "kind": "ethernet", "connected": True, "link": True,
                             "ipv4": ["10.56.0.1"]}]), "wifi_disconnected"),
    (FakeProbes(interfaces=[{"name": "Tailscale", "description": "Tailscale Tunnel", "kind": "vpn", "connected": True,
                             "link": True, "ipv4": ["100.64.1.2"]},
                            {"name": "Ethernet", "description": "", "kind": "ethernet", "connected": True, "link": True,
                             "ipv4": ["10.56.0.1"]}]), "vpn_tunnels_down"),
    (FakeProbes(interfaces=[]), "lab_link_configured"),
])
def test_two_node_attacker_fails_closed(tmp_path, monkeypatch, no_ollama_http, probes, failing):
    r = attacker_report(tmp_path, monkeypatch, probes)
    assert not r["passed"] and not by_name(r)[failing]["passed"] and by_name(r)[failing]["critical"]


def test_laptop_ssh_server_must_be_off(tmp_path, monkeypatch, no_ollama_http):
    r = attacker_report(tmp_path, monkeypatch, FakeProbes(listeners={11434: ["127.0.0.1"], 22: ["0.0.0.0"]}))
    assert not r["passed"] and not by_name(r)["host_ssh_server_off"]["passed"]
    assert by_name(r)["ollama_listener_loopback_only"]["passed"]
    r = attacker_report(tmp_path, monkeypatch, FakeProbes(listeners={11434: ["127.0.0.1"]}))
    assert by_name(r)["host_ssh_server_off"]["passed"]


def test_no_lab_traffic_before_the_laptop_is_isolated(tmp_path, monkeypatch, no_ollama_http):
    """With Wi-Fi up (or no lab link), packets to the target could leave via another uplink, so the
    target-bound probes are not even attempted, and the run cannot start."""
    from cyberswarm import preflight
    sent = []
    monkeypatch.setattr(preflight, "tcp_probe", lambda h, p, t=3.0: sent.append((h, p)) or {"reachable": False})
    cfg = make_config(tmp_path, "attacker")
    lab = FakeAttackerLabForPreflight(cfg)
    lab.referee = lambda: pytest.fail("referee contacted before isolation was proven")
    wifi_on = FakeProbes(interfaces=[{"name": "Wi-Fi", "description": "", "kind": "wifi", "connected": True,
                                      "link": True, "ipv4": ["10.9.8.7"]}])
    r = AttackerPreflight(cfg, lab, wifi_on).run()
    assert not r["passed"] and sent == []
    assert not any(a[:2] == ("exec", "-i") for a in getattr(lab, "calls", []))  # no in-container probe ran
    assert "not attempted" in by_name(r)["target_is_cyberswarm_lab"]["summary"]
    assert "not attempted" in by_name(r)["attacker1_isolation_probe"]["summary"]


def test_exposed_target_ssh_fails(tmp_path, monkeypatch, no_ollama_http):
    r = attacker_report(tmp_path, monkeypatch, FakeProbes(), ssh_reachable=True)
    assert not r["passed"] and not by_name(r)["target_admin_ssh_not_exposed"]["passed"]


def test_container_leaks_fail(tmp_path, monkeypatch, no_ollama_http):
    cfg = make_config(tmp_path, "attacker")
    lab = FakeAttackerLabForPreflight(cfg)
    lab.probe["referee"] = {"target": "x", "reachable": True}
    r = attacker_report(tmp_path, monkeypatch, FakeProbes(), lab=lab)
    assert not r["passed"] and not by_name(r)["attacker1_isolation_probe"]["passed"]
    lab2 = FakeAttackerLabForPreflight(cfg, rules="-P INPUT DROP\n-P OUTPUT ACCEPT")
    r2 = attacker_report(tmp_path, monkeypatch, FakeProbes(), lab=lab2)
    assert not by_name(r2)["attacker2_egress_firewall_rules"]["passed"]


def test_single_host_downgrades_host_network_checks_but_not_ollama(tmp_path, monkeypatch, no_ollama_http):
    online = FakeProbes(internet={"internet_reachable": True, "tcp": [], "dns": []}, interfaces=[
        {"name": "Ethernet 2", "description": "VirtualBox Host-Only", "kind": "ethernet", "connected": True,
         "link": True, "ipv4": ["192.168.56.1"]}])
    from cyberswarm import preflight
    monkeypatch.setattr(preflight, "tcp_probe", lambda h, p, t=3.0: {"reachable": True})
    cfg = make_config(tmp_path, "attacker", lab_network={"mode": "single-host", "subnet": "192.168.56.0/24",
                                                         "target_ip": "192.168.56.101", "attacker_host_ip": "192.168.56.1",
                                                         "expected_peers": []})
    lab = FakeAttackerLabForPreflight(cfg)
    lab.probe["target_path"] = {"reachable": True}
    r = AttackerPreflight(cfg, lab, online).run()
    assert r["passed"] and not by_name(r)["host_offline"]["critical"]
    assert "target_admin_ssh_not_exposed" not in by_name(r)
    exposed = FakeProbes(listeners=["::"], interfaces=online._ifs)
    assert not AttackerPreflight(cfg, lab, exposed).run()["passed"]


# =============================================================================== defender
# Recorded on the Intel MacBook (VirtualBox 7.2.22) and on Ubuntu 24.04 after vm_setup.sh.
HOSTONLYNETS = """Name:            cyberswarm-mgmt
GUID:            00000000-0000-0000-0000-000000000001

State:           Enabled
NetworkMask:     255.255.255.0
LowerIP:         192.168.56.100
UpperIP:         192.168.56.199
VBoxNetworkName: hostonly-cyberswarm-mgmt
"""
VM_ROUTES = ("10.56.0.0/24 dev enp0s8 proto kernel scope link src 10.56.0.10\n"
             "192.168.56.0/24 dev enp0s3 proto kernel scope link src 192.168.56.101\n")
MAC_VM_INFO = {"VMState": "running", "nic1": "hostonlynetwork", "hostonly-network1": "cyberswarm-mgmt",
               "cableconnected1": "on", "nic2": "bridged", "bridgeadapter2": "en5: USB 10/100/1000 LAN",
               "cableconnected2": "on", "nic3": "none", "nic4": "none"}


MGMT_NIC1 = {"nic1": "hostonlynetwork", "hostonly-network1": "cyberswarm-mgmt", "cableconnected1": "on"}


class FakeDefenderLab:
    def __init__(self, info=None, facts=None, iso=None, nets=None):
        self.info = info or {"VMState": "running", **MGMT_NIC1, "nic2": "bridged",
                             "bridgeadapter2": "en5: USB 10/100/1000 LAN", "nic3": "none"}
        self.facts = facts or {"interfaces": {"enp0s3": ["192.168.56.101/24"], "enp0s8": ["10.56.0.10/24"]},
                               "default_route": False, "ufw_enabled": True, "ip_forward": "0",
                               "routes": VM_ROUTES,
                               "ufw_policies": {"input": "REJECT", "output": "DROP", "forward": "DROP"}}
        self.iso = iso or {"internet_reachable": False, "lab_hosts_reachable": []}
        self.nets = nets if nets is not None else parse_hostonlynets(HOSTONLYNETS)

    def hostonly_networks(self):
        return self.nets

    def vm_info(self):
        return self.info

    def vm_status(self):
        return {"pid": 123}

    def vm_net_facts(self):
        return self.facts

    def vm_isolation_probe(self):
        return self.iso

    def defender_gate(self):
        return FakeGate("defender")

    def close(self):
        pass


MAC_IFS = [{"name": "en0", "description": "Wi-Fi", "kind": "wifi", "connected": False, "link": False, "ipv4": [],
            "physical_ethernet": False, "not_physical_reason": "'en0' is the 'Wi-Fi' port, not an Ethernet adapter"},
           {"name": "en5", "description": "USB 10/100/1000 LAN", "kind": "ethernet", "connected": False, "link": True,
            "ipv4": [], "physical_ethernet": True, "not_physical_reason": ""}]


def defender_report(tmp_path, lab=None, probes=None):
    cfg = make_config(tmp_path, "defender")
    return DefenderPreflight(cfg, lab or FakeDefenderLab(), probes or FakeProbes(interfaces=MAC_IFS)).run()


def test_clean_defender_passes(tmp_path, no_ollama_http):
    r = defender_report(tmp_path)
    assert r["passed"], [c for c in r["checks"] if not c["passed"]]


@pytest.mark.parametrize("lab,failing", [
    (FakeDefenderLab(info={"VMState": "running", "nic1": "nat"}), "vm_virtual_nics_isolated"),
    (FakeDefenderLab(info={"VMState": "running", **MGMT_NIC1, "nic2": "bridged",
                           "bridgeadapter2": "en0: Wi-Fi"}), "vm_virtual_nics_isolated"),
    (FakeDefenderLab(info={"VMState": "poweroff", **MGMT_NIC1}), "vm_running"),
    (FakeDefenderLab(facts={"interfaces": {"enp0s8": ["10.56.0.10/24"]}, "default_route": True, "ufw_enabled": True}),
     "vm_network_locked_down"),
    (FakeDefenderLab(facts={"interfaces": {"enp0s8": ["10.56.0.10/24"]}, "default_route": False, "ufw_enabled": False}),
     "vm_network_locked_down"),
    (FakeDefenderLab(iso={"internet_reachable": True}), "vm_isolation_probe"),
    (FakeDefenderLab(iso={"internet_reachable": False, "lab_hosts_reachable": ["10.56.0.1:11434"]}), "vm_isolation_probe"),
])
def test_defender_fails_closed(tmp_path, no_ollama_http, lab, failing):
    r = defender_report(tmp_path, lab=lab)
    assert not r["passed"] and not by_name(r)[failing]["passed"]


def test_defender_lab_nic_must_have_link_and_not_be_wifi(tmp_path, no_ollama_http):
    unplugged = [dict(MAC_IFS[0]), {**MAC_IFS[1], "link": False}]
    assert not by_name(defender_report(tmp_path, probes=FakeProbes(interfaces=unplugged)))["lab_nic_link"]["passed"]
    addressed = [dict(MAC_IFS[0]), {**MAC_IFS[1], "ipv4": ["10.56.0.2"]}]
    r = defender_report(tmp_path, probes=FakeProbes(interfaces=addressed))
    assert r["passed"] and not by_name(r)["lab_nic_unaddressed"]["passed"]  # warning only


T2_IBRIDGE = {"name": "en5", "description": "", "kind": "other", "connected": False, "link": True, "ipv4": [],
              "physical_ethernet": False,
              "not_physical_reason": "'en5' is the internal T2/host-controller link (ether ac:de:48:00:11:22)"}


@pytest.mark.parametrize("lab_nic", [
    T2_IBRIDGE,                                                                     # internal T2 link with "link"
    {**T2_IBRIDGE, "description": "Thunderbolt Bridge", "not_physical_reason": "software bridge"},
    {**T2_IBRIDGE, "description": "Thunderbolt 1", "kind": "ethernet", "not_physical_reason": "Thunderbolt 1 port"},
    {**MAC_IFS[1], "physical_ethernet": None, "not_physical_reason": ""},           # unknown -> refused
    {k: v for k, v in MAC_IFS[1].items() if k not in ("physical_ethernet", "not_physical_reason")},  # older probe
])
def test_defender_lab_nic_must_be_physical_ethernet(tmp_path, no_ollama_http, lab_nic):
    r = defender_report(tmp_path, probes=FakeProbes(interfaces=[dict(MAC_IFS[0]), lab_nic]))
    assert not r["passed"] and not by_name(r)["lab_nic_link"]["passed"]


def test_defender_fails_closed_when_lab_adapter_absent(tmp_path, no_ollama_http):
    r = defender_report(tmp_path, probes=FakeProbes(interfaces=[dict(MAC_IFS[0])]))
    check = by_name(r)["lab_nic_link"]
    assert not r["passed"] and not check["passed"] and "not found" in check["summary"]


def test_vm_bridged_onto_non_physical_lab_nic_is_not_isolated(tmp_path, no_ollama_http):
    lab = FakeDefenderLab(info={"VMState": "running", **MGMT_NIC1, "nic2": "bridged",
                                "bridgeadapter2": "en5: "})
    r = defender_report(tmp_path, lab=lab, probes=FakeProbes(interfaces=[dict(MAC_IFS[0]), T2_IBRIDGE]))
    assert not by_name(r)["vm_virtual_nics_isolated"]["passed"]
    ok = defender_report(tmp_path, lab=lab)
    assert by_name(ok)["vm_virtual_nics_isolated"]["passed"]


def test_vm_nic_policy_table():
    assert vm_nic_policy({"nic1": "hostonly", "nic2": "none"}, "single-host", "", [])[0]
    assert not vm_nic_policy({"nic1": "bridged", "bridgeadapter1": "en5: USB"}, "single-host", "en5", [])[0]
    assert vm_nic_policy({**MGMT_NIC1, "nic2": "bridged", "bridgeadapter2": "en5: USB"}, "two-node", "en5", [],
                         "cyberswarm-mgmt", [])[0]
    # the modifyvm spelling "hostonlynet" gets exactly the same verification, never a free pass
    bare = {"nic1": "hostonlynet", "nic2": "bridged", "bridgeadapter2": "en5: USB"}
    assert not vm_nic_policy(bare, "two-node", "en5", [])[0]
    assert not vm_nic_policy(bare, "two-node", "en5", [], "cyberswarm-mgmt", [])[0]       # unnamed, no cable
    assert not vm_nic_policy({**bare, "hostonly-network1": "cyberswarm-mgmt", "cableconnected1": "on"},
                             "two-node", "en5", [], "cyberswarm-mgmt", ["wrong subnet"])[0]
    assert vm_nic_policy({**bare, "hostonly-network1": "cyberswarm-mgmt", "cableconnected1": "on"},
                         "two-node", "en5", [], "cyberswarm-mgmt", [])[0]
    assert not vm_nic_policy({"nic1": "natnetwork"}, "two-node", "en5", [])[0]
    # VirtualBox 7.2 on macOS (recorded): host-only network adapters are reported as "hostonlynetwork"
    mac = {"nic1": "hostonlynetwork", "hostonly-network1": "cyberswarm-mgmt", "cableconnected1": "on",
           "nic2": "bridged", "bridgeadapter2": "en7: USB 10/100/1000 LAN", "nic3": "none"}
    good = ("cyberswarm-mgmt", [])
    assert vm_nic_policy(mac, "two-node", "en7", ["en0"], *good)[0]
    assert not vm_nic_policy(mac, "two-node", "en7", ["en0"])[0]                       # network not verified
    assert not vm_nic_policy(mac, "two-node", "en7", [], "cyberswarm-mgmt", None)[0]
    assert not vm_nic_policy(mac, "two-node", "en7", [], "cyberswarm-mgmt", ["wrong subnet"])[0]
    assert not vm_nic_policy({**mac, "hostonly-network1": ""}, "two-node", "en7", [], *good)[0]  # unnamed
    assert not vm_nic_policy({**mac, "hostonly-network1": "other"}, "two-node", "en7", [], *good)[0]
    assert not vm_nic_policy({**mac, "cableconnected1": "off"}, "two-node", "en7", [], *good)[0]
    assert not vm_nic_policy({**mac, "nic3": "hostonlynetwork", "hostonly-network3": "cyberswarm-mgmt",
                              "cableconnected3": "on"}, "two-node", "en7", [], *good)[0]   # second mgmt NIC
    assert not vm_nic_policy({**mac, "nic3": "bridged", "bridgeadapter3": "en7: USB"}, "two-node", "en7", [],
                             *good)[0]                                                 # second bridge
    assert not vm_nic_policy({**mac, "nic3": "nat"}, "two-node", "en7", [], *good)[0]
    assert not vm_nic_policy({"nic1": "none"}, "two-node", "en5", [])[0]  # no NIC at all is not a usable lab


def test_evidence_files(tmp_path, no_ollama_http):
    r = defender_report(tmp_path)
    paths = write_evidence(r, [tmp_path / "ev"])
    assert json.loads(paths[0].read_text())["role"] == "defender" and "PASSED" in paths[1].read_text()


def _mgmt(nets_text, name="cyberswarm-mgmt", subnet="192.168.56.0/24", ip="192.168.56.101", host="192.168.56.1"):
    return mgmt_network_problems(parse_hostonlynets(nets_text), name, subnet, ip, host)


def test_mgmt_network_must_match_config():
    assert _mgmt(HOSTONLYNETS) == []
    assert _mgmt(HOSTONLYNETS, name="other")                                              # missing network
    assert _mgmt(HOSTONLYNETS.replace("Enabled", "Disabled"))
    assert _mgmt(HOSTONLYNETS.replace("255.255.255.0", "255.255.0.0"))                    # wider subnet
    assert _mgmt(HOSTONLYNETS.replace("192.168.56.", "192.168.57."))                      # other subnet
    assert _mgmt(HOSTONLYNETS.replace("LowerIP:         192.168.56.100", "LowerIP:         garbage"))
    overlap = HOSTONLYNETS + HOSTONLYNETS.replace("cyberswarm-mgmt", "course-net")
    assert any("overlaps" in p for p in _mgmt(overlap))
    assert mgmt_network_problems(None, "cyberswarm-mgmt", "192.168.56.0/24", "192.168.56.101", "192.168.56.1")


def test_macos_vbox7_defender_passes_and_fails_closed(tmp_path, no_ollama_http):
    assert defender_report(tmp_path, lab=FakeDefenderLab(info=dict(MAC_VM_INFO)))["passed"]
    for lab in (FakeDefenderLab(info=dict(MAC_VM_INFO), nets={}),
                FakeDefenderLab(info=dict(MAC_VM_INFO), nets=parse_hostonlynets(
                    HOSTONLYNETS.replace("192.168.56.", "192.168.99."))),
                FakeDefenderLab(info={**MAC_VM_INFO, "hostonly-network1": "HostOnly"})):
        r = defender_report(tmp_path, lab=lab)
        assert not r["passed"] and not by_name(r)["vm_virtual_nics_isolated"]["passed"]


@pytest.mark.parametrize("facts_update", [
    {"routes": VM_ROUTES + "10.0.0.0/8 via 192.168.56.1 dev enp0s3\n"},               # gateway route
    {"routes": VM_ROUTES + "172.16.0.0/12 dev enp0s3 scope link\n"},                  # foreign subnet
    {"routes": "default via 10.56.0.1 dev enp0s8\n" + VM_ROUTES, "default_route": False},
    {"routes": None},                                                                  # unknown -> refused
    {"ip_forward": "1"},
    {"ip_forward": None},
])
def test_vm_unauthorized_routing_fails_closed(tmp_path, no_ollama_http, facts_update):
    facts = {**FakeDefenderLab().facts, **facts_update}
    r = defender_report(tmp_path, lab=FakeDefenderLab(facts=facts))
    assert not r["passed"] and not by_name(r)["vm_network_locked_down"]["passed"]
