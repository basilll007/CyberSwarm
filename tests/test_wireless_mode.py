"""two-node-wireless mode (dedicated offline phone hotspot) with synthetic host fixtures.

The wired two-node mode must be unchanged; the wireless mode replaces `wifi_disconnected` and the
Ethernet-only lab-link checks with stricter ones and must fail closed on every way the hotspot
(an unmanaged third device and potential gateway) or the laptop could break isolation.
"""
import pytest
from pydantic import ValidationError

from conftest import make_config
from cyberswarm.defender_lab import vm_nic_policy
from cyberswarm.hostchecks import (offending_default_routes, parse_ipconfig_summary, parse_netsh_wlan,
                                   parse_netstat_defaults, secure_wifi)
from cyberswarm.preflight import AttackerPreflight, DefenderPreflight
from test_preflight import (MAC_IFS, MGMT_NIC1, FakeAttackerLabForPreflight, FakeDefenderLab, FakeProbes, by_name,
                            no_ollama_http)  # noqa: F401  (fixture)

SSID, BSSID = "cyberswarm-lab", "12:34:56:78:9a:bc"
HOTSPOT = {"ssid": SSID, "bssid": BSSID}

# ------------------------------------------------------------------ recorded-format fixtures (synthetic values)
IPCONFIG_OK = """<dictionary> {
  BSSID : 12:34:56:78:9a:bc
  InterfaceType : WiFi
  LinkStatusActive : TRUE
  SSID : cyberswarm-lab
  Security : WPA2_PSK
}"""
IPCONFIG_REDACTED = IPCONFIG_OK.replace("12:34:56:78:9a:bc", "<redacted>").replace("cyberswarm-lab", "<redacted>")

NETSH = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    GUID                   : 00000000-0000-0000-0000-000000000000
    Physical address       : aa:bb:cc:dd:ee:ff
    Interface type         : Primary
    State                  : connected
    SSID                   : cyberswarm-lab
    AP BSSID               : 12:34:56:78:9a:bc
    Band                   : 5 GHz
    Network type           : Infrastructure
    Radio type             : 802.11ac
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
"""

# macOS `netstat -rn` on an online laptop vs. the lab laptop (only scoped system/host-only defaults).
NETSTAT_ONLINE = """Internet:
Destination        Gateway            Flags               Netif Expire
default            10.0.0.1           UGScg                 en0
default            link#19            UCSIg           bridge100      !
Internet6:
default                                 fe80::1%en0                             UGcg                  en0
default                                 fe80::%utun0                            UGcIg               utun0
"""
NETSTAT_LAB = """Internet:
Destination        Gateway            Flags               Netif Expire
default            link#19            UCSIg           bridge100      !
Internet6:
default                                 fe80::%utun0                            UGcIg               utun0
default                                 fe80::%utun1                            UGcIg               utun1
"""


def test_parsers():
    assert parse_ipconfig_summary(IPCONFIG_OK) == {"ssid": SSID, "bssid": BSSID, "security": "WPA2_PSK"}
    red = parse_ipconfig_summary(IPCONFIG_REDACTED)
    assert red["ssid"] == "" and red["bssid"] == ""
    (row,) = parse_netsh_wlan(NETSH)
    assert row == {"name": "Wi-Fi", "state": "connected", "ssid": SSID, "bssid": BSSID, "security": "WPA2-Personal"}
    assert [r["iface"] for r in offending_default_routes(parse_netstat_defaults(NETSTAT_ONLINE))] == ["en0", "en0"]
    assert offending_default_routes(parse_netstat_defaults(NETSTAT_LAB)) == []
    # an unscoped default on a utun (full-tunnel VPN) or any default on Windows is never harmless
    assert offending_default_routes([{"gateway": "10.8.0.1", "flags": "UGSc", "iface": "utun4"}])
    assert offending_default_routes([{"gateway": "192.168.43.1", "flags": "", "iface": "Wi-Fi"}])
    for good in ("WPA2_PSK", "WPA3_SAE", "WPA2-Personal", "WPA3-Personal", "WPA2/WPA3 Personal"):
        assert secure_wifi(good), good
    for bad in ("", "Open", "None", "WEP", "WPA-Personal", "OPEN"):
        assert not secure_wifi(bad), bad


# ------------------------------------------------------------------ config
def test_config_wireless_mode_is_explicit_and_complete(tmp_path):
    cfg = make_config(tmp_path, "attacker", lab_network={"mode": "two-node-wireless", "host_interface": "Wi-Fi",
                                                         "hotspot": {"ssid": SSID, "bssid": "12-34-56-78-9A-BC"}})
    assert cfg.two_node and cfg.wireless and cfg.lab_network.hotspot.bssid == BSSID
    with pytest.raises(ValidationError, match="requires lab_network.hotspot"):
        make_config(tmp_path, "attacker", lab_network={"mode": "two-node-wireless", "host_interface": "Wi-Fi"})
    with pytest.raises(ValidationError, match="host_interface"):
        make_config(tmp_path, "attacker", lab_network={"mode": "two-node-wireless", "hotspot": HOTSPOT})
    with pytest.raises(ValidationError, match="only allowed in two-node-wireless"):
        make_config(tmp_path, "attacker", lab_network={"hotspot": HOTSPOT})
    with pytest.raises(ValidationError, match="bssid"):
        make_config(tmp_path, "attacker", lab_network={"mode": "two-node-wireless", "host_interface": "Wi-Fi",
                                                       "hotspot": {"ssid": SSID, "bssid": "ff:ff:ff:ff:ff:ff"}})
    with pytest.raises(ValidationError, match="RFC 1918"):  # the lab subnet rules are unchanged
        make_config(tmp_path, "attacker", lab_network={"mode": "two-node-wireless", "host_interface": "Wi-Fi",
                                                       "hotspot": HOTSPOT, "subnet": "8.8.8.0/24"})
    wired = make_config(tmp_path, "attacker")
    assert wired.two_node and not wired.wireless


# ------------------------------------------------------------------ fake hosts
class WifiProbes(FakeProbes):
    def __init__(self, assoc=None, routes=(), **kw):
        super().__init__(**kw)
        self._assoc = assoc if assoc is not None else {"ssid": SSID, "bssid": BSSID, "security": "WPA2-Personal"}
        self._routes = list(routes)

    def wifi_association(self, device):
        if isinstance(self._assoc, Exception):
            raise self._assoc
        return self._assoc

    def default_routes(self):
        return self._routes


WIN_WIFI = [{"name": "Wi-Fi", "description": "Intel Wi-Fi", "kind": "wifi", "connected": True, "link": True,
             "ipv4": ["10.56.0.1"]},
            {"name": "Ethernet", "description": "Realtek", "kind": "ethernet", "connected": False, "link": False,
             "ipv4": []}]
TARGET_SEEN = [{"ip": "10.56.0.10", "mac": "02:00:00:00:00:01"}]


def wireless_attacker(tmp_path, monkeypatch, probes):
    from cyberswarm import preflight
    monkeypatch.setattr(preflight, "tcp_probe", lambda h, p, t=3.0: {"target": f"{h}:{p}", "reachable": False})
    cfg = make_config(tmp_path, "attacker", lab_network={"mode": "two-node-wireless", "host_interface": "Wi-Fi",
                                                         "hotspot": HOTSPOT})
    lab = FakeAttackerLabForPreflight(cfg)
    return AttackerPreflight(cfg, lab, probes).run(), lab


def test_wireless_attacker_passes_only_when_pinned_and_routeless(tmp_path, monkeypatch, no_ollama_http):
    r, _ = wireless_attacker(tmp_path, monkeypatch, WifiProbes(interfaces=WIN_WIFI, neighbors=TARGET_SEEN))
    assert r["passed"], [c for c in r["checks"] if not c["passed"]]
    names = by_name(r)
    assert "wifi_disconnected" not in names
    for n in ("wifi_lab_hotspot_only", "no_default_route", "host_offline", "lab_link_neighbors",
              "ollama_listener_loopback_only", "host_ssh_server_off", "target_admin_ssh_not_exposed"):
        assert names[n]["critical"] and names[n]["passed"], n


@pytest.mark.parametrize("probes,failing", [
    (WifiProbes(interfaces=WIN_WIFI, assoc={"ssid": "University-WiFi", "bssid": BSSID, "security": "WPA2-Personal"}),
     "wifi_lab_hotspot_only"),
    (WifiProbes(interfaces=WIN_WIFI, assoc={"ssid": SSID, "bssid": "12:34:56:78:9a:00", "security": "WPA2-Personal"}),
     "wifi_lab_hotspot_only"),                                                       # evil twin: same SSID
    (WifiProbes(interfaces=WIN_WIFI, assoc={"ssid": SSID, "bssid": BSSID, "security": "Open"}), "wifi_lab_hotspot_only"),
    (WifiProbes(interfaces=WIN_WIFI, assoc={"ssid": "", "bssid": "", "security": "WPA2_PSK"}),
     "wifi_lab_hotspot_only"),                                                       # OS hides the SSID
    (WifiProbes(interfaces=WIN_WIFI, assoc=RuntimeError("netsh needs location permission")), "wifi_lab_hotspot_only"),
    (WifiProbes(interfaces=WIN_WIFI + [{"name": "Wi-Fi 2", "description": "USB Wi-Fi", "kind": "wifi",
                                        "connected": True, "link": True, "ipv4": ["192.168.1.5"]}]),
     "wifi_lab_hotspot_only"),                                                       # second radio on another net
    (WifiProbes(interfaces=WIN_WIFI, routes=[{"gateway": "192.168.43.1", "flags": "", "iface": "Wi-Fi"}]),
     "no_default_route"),                                                            # phone as gateway
    (WifiProbes(interfaces=WIN_WIFI, internet={"internet_reachable": True, "tcp": [], "dns": []}), "host_offline"),
    (WifiProbes(interfaces=[{**WIN_WIFI[0], "ipv4": ["10.56.0.1", "192.168.43.77"]}]), "lab_link_configured"),  # DHCP
    (WifiProbes(interfaces=[{**WIN_WIFI[1], "connected": True, "link": True, "ipv4": ["10.56.0.1"]}]),
     "lab_link_configured"),                                                         # lab address not on the Wi-Fi
    (WifiProbes(interfaces=WIN_WIFI, neighbors=TARGET_SEEN + [{"ip": "10.56.0.66", "mac": "de:ad:be:ef:00:01"}]),
     "lab_link_neighbors"),                                                          # third host on the lab subnet
    (WifiProbes(interfaces=WIN_WIFI, listeners=["0.0.0.0"]), "ollama_listener_loopback_only"),
])
def test_wireless_attacker_fails_closed_and_sends_nothing(tmp_path, monkeypatch, no_ollama_http, probes, failing):
    r, lab = wireless_attacker(tmp_path, monkeypatch, probes)
    c = by_name(r)[failing]
    assert not r["passed"] and not c["passed"] and c["critical"], c
    if failing != "ollama_listener_loopback_only":
        # no packet toward the target, no container probe, before isolation is proven
        assert by_name(r)["target_is_cyberswarm_lab"]["summary"].startswith("not attempted")
        assert not any("python3" in call for call in getattr(lab, "calls", []))


# ------------------------------------------------------------------ defender (Mac)
MAC_WIFI = [{**MAC_IFS[0], "link": True}]                                           # associated, IPv4 off
VM_ON_WIFI = {"VMState": "running", **MGMT_NIC1, "nic2": "bridged", "bridgeadapter2": "en0: Wi-Fi", "nic3": "none"}


def wireless_defender(tmp_path, probes, info=VM_ON_WIFI):
    cfg = make_config(tmp_path, "defender", lab_network={"mode": "two-node-wireless", "hotspot": HOTSPOT},
                      defender={**make_config(tmp_path, "defender").defender.model_dump(),
                                "vm": {**make_config(tmp_path, "defender").defender.vm.model_dump(),
                                       "bridge_interface": "en0"}})
    return DefenderPreflight(cfg, FakeDefenderLab(info=dict(info)), probes).run()


def test_wireless_defender_passes(tmp_path, no_ollama_http):
    r = wireless_defender(tmp_path, WifiProbes(interfaces=MAC_WIFI, routes=parse_netstat_defaults(NETSTAT_LAB),
                                               assoc=parse_ipconfig_summary(IPCONFIG_OK)))
    assert r["passed"], [c for c in r["checks"] if not c["passed"]]
    assert by_name(r)["lab_nic_unaddressed"]["critical"]


@pytest.mark.parametrize("probes,info,failing", [
    (WifiProbes(interfaces=MAC_WIFI, assoc=parse_ipconfig_summary(IPCONFIG_REDACTED)), VM_ON_WIFI,
     "wifi_lab_hotspot_only"),                                                       # macOS 26 default
    (WifiProbes(interfaces=MAC_WIFI, routes=parse_netstat_defaults(NETSTAT_ONLINE)), VM_ON_WIFI, "no_default_route"),
    (WifiProbes(interfaces=[{**MAC_WIFI[0], "ipv4": ["192.168.43.20"]}]), VM_ON_WIFI, "lab_nic_unaddressed"),  # DHCP
    (WifiProbes(interfaces=[{**MAC_WIFI[0], "ipv4": ["10.56.0.10"]}]), VM_ON_WIFI, "lab_nic_unaddressed"),     # target IP
    (WifiProbes(interfaces=[{**MAC_WIFI[0], "ipv4": ["10.56.0.1"]}]), VM_ON_WIFI, "lab_nic_unaddressed"),      # attacker IP
    (WifiProbes(interfaces=[{**MAC_WIFI[0], "ipv4": ["10.56.0.2", "192.168.43.20"]}]), VM_ON_WIFI,
     "lab_nic_unaddressed"),                                                         # static + DHCP lease
    (WifiProbes(interfaces=[{**MAC_WIFI[0], "link": False}]), VM_ON_WIFI, "lab_nic_link"),
    (WifiProbes(interfaces=MAC_WIFI + [MAC_IFS[1]]),
     {**VM_ON_WIFI, "bridgeadapter2": "en5: USB 10/100/1000 LAN"}, "vm_virtual_nics_isolated"),
    (WifiProbes(interfaces=MAC_WIFI), {**VM_ON_WIFI, "nic3": "nat"}, "vm_virtual_nics_isolated"),
])
def test_wireless_defender_fails_closed(tmp_path, no_ollama_http, probes, info, failing):
    r = wireless_defender(tmp_path, probes, info)
    c = by_name(r)[failing]
    assert not r["passed"] and not c["passed"] and c["critical"], c


def test_wireless_mac_may_keep_one_static_lab_address(tmp_path, no_ollama_http):
    """macOS identifies the Wi-Fi network only while Wi-Fi has an IP configuration (measured, macOS 26.6)."""
    r = wireless_defender(tmp_path, WifiProbes(interfaces=[{**MAC_WIFI[0], "ipv4": ["10.56.0.2"]}],
                                               routes=parse_netstat_defaults(NETSTAT_LAB)))
    assert r["passed"], [c for c in r["checks"] if not c["passed"]]
    c = by_name(r)["lab_nic_unaddressed"]
    assert c["critical"] and "10.56.0.2" in c["summary"]
    # ...but never together with a gateway
    r = wireless_defender(tmp_path, WifiProbes(interfaces=[{**MAC_WIFI[0], "ipv4": ["10.56.0.2"]}],
                                               routes=[{"gateway": "10.56.0.254", "flags": "UGSc", "iface": "en0"}]))
    assert not r["passed"] and not by_name(r)["no_default_route"]["passed"]


def test_wired_mode_is_unchanged():
    vm = {"VMState": "running", **MGMT_NIC1, "nic2": "bridged", "bridgeadapter2": "en0: Wi-Fi"}
    ok, summary, _ = vm_nic_policy(vm, "two-node", "en0", ["en0"], "cyberswarm-mgmt", [])
    assert not ok and "Wi-Fi" in summary                                            # cable mode: never onto Wi-Fi
    ok, _, _ = vm_nic_policy(vm, "two-node-wireless", "en0", ["en0"], "cyberswarm-mgmt", [])
    assert ok
    ok, _, _ = vm_nic_policy({**vm, "bridgeadapter2": "en5: USB LAN"}, "two-node-wireless", "en5", ["en0"],
                             "cyberswarm-mgmt", [])
    assert not ok                                                                   # wireless: only the Wi-Fi device


# ------------------------------------------------------------------ macOS: Shortcuts fallback for hidden SSID/BSSID
class _Proc:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


def _macos_probe(monkeypatch, shortcut):
    """HostProbes.wifi_association on a simulated macOS 26: ipconfig redacts, `shortcuts run` answers `shortcut`."""
    import subprocess
    from cyberswarm import hostchecks
    calls = []

    def fake_run(argv, timeout=60, input=None, **kw):
        calls.append(list(argv))
        if argv[0] == "ipconfig":
            return _Proc(IPCONFIG_REDACTED)
        if argv[0] == "shortcuts":
            if isinstance(shortcut, Exception):
                raise shortcut
            return shortcut
        raise AssertionError(argv)
    monkeypatch.setattr(hostchecks, "IS_WINDOWS", False)
    monkeypatch.setattr(hostchecks, "IS_MACOS", True)
    monkeypatch.setattr(hostchecks, "run", fake_run)
    try:
        return hostchecks.HostProbes().wifi_association("en0"), calls
    except (hostchecks.ProbeFailed, subprocess.TimeoutExpired) as exc:
        return exc, calls


def test_macos_shortcut_reads_hidden_identity(monkeypatch):
    info, calls = _macos_probe(monkeypatch, _Proc(f"SSID={SSID}\nBSSID=12:34:56:78:9A:BC\n"))
    assert info == {"ssid": SSID, "bssid": BSSID, "security": "WPA2_PSK"}
    assert calls[1][:3] == ["shortcuts", "run", "CyberSwarm Wi-Fi"]          # fixed name, read-only, no input


def test_macos_shortcut_leading_zeros_are_normalised():
    from cyberswarm.hostchecks import parse_shortcut_wifi
    assert parse_shortcut_wifi("SSID=x\nBSSID=2:4:6:8:a:bc")["bssid"] == "02:04:06:08:0a:bc"


@pytest.mark.parametrize("shortcut", [
    _Proc("", returncode=1, stderr="Couldn't find shortcut"),                   # not created
    _Proc(""),                                                                 # Location permission refused
    _Proc("SSID=<redacted>\nBSSID=<redacted>"),
    _Proc(f"SSID={SSID}\n"),                                                   # BSSID missing
    _Proc("hello"),                                                            # wrong format
])
def test_macos_shortcut_problems_fail_closed(monkeypatch, tmp_path, no_ollama_http, shortcut):
    result, _ = _macos_probe(monkeypatch, shortcut)

    class Probes(WifiProbes):
        def wifi_association(self, device):
            if isinstance(result, Exception):
                raise result
            return result
    r = wireless_defender(tmp_path, Probes(interfaces=MAC_WIFI, routes=parse_netstat_defaults(NETSTAT_LAB)))
    c = by_name(r)["wifi_lab_hotspot_only"]
    assert not r["passed"] and not c["passed"] and c["critical"], c


def test_macos_shortcut_timeout_fails_closed(monkeypatch, tmp_path, no_ollama_http):
    import subprocess
    result, _ = _macos_probe(monkeypatch, subprocess.TimeoutExpired(["shortcuts"], 30))
    assert isinstance(result, subprocess.TimeoutExpired)
