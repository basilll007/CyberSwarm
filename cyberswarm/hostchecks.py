"""Read-only host probes for the offline preflight (Windows, macOS, Linux).

Every probe only *reads* system state. Parsers are pure functions so they can be unit-tested on
any OS with recorded command output. `HostProbes` gathers the raw data; tests replace it.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .platform_support import IS_MACOS, IS_WINDOWS, lines, powershell, run

INTERNET_TCP_PROBES = [("1.1.1.1", 443), ("8.8.8.8", 53), ("8.8.8.8", 443), ("9.9.9.9", 443),
                       ("208.67.222.222", 443)]
DNS_PROBES = ["example.com", "github.com", "ollama.com"]
VPN_RE = re.compile(r"tailscale|wireguard|zerotier|openvpn|tap-windows|wintun|anyconnect|globalprotect|"
                    r"fortinet|forticlient|nordlynx|protonvpn|mullvad|cloudflare warp|pangp|juniper|pulse secure",
                    re.I)
POSIX_VPN_IF_RE = re.compile(r"^(utun|ipsec|ppp|tun|tap|wg|tailscale|zt)\d*")

# Dedicated lab NIC (defender, macOS). Only a real Ethernet hardware port may carry the lab link. The
# rules below fail closed: an interface that cannot be shown to be a physical Ethernet adapter is refused.
MACOS_ETHERNET_DEVICE_RE = re.compile(r"^en\d+$")      # bridge*, utun*, awdl*, llw*, ap*, anpi*, vmenet*, ... excluded
MACOS_NON_ETHERNET_PORT_RE = re.compile(
    r"wi-?fi|airport|bluetooth|bridge|^thunderbolt \d+$|iphone|ipad|firewire|modem|vpn|vlan|bond", re.I)
# Internal T2 / Apple silicon host-controller link ("iBridge"): same MAC on every such Mac, no hardware port.
MACOS_INTERNAL_MACS = {"ac:de:48:00:11:22"}
WINDOWS_VIRTUAL_NIC_RE = re.compile(r"hyper-v|vethernet|virtualbox|vmware|tap-|loopback|npcap|bluetooth|"
                                    r"wan miniport|virtual", re.I)


# ============================================================================ parsers
def _as_list(data: Any) -> List[Dict[str, Any]]:
    if data is None:
        return []
    return data if isinstance(data, list) else [data]


def parse_ps_json(text: str) -> List[Dict[str, Any]]:
    text = (text or "").strip()
    return _as_list(json.loads(text)) if text else []


def parse_netstat_listeners(text: str, port: int) -> List[str]:
    """macOS `netstat -an -p tcp`: 'tcp4 0 0 127.0.0.1.11434 *.* LISTEN' -> ['127.0.0.1']."""
    out = []
    for line in (text or "").splitlines():
        cols = line.split()
        if len(cols) < 6 or not cols[0].startswith("tcp") or cols[-1] != "LISTEN":
            continue
        addr, _, p = cols[3].rpartition(".")
        if p == str(port):
            out.append("0.0.0.0" if addr == "*" else addr)
    return sorted(set(out))


def parse_ss_listeners(text: str, port: int) -> List[str]:
    """Linux `ss -Htln`: 'LISTEN 0 4096 127.0.0.1:11434 0.0.0.0:*' -> ['127.0.0.1']."""
    out = []
    for line in (text or "").splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        addr, _, p = cols[3].rpartition(":")
        if p == str(port):
            out.append(addr.strip("[]").split("%")[0] or "*")
    return sorted(set(out))


def loopback_only(addresses: Iterable[str]) -> bool:
    addrs = list(addresses)
    if not addrs:
        return False
    for a in addrs:
        try:
            if not ipaddress.ip_address(a).is_loopback:
                return False
        except ValueError:
            return False
    return True


def parse_ifconfig(text: str) -> Dict[str, Dict[str, Any]]:
    """macOS `ifconfig` -> {iface: {"ipv4": [...], "active": bool, "up": bool}}."""
    ifaces: Dict[str, Dict[str, Any]] = {}
    cur = None
    for line in (text or "").splitlines():
        m = re.match(r"^([A-Za-z0-9]+): flags=[0-9A-Fa-f]+<([^>]*)>", line)  # flags are hex, e.g. 8a63
        if m:
            cur = m.group(1)
            ifaces[cur] = {"ipv4": [], "active": False, "up": "UP" in m.group(2).split(","), "ether": "",
                           "members": []}
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith("inet "):
            ifaces[cur]["ipv4"].append(s.split()[1])
        elif s.startswith("ether "):
            ifaces[cur]["ether"] = s.split()[1].lower()
        elif s.startswith("member:"):
            ifaces[cur]["members"].append(s.split()[1])
        elif s.startswith("status:"):
            ifaces[cur]["active"] = s.split(":", 1)[1].strip() == "active"
    return ifaces


def macos_not_physical_ethernet(name: str, info: Dict[str, Any], port: str, bridged: Iterable[str]) -> str:
    """Why `name` is NOT a physical Ethernet adapter usable as the dedicated lab NIC ('' if it is)."""
    mac = (info.get("ether") or "").lower()
    if not MACOS_ETHERNET_DEVICE_RE.match(name):
        return f"'{name}' is a virtual or non-Ethernet interface"
    if mac in MACOS_INTERNAL_MACS:
        return f"'{name}' is the internal T2/host-controller link (ether {mac}), not an Ethernet adapter"
    if not port:
        return f"'{name}' is not a hardware network port (networksetup -listallhardwareports)"
    if MACOS_NON_ETHERNET_PORT_RE.search(port):
        return f"'{name}' is the '{port}' port, not an Ethernet adapter"
    if name in set(bridged):
        return f"'{name}' is a member of a software bridge"
    try:
        if int(mac.split(":")[0], 16) & 0x02:
            return f"'{name}' has a locally administered (virtual) MAC address {mac}"
    except ValueError:
        return f"'{name}' has no hardware MAC address"
    return ""


def parse_hardware_ports(text: str) -> Dict[str, str]:
    """macOS `networksetup -listallhardwareports` -> {device: hardware port name}."""
    result, port = {}, None
    for line in (text or "").splitlines():
        if line.startswith("Hardware Port:"):
            port = line.split(":", 1)[1].strip()
        elif line.startswith("Device:") and port:
            result[line.split(":", 1)[1].strip()] = port
            port = None
    return result


def parse_arp(text: str) -> List[Dict[str, str]]:
    """macOS/BSD `arp -an`: '? (10.56.0.10) at 8:0:27:aa:bb:cc on en5 ifscope [ethernet]'."""
    out = []
    for line in (text or "").splitlines():
        m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+|\(incomplete\)) on (\S+)", line)
        if m and m.group(2) != "(incomplete)":
            out.append({"ip": m.group(1), "mac": m.group(2), "iface": m.group(3)})
    return out


def parse_ip_neigh(text: str) -> List[Dict[str, str]]:
    out = []
    for line in (text or "").splitlines():
        cols = line.split()
        if len(cols) >= 5 and "lladdr" in cols and cols[-1] not in ("FAILED", "INCOMPLETE"):
            out.append({"ip": cols[0], "mac": cols[cols.index("lladdr") + 1], "iface": cols[cols.index("dev") + 1]})
    return out


REDACTED_RE = re.compile(r"redacted|^\s*$", re.I)
# Default routes that never carry traffic off this computer: interface-scoped ("I" flag) defaults that
# macOS adds for its own system tunnels (utunN, link-local) and for VirtualBox host-only vmnet bridges.
MACOS_HARMLESS_SCOPED_DEFAULT_IF_RE = re.compile(r"^(utun\d+|bridge1\d\d)$")


def _clean_bssid(value: str) -> str:
    parts = (value or "").strip().lower().replace("-", ":").split(":")
    if len(parts) != 6:
        return ""
    try:
        return ":".join(f"{int(p, 16):02x}" for p in parts)
    except ValueError:
        return ""


def parse_ipconfig_summary(text: str) -> Dict[str, str]:
    """macOS `ipconfig getsummary <dev>` -> {ssid, bssid, security}. macOS 14.4+ prints '<redacted>' for
    SSID/BSSID unless they may be shown; such values are returned as '' (the caller fails closed)."""
    out = {"ssid": "", "bssid": "", "security": ""}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(SSID|BSSID|Security)\s*:\s*(.*?)\s*$", line)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2)
        if REDACTED_RE.search(val):
            val = ""
        out[key] = _clean_bssid(val) if key == "bssid" else val
    return out


# macOS 14.4+ hides SSID/BSSID from command-line tools. Apple's supported way to read them is the Shortcuts
# "Get Network Details" action (it asks for Location permission once). The operator creates this shortcut once
# (docs/WIRELESS_PROPOSAL.md, "Reading the network name"); it must output two lines: SSID=<name> and BSSID=<mac>.
MACOS_WIFI_SHORTCUT = "CyberSwarm Wi-Fi"


def parse_shortcut_wifi(text: str) -> Dict[str, str]:
    """Output of the 'CyberSwarm Wi-Fi' shortcut -> {ssid, bssid}; missing or redacted values are ''."""
    out = {"ssid": "", "bssid": ""}
    for line in (text or "").splitlines():
        key, sep, val = line.partition("=")
        key, val = key.strip().lower(), val.strip()
        if not sep or key not in out or REDACTED_RE.search(val):
            continue
        out[key] = _clean_bssid(val) if key == "bssid" else val
    return out


def parse_netsh_wlan(text: str) -> List[Dict[str, str]]:
    """Windows `netsh wlan show interfaces` (English) -> [{name, state, ssid, bssid, security}]."""
    rows: List[Dict[str, str]] = []
    cur: Optional[Dict[str, str]] = None
    for line in (text or "").splitlines():
        m = re.match(r"^\s*([A-Za-z][A-Za-z ]*?)\s*:\s(.*?)\s*$", line)
        if not m:
            continue
        key, val = m.group(1).strip().lower(), m.group(2)
        if key == "name":
            cur = {"name": val, "state": "", "ssid": "", "bssid": "", "security": ""}
            rows.append(cur)
        elif cur is None:
            continue
        elif key == "state":
            cur["state"] = val.lower()
        elif key == "ssid":
            cur["ssid"] = val
        elif key in ("bssid", "ap bssid"):
            cur["bssid"] = _clean_bssid(val)
        elif key == "authentication":
            cur["security"] = val
    return rows


def secure_wifi(security: str) -> bool:
    """WPA2 or WPA3 only; open, WEP and WPA(1) networks are refused."""
    s = (security or "").upper().replace("-", "_").replace(" ", "_")
    return bool(re.search(r"WPA2|WPA3|SAE", s)) and not re.search(r"OPEN|WEP|NONE", s)


def parse_netstat_defaults(text: str) -> List[Dict[str, str]]:
    """macOS `netstat -rn` -> every default route [{gateway, flags, iface}] (IPv4 and IPv6)."""
    out = []
    for line in (text or "").splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[0] == "default":
            out.append({"gateway": cols[1], "flags": cols[2], "iface": cols[3]})
    return out


def offending_default_routes(routes: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Default routes that could carry traffic off this computer (everything except macOS
    interface-scoped defaults of system tunnels and host-only bridges)."""
    bad = []
    for r in routes:
        scoped = "I" in (r.get("flags") or "")
        if scoped and MACOS_HARMLESS_SCOPED_DEFAULT_IF_RE.match(r.get("iface") or ""):
            continue
        bad.append(r)
    return bad


def lab_neighbors(neighbors: List[Dict[str, str]], subnet: str, own_ips: Iterable[str]) -> List[str]:
    net = ipaddress.IPv4Network(subnet)
    own = set(own_ips)
    found = set()
    for n in neighbors:
        try:
            ip = ipaddress.IPv4Address(n["ip"])
        except ValueError:
            continue
        if ip in net and ip not in (net.network_address, net.broadcast_address) and str(ip) not in own:
            mac = (n.get("mac") or "").lower().replace("-", ":")
            if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                continue
            found.add(str(ip))
    return sorted(found, key=ipaddress.IPv4Address)


# ============================================================================ network probes
def tcp_probe(host: str, port: int, timeout: float = 3.0) -> Dict[str, Any]:
    t0 = time.time()
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return {"target": f"{host}:{port}", "reachable": True, "elapsed_s": round(time.time() - t0, 2)}
    except OSError as exc:
        return {"target": f"{host}:{port}", "reachable": False, "error": exc.__class__.__name__,
                "elapsed_s": round(time.time() - t0, 2)}


def dns_probe(name: str, timeout: float = 5.0) -> Dict[str, Any]:
    result: Dict[str, Any] = {"name": name, "resolved": False}

    def worker():
        try:
            result["addresses"] = sorted({i[4][0] for i in socket.getaddrinfo(name, 443)})
            result["resolved"] = True
        except OSError as exc:
            result["error"] = exc.__class__.__name__

    th = threading.Thread(target=worker, daemon=True)
    th.start()
    th.join(timeout)
    if th.is_alive():
        result["error"] = "timeout"
    return result


def internet_probe(timeout: float = 3.0) -> Dict[str, Any]:
    with ThreadPoolExecutor(max_workers=8) as pool:
        tcp = list(pool.map(lambda hp: tcp_probe(hp[0], hp[1], timeout), INTERNET_TCP_PROBES))
        dns = list(pool.map(dns_probe, DNS_PROBES))
    reachable = any(t["reachable"] for t in tcp) or any(d["resolved"] for d in dns)
    return {"internet_reachable": reachable, "tcp": tcp, "dns": dns}


# ============================================================================ host facts
class ProbeFailed(RuntimeError):
    """A host query did not run correctly. Never read as "nothing found": the check fails."""


def checked(proc, what: str):
    if proc.returncode != 0:
        raise ProbeFailed(f"{what} failed (exit {proc.returncode}): {(proc.stderr or '').strip()[:200]}")
    return proc


# "No matching objects" is the only error that means "none"; anything else (e.g. a missing cmdlet) fails.
PS_NONE_OK = ('try {{ {cmd} }} catch {{ if ($_.FullyQualifiedErrorId -like "CmdletizationQuery_NotFound*") '
              '{{ exit 0 }} else {{ [Console]::Error.WriteLine($_); exit 3 }} }}')


class HostProbes:
    """Raw, read-only host facts. Each method returns plain data; tests substitute a fake."""

    def internet(self) -> Dict[str, Any]:
        return internet_probe()

    def listeners(self, port: int) -> List[str]:
        if IS_WINDOWS:
            cmd = (f"Get-NetTCPConnection -LocalPort {int(port)} -State Listen -ErrorAction Stop | "
                   "Select-Object -ExpandProperty LocalAddress")
            out = checked(powershell(PS_NONE_OK.format(cmd=cmd)), "Get-NetTCPConnection")
            return sorted(set(lines(out.stdout)))
        if IS_MACOS:
            return parse_netstat_listeners(checked(run(["netstat", "-an", "-p", "tcp"]), "netstat").stdout, port)
        return parse_ss_listeners(checked(run(["ss", "-Htln"]), "ss").stdout, port)

    def ip_forwarding(self) -> List[str]:
        """Interfaces (or 'system') that forward IPv4 packets."""
        if IS_WINDOWS:
            out = checked(powershell("Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop | Where-Object "
                                     "Forwarding -eq 'Enabled' | Select-Object -ExpandProperty InterfaceAlias"),
                          "Get-NetIPInterface")
            return lines(out.stdout)
        if IS_MACOS:
            value = checked(run(["sysctl", "-n", "net.inet.ip.forwarding"]), "sysctl").stdout.strip()
        else:
            value = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()  # OSError -> check fails
        if value not in ("0", "1"):
            raise ProbeFailed(f"unexpected IP forwarding value {value!r}")
        return ["system"] if value == "1" else []

    def interfaces(self) -> List[Dict[str, Any]]:
        """[{name, description, kind: wifi|vpn|ethernet|other, connected, ipv4: [...]}]"""
        if IS_WINDOWS:
            ad = parse_ps_json(checked(powershell(
                "Get-NetAdapter -ErrorAction Stop | Select-Object @{n='Name';e={\"$($_.Name)\"}},"
                "@{n='Desc';e={\"$($_.InterfaceDescription)\"}},@{n='Status';e={\"$($_.Status)\"}},"
                "@{n='Media';e={\"$($_.PhysicalMediaType)\"}} | ConvertTo-Json -Compress"), "Get-NetAdapter").stdout)
            ips = parse_ps_json(checked(powershell(
                "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Select-Object "
                "@{n='IP';e={\"$($_.IPAddress)\"}},@{n='Alias';e={\"$($_.InterfaceAlias)\"}} | "
                "ConvertTo-Json -Compress"), "Get-NetIPAddress").stdout)
            return windows_interfaces(ad, ips)
        if IS_MACOS:
            hw = parse_hardware_ports(checked(run(["networksetup", "-listallhardwareports"]), "networksetup").stdout)
            return macos_interfaces(parse_ifconfig(checked(run(["ifconfig"]), "ifconfig").stdout), hw)
        return linux_interfaces(checked(run(["ip", "-4", "-o", "addr", "show"]), "ip addr").stdout,
                                [p.parent.name for p in Path("/sys/class/net").glob("*/wireless")],
                                [p.parent.name for p in Path("/sys/class/net").glob("*/device")])

    def default_routes(self) -> List[Dict[str, str]]:
        """Every IPv4/IPv6 default route of this computer: [{gateway, flags, iface}]."""
        if IS_WINDOWS:
            cmd = ("Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction Stop | Select-Object "
                   "@{n='gateway';e={\"$($_.NextHop)\"}},@{n='iface';e={\"$($_.InterfaceAlias)\"}} | "
                   "ConvertTo-Json -Compress")
            rows = parse_ps_json(checked(powershell(PS_NONE_OK.format(cmd=cmd)), "Get-NetRoute").stdout)
            return [{"gateway": r.get("gateway", ""), "flags": "", "iface": r.get("iface", "")} for r in rows]
        if IS_MACOS:
            return parse_netstat_defaults(checked(run(["netstat", "-rn"]), "netstat -rn").stdout)
        rows = []
        for fam in ("-4", "-6"):
            for line in lines(checked(run(["ip", fam, "route", "show", "default"]), "ip route").stdout):
                cols = line.split()
                rows.append({"gateway": cols[cols.index("via") + 1] if "via" in cols else "",
                             "flags": "", "iface": cols[cols.index("dev") + 1] if "dev" in cols else ""})
        return rows

    def wifi_association(self, device: str) -> Dict[str, str]:
        """{ssid, bssid, security} of the Wi-Fi network `device` is associated with. Raises ProbeFailed
        when the operating system does not reveal them (the check then fails closed)."""
        if IS_WINDOWS:
            out = checked(run(["netsh", "wlan", "show", "interfaces"]), "netsh wlan show interfaces").stdout
            row = next((r for r in parse_netsh_wlan(out) if r["name"] == device), None)
            if row is None:
                raise ProbeFailed(f"netsh did not report the Wi-Fi interface '{device}' (Windows 11 24H2+: "
                                  "Location services must be on for desktop apps)")
            if row["state"] != "connected":
                raise ProbeFailed(f"Wi-Fi interface '{device}' is {row['state'] or 'not connected'}")
            return {k: row[k] for k in ("ssid", "bssid", "security")}
        if IS_MACOS:
            info = parse_ipconfig_summary(checked(run(["ipconfig", "getsummary", device]), "ipconfig").stdout)
            if not (info["ssid"] and info["bssid"]):  # hidden by macOS: ask the operator's Shortcuts shortcut
                proc = run(["shortcuts", "run", MACOS_WIFI_SHORTCUT, "--output-path", "-",
                            "--output-type", "public.plain-text"], timeout=30)
                checked(proc, f"shortcut '{MACOS_WIFI_SHORTCUT}' (create it as described in docs/WIRELESS_PROPOSAL.md)")
                info.update(parse_shortcut_wifi(proc.stdout))
            return info
        raise ProbeFailed("Wi-Fi association is only read on Windows and macOS")

    def neighbors(self) -> List[Dict[str, str]]:
        if IS_WINDOWS:
            rows = parse_ps_json(powershell(
                "Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object "
                "{ \"$($_.State)\" -in 'Reachable','Stale','Delay','Probe' } | Select-Object "
                "@{n='ip';e={\"$($_.IPAddress)\"}},@{n='mac';e={\"$($_.LinkLayerAddress)\"}},"
                "@{n='iface';e={\"$($_.InterfaceAlias)\"}} | ConvertTo-Json -Compress").stdout)
            return [{"ip": r.get("ip", ""), "mac": r.get("mac", ""), "iface": r.get("iface", "")} for r in rows]
        if IS_MACOS:
            return parse_arp(run(["arp", "-an"]).stdout)
        return parse_ip_neigh(run(["ip", "neigh"]).stdout)


def windows_interfaces(adapters: List[Dict[str, Any]], ips: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_alias: Dict[str, List[str]] = {}
    for r in ips:
        by_alias.setdefault(r.get("Alias", ""), []).append(r.get("IP", ""))
    out = []
    for a in adapters:
        name, desc, media = a.get("Name", ""), a.get("Desc", ""), a.get("Media", "")
        kind = ("vpn" if VPN_RE.search(f"{name} {desc}") else
                "wifi" if "802.11" in media or re.search(r"wi-?fi|wireless|wlan", f"{name} {desc}", re.I) else
                "ethernet" if "802.3" in media else "other")
        up = a.get("Status") == "Up"
        physical = kind == "ethernet" and not WINDOWS_VIRTUAL_NIC_RE.search(f"{name} {desc}")
        out.append({"name": name, "description": desc, "kind": kind, "connected": up, "link": up,
                    "ipv4": [ip for ip in by_alias.get(name, []) if not ip.startswith("169.254.")],
                    "physical_ethernet": physical,
                    "not_physical_reason": "" if physical else f"'{name}' is not a physical Ethernet adapter"})
    return out


def macos_interfaces(ifaces: Dict[str, Dict[str, Any]], hardware: Dict[str, str]) -> List[Dict[str, Any]]:
    out = []
    bridged = [m for info in ifaces.values() for m in info.get("members", [])]
    for name, info in ifaces.items():
        port = hardware.get(name, "")
        kind = ("wifi" if re.search(r"wi-?fi|airport", port, re.I) else
                "vpn" if POSIX_VPN_IF_RE.match(name) else
                "ethernet" if port else "other")
        ipv4 = [ip for ip in info["ipv4"] if not ip.startswith(("127.", "169.254."))]
        connected = bool(ipv4) and (info.get("active") or kind == "vpn")
        why = macos_not_physical_ethernet(name, info, port, bridged)
        out.append({"name": name, "description": port, "kind": kind, "connected": connected,
                    "link": bool(info.get("active")), "ipv4": ipv4,
                    "physical_ethernet": not why, "not_physical_reason": why})
    return out


def linux_interfaces(ip_addr_text: str, wireless: List[str],
                     physical: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    ifaces: Dict[str, List[str]] = {}
    for line in (ip_addr_text or "").splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[2] == "inet":
            ifaces.setdefault(cols[1], []).append(cols[3].split("/")[0])
    out = []
    for name, ips in ifaces.items():
        if name == "lo":
            continue
        kind = "wifi" if name in wireless else "vpn" if POSIX_VPN_IF_RE.match(name) else "ethernet"
        phys = kind == "ethernet" and name in (physical or [])
        out.append({"name": name, "description": "", "kind": kind, "connected": bool(ips), "link": bool(ips),
                    "ipv4": ips, "physical_ethernet": phys,
                    "not_physical_reason": "" if phys else f"'{name}' is not a physical Ethernet device"})
    return out


def lab_link(interfaces: List[Dict[str, Any]], subnet: str) -> Optional[Tuple[str, str]]:
    net = ipaddress.IPv4Network(subnet)
    for i in interfaces:
        for ip in i["ipv4"]:
            try:
                if ipaddress.IPv4Address(ip) in net:
                    return i["name"], ip
            except ValueError:
                continue
    return None
