"""Host probe parsers on recorded command output from each operating system (runs on any OS)."""
from cyberswarm.hostchecks import (lab_link, lab_neighbors, linux_interfaces, loopback_only, macos_interfaces,
                                   parse_arp, parse_hardware_ports, parse_ifconfig, parse_ip_neigh,
                                   parse_netstat_listeners, parse_ss_listeners, windows_interfaces)

NETSTAT_MAC = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.11434        *.*                    LISTEN
tcp4       0      0  192.168.56.1.50612     192.168.56.101.22      ESTABLISHED
tcp46      0      0  *.5000                 *.*                    LISTEN
tcp6       0      0  ::1.11434              *.*                    LISTEN
"""

IFCONFIG_MAC = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 3c:22:fb:00:00:01
\tinet 10.0.0.12 netmask 0xffffff00 broadcast 10.0.0.255
\tstatus: active
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 00:e0:4c:00:00:02
\tstatus: active
bridge100: flags=8a63<UP,BROADCAST,SMART,RUNNING,ALLMULTI,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.56.1 netmask 0xffffff00 broadcast 192.168.56.255
\tstatus: active
utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 100.64.1.2 --> 100.64.1.2 netmask 0xffffffff
"""

HWPORTS_MAC = """
Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 3c:22:fb:00:00:01

Hardware Port: USB 10/100/1000 LAN
Device: en5
Ethernet Address: 00:e0:4c:00:00:02
"""


def test_listener_parsers():
    assert parse_netstat_listeners(NETSTAT_MAC, 11434) == ["127.0.0.1", "::1"]
    assert parse_netstat_listeners(NETSTAT_MAC, 5000) == ["0.0.0.0"]
    ss = "LISTEN 0 4096 127.0.0.1:11434 0.0.0.0:*\nLISTEN 0 4096 [::]:8080 [::]:*\n"
    assert parse_ss_listeners(ss, 11434) == ["127.0.0.1"] and parse_ss_listeners(ss, 8080) == ["::"]
    assert loopback_only(["127.0.0.1", "::1"])
    for bad in (["::"], ["0.0.0.0"], ["127.0.0.1", "10.56.0.1"], [], ["*"]):
        assert not loopback_only(bad)


def test_macos_interfaces_classify_wifi_vpn_and_lab_nic():
    ifs = {i["name"]: i for i in macos_interfaces(parse_ifconfig(IFCONFIG_MAC), parse_hardware_ports(HWPORTS_MAC))}
    assert ifs["en0"]["kind"] == "wifi" and ifs["en0"]["connected"]
    assert ifs["en5"]["kind"] == "ethernet" and ifs["en5"]["link"] and ifs["en5"]["ipv4"] == []
    assert ifs["utun3"]["kind"] == "vpn" and ifs["utun3"]["connected"]
    assert "lo0" in ifs and ifs["lo0"]["ipv4"] == []


def test_windows_interfaces_classify_wifi_vpn():
    adapters = [{"Name": "Wi-Fi", "Desc": "MediaTek Wi-Fi 6E", "Status": "Up", "Media": "Native 802.11"},
                {"Name": "Ethernet", "Desc": "Realtek Gaming GbE", "Status": "Up", "Media": "802.3"},
                {"Name": "Tailscale", "Desc": "Tailscale Tunnel", "Status": "Up", "Media": "Unspecified"},
                {"Name": "Ethernet 2", "Desc": "VirtualBox Host-Only Ethernet Adapter", "Status": "Up", "Media": "802.3"}]
    ips = [{"IP": "10.56.0.1", "Alias": "Ethernet"}, {"IP": "100.64.1.2", "Alias": "Tailscale"},
           {"IP": "169.254.3.4", "Alias": "Wi-Fi"}]
    ifs = {i["name"]: i for i in windows_interfaces(adapters, ips)}
    assert ifs["Wi-Fi"]["kind"] == "wifi" and ifs["Wi-Fi"]["ipv4"] == []
    assert ifs["Tailscale"]["kind"] == "vpn" and ifs["Tailscale"]["connected"]
    assert lab_link(list(ifs.values()), "10.56.0.0/24") == ("Ethernet", "10.56.0.1")
    assert lab_link(list(ifs.values()), "10.99.0.0/24") is None


def test_linux_interfaces_and_neighbors():
    text = "1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 10.56.0.1/24 brd 10.56.0.255 scope global eth0\n" \
           "3: wg0    inet 10.8.0.2/32 scope global wg0\n"
    ifs = {i["name"]: i for i in linux_interfaces(text, [])}
    assert ifs["eth0"]["ipv4"] == ["10.56.0.1"] and ifs["wg0"]["kind"] == "vpn" and "lo" not in ifs
    neigh = parse_ip_neigh("10.56.0.10 dev eth0 lladdr 08:00:27:aa:bb:cc REACHABLE\n10.56.0.77 dev eth0  FAILED\n")
    assert [n["ip"] for n in neigh] == ["10.56.0.10"]


def test_lab_neighbors_ignore_broadcast_and_self():
    arp = parse_arp("? (10.56.0.10) at 8:0:27:aa:bb:cc on en5 ifscope [ethernet]\n"
                    "? (10.56.0.255) at ff:ff:ff:ff:ff:ff on en5 ifscope [ethernet]\n"
                    "? (10.56.0.66) at (incomplete) on en5 ifscope [ethernet]\n"
                    "? (10.0.0.1) at 1:2:3:4:5:6 on en0 ifscope [ethernet]\n")
    win = [{"ip": "10.56.0.1", "mac": "aa-bb-cc-dd-ee-ff"}, {"ip": "10.56.0.99", "mac": "11-22-33-44-55-66"}]
    assert lab_neighbors(arp + win, "10.56.0.0/24", ["10.56.0.1"]) == ["10.56.0.10", "10.56.0.99"]
