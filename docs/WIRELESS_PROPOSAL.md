# Android hotspot as the lab link

**Decision (2026-12-03):** the classroom demonstration uses a dedicated Android hotspot. The Ethernet
design stays in the code and documentation as the fallback.

**Implementation status:** the hotspot-specific preflight checks in §6 are **not implemented**.
Today, in two-node mode, a laptop with connected Wi-Fi **fails preflight** (`wifi_disconnected`), and
the VM may not be bridged onto Wi-Fi. No agent starts. This is intentional fail-closed behaviour, and
it stays until the §6 checks are approved, implemented and tested. The validation steps in §5 can run
with the current code.

## 1. Design: the phone is only a wireless switch

| Host | Interface | Address | Gateway / DNS |
|---|---|---|---|
| Android phone | hotspot: WPA3 (or WPA2-AES), long random passphrase, mobile data **off**, Wi-Fi sharing **off**, "turn off hotspot automatically" **off** | its own DHCP subnet, **not used** | — |
| Windows laptop | Wi-Fi, manual IPv4 | `10.56.0.1/24` | none / none |
| MacBook | Wi-Fi in macOS network *Location* "CyberSwarm Lab" | IPv4 off (or `10.56.0.2/24` if VirtualBox needs it, see §4) | none |
| Defender VM | adapter 2, bridged to the Mac's Wi-Fi **only after §5 passes**; static via `vm_setup.sh` | `10.56.0.10/24` | none / none |

No lab host has a route through the phone. Even if mobile data were switched on, no laptop and no VM
would gain an internet path. The VM side is identical to the Ethernet design: `vm_setup.sh` does not
change, and only VirtualBox's bridge target differs. After the demonstration, revert the laptops:
Windows Wi-Fi → DHCP; macOS Location → "Automatic".

## 2. Guarantees that are preserved

| Guarantee | How it holds over the hotspot |
|---|---|
| Laptops and VM cannot reach the internet | no gateway, no DNS; `host_offline` probes; VM ufw `deny outgoing` |
| Attack traffic only to the synthetic VM | container firewall (target only); referee attestation; plus SSID + target-MAC pinning (§6) |
| VM admin SSH unreachable from the attacker laptop | ufw: SSH only on the management NIC (unchanged) |
| Ollama, laptop SSH and dashboards not exposed | Ollama loopback-only check; no SSH server check; dashboards bound to 127.0.0.1 in code |
| LLM decisions, gates, verification, stopping criteria, logs | unchanged; independent of the link |

## 3. Guarantees that cannot be fully maintained over a hotspot

These are inherent to radio and to a third device. They are **weaker** than with the cable. Each one
has a mitigation, but none can be eliminated.

| Ethernet guarantee | What happens over the hotspot | Mitigation (residual risk) |
|---|---|---|
| **Physical isolation**: the cable reaches only the two laptops | Every device in the room receives the radio signal and can try to join. Privacy now rests only on WPA2/WPA3 and the secrecy of the passphrase. | WPA3 or WPA2-AES with a long random passphrase that is never shown to the class; check the phone's client list before the run; unexpected peers fail preflight (§6). Residual: someone who learns the passphrase can join. |
| **No third device on the segment** | The phone is an active router (DHCP, NAT, cellular modem) whose settings CyberSwarm cannot inspect. | Lab hosts use a subnet the phone does not serve, with no gateway; offline probes at start. Residual: the phone can still see all lab traffic. |
| **Isolation is static for the whole run** | Someone could enable mobile data or Wi-Fi sharing on the phone during a run. A cable cannot silently gain an uplink. | No lab host routes via the phone, so this gives no internet path. Preflight probes only at start; a periodic re-check (§6, optional) would stop the run. |
| **Network identity verifiable in software on both laptops** | Recent macOS restricts reading the Wi-Fi network name (SSID) from the command line, so the Mac cannot prove which network it joined. | Only the Windows laptop, which originates all lab traffic, pins the SSID. The Mac relies on: no default route, only lab addresses, offline probes. |
| **Target bound to a physical port** | VirtualBox Wi-Fi bridging sends the VM's frames with the **Mac's** MAC address, so MAC pinning identifies the Mac, not the VM. A device holding the passphrase could spoof ARP. | Referee attestation (CyberSwarm protocol) and passphrase secrecy. Residual: spoofing needs deliberate attack by an insider who knows the passphrase. |
| **Mac has no address on the lab link** | Holds only if VirtualBox bridges over Wi-Fi with the Mac's IPv4 off. Otherwise the Mac needs `10.56.0.2` and becomes reachable from the attacker laptop. | Only loopback-bound services and no SSH server (both checked). Residual: the Mac is reachable at the IP level. |
| **Availability** (not isolation) | Radio interference, the phone sleeping or turning the hotspot off. | Keep the phone charged and awake, disable auto-off. A dropped link stops the attackers (`lab_link_lost`) and the defender (`vm_unreachable`): fail closed. |

## 4. Unknowns that only the hardware can answer

1. **Client-to-client forwarding:** some Android builds isolate hotspot clients.
2. **VirtualBox bridging over the Mac's Wi-Fi:** documented for IPv4/IPv6. Whether it works with the
   Mac's IPv4 off is unverified.
3. **The phone's behaviour with mobile data off:** whether the hotspot stays up, and whether it
   offers any route.

## 5. Independent validation (before the VM touches the wireless network)

Use only the two laptops and the phone. The VM's adapter 2 stays **"Not attached" with the cable
disconnected**. These steps send only ICMP pings between your own laptops; they send no attack
traffic, start no swarm and touch no game port.

| # | Step | Pass criterion |
|---|---|---|
| V1 | Phone set as in §1 | settings confirmed on the phone |
| V2 | Windows Wi-Fi → `10.56.0.1/24`; Mac Location "CyberSwarm Lab" with Wi-Fi manual `10.56.0.2/24`, router empty (temporary); both join the hotspot | both connected; the phone's client list shows exactly the two laptops |
| V3 | No internet: `uv run python -m cyberswarm attacker preflight` (Windows) and `uv run python -m cyberswarm defender preflight` (Mac) | `host_offline` PASS on both. `wifi_disconnected` FAILS by design, so overall FAILED is expected. |
| V4 | Peer-to-peer: Windows `ping 10.56.0.2`; Mac `ping 10.56.0.1` | replies both ways (no client isolation) |
| V5 | Only if V1–V4 pass, and after the §6 checks exist: VM off → adapter 2 bridged to `en0` → VM on → Windows `ping 10.56.0.10` | replies. If not, retry with the Mac keeping `10.56.0.2`. If it still fails, VirtualBox Wi-Fi bridging does not work on this Mac. |

If V4 fails and the phone has no client-isolation setting, the hotspot cannot be used.

## 6. Checks the hotspot needs (requires approval; not implemented)

1. Config: `lab_network.link: ethernet | wireless`, plus `wifi_ssid` and `target_mac`. The default
   stays `ethernet`.
2. Preflight in wireless mode:
   * replace `wifi_disconnected` with `wifi_is_lab_link` (Windows: SSID = `wifi_ssid`; both laptops:
     the Wi-Fi interface carries only the lab address, there is no default route, and no other uplink
     or VPN is up);
   * make `lab_link_neighbors` critical;
   * add `target_mac_pinned`;
   * VM NIC policy: allow bridging only onto the configured Wi-Fi device.
3. Optional: re-run the offline probe in the existing stop watchdog during a run.
4. Pass and fail tests for every new check.

Without these checks the preflight refuses the hotspot. That is the correct behaviour: the
classroom demonstration over the hotspot **cannot start** until they are approved and implemented.
