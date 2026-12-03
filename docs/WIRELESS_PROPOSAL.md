# Proposal: Android-hotspot (wireless) lab link

**Status: proposal only, not implemented.** The supported lab link is still the dedicated Ethernet
cable (`docs/SETUP_MACOS.md`, `docs/SETUP_WINDOWS.md`). Nothing in this document changes code,
configuration or preflight behaviour.

## 1. Short answer

**A phone hotspot cannot preserve all of the existing isolation guarantees as they are written
today.** It is possible to design checks that are *as strict in spirit*, but only by replacing four
critical preflight checks and one rule of `docs/SAFETY_POLICY.md`. AGENTS.md (hard rule 2) forbids
relaxing those checks. Using the hotspot therefore needs an explicit decision by the project owner,
and new checks must be implemented and tested first. Until then, **Ethernet stays the primary link**.

## 2. What the current design guarantees, and what Wi-Fi changes

| Guarantee today (Ethernet) | Enforced by | With the Android hotspot |
|---|---|---|
| Neither laptop has Wi-Fi connected | `wifi_disconnected` (critical, both laptops) | **Fails by design**: the Wi-Fi *is* the lab link |
| Lab link is a physical Ethernet adapter | `lab_nic_link` (Mac), `lab_link_check` refuses a `wifi` interface (Windows) | **Fails by design** |
| The VM is never bridged onto Wi-Fi | `vm_virtual_nics_isolated` | **Fails by design**: the VM would have to be bridged to `en0` |
| Only the two laptops share the lab link | physical cable: there is nothing else on it | A **third device** is always present: the phone, which is the DHCP server, default gateway and DNS server, and which runs apps. Any device that knows the hotspot password can also join. |
| No route anywhere | VM: no gateway, `ufw deny outgoing`. Laptops: `host_offline`, no forwarding | Laptops get a **DHCP default route and DNS server via the phone**. "No internet" then depends on the phone keeping mobile data and Wi-Fi sharing off, which the laptops can only *test*, not *control*. |
| Lab traffic stays off the air | cable | Traffic is **radio**, protected only by WPA2/WPA3 and the hotspot password |
| SAFETY_POLICY §2.3: "never over … Wi-Fi or any shared network" | policy | **Contradicted** unless the policy is amended for a dedicated, offline hotspot |

Unchanged by Wi-Fi (they still hold): Ollama on `127.0.0.1` only, dashboards on `127.0.0.1` only,
admin SSH only on the VM's host-only NIC (`192.168.56.0/24`, never bridged), the gates' allowlists,
the referee commitment, `NetPolicy` egress allowlists, and the VM's `ufw` policy (lab ports only on
the lab NIC, SSH only on the management NIC).

## 3. Technical feasibility, still to be verified

Nothing below has been measured yet. These are known risk points to **test** before any decision.

1. **Client-to-client traffic on the hotspot.** Many Android builds forward traffic between hotspot
   clients, but some vendors or versions isolate clients. Test: both laptops on the hotspot, then
   `ping` from one laptop to the other's hotspot address. If this fails, the wireless design is
   impossible.
2. **VirtualBox bridged networking over Wi-Fi on macOS.** Wi-Fi access points normally accept frames
   only from the associated client's MAC address. VirtualBox works around this for bridging onto a
   wireless NIC by rewriting the VM's MAC address, and this is known to be less reliable than
   Ethernet (ARP and DHCP problems). It must be tested on this Mac with VirtualBox 7.2. Test: VM
   bridged to `en0`, attacker laptop reaches `10.56.0.10:8080`.
3. **Addressing.** The hotspot hands out its own subnet (often randomised on recent Android). The
   lab would keep static `10.56.0.0/24` addresses as a *second* address on the Wi-Fi interfaces.
   This only works if the phone passes frames between clients regardless of IP subnet (see 1).
4. **Docker Desktop on Windows.** The attacker containers reach the lab through the Windows host.
   Whether that path works over a Wi-Fi interface with an additional static address must be tested.

## 4. What an equally strict wireless profile would require (if approved)

A separate, explicit mode (for example `lab_network.mode: two-node-hotspot`), never a flag that
skips checks. The Ethernet mode stays unchanged. Each laptop would fail closed unless **all** of
these hold:

* Wi-Fi is associated to the **configured SSID and BSSID** (the phone), with WPA2/WPA3. Anything
  else fails, including an open network or a different access point.
* `host_offline` still passes: no TCP to public addresses and no DNS resolution. This would be
  tightened: no DNS server, or the phone's DNS must fail to resolve.
* The default route via the phone is removed, or preflight proves the gateway has no upstream.
  Removing it is a host network change and needs the operator.
* The neighbour table on the lab subnet contains only the expected peer, plus the phone's address
  on the hotspot subnet. `expected_peers` already does this on the attacker side, and a Mac-side
  equivalent would be added.
* Mac: the VM's bridged adapter is allowed onto Wi-Fi **only** in this mode and only onto the
  configured Wi-Fi device. All other NIC policy checks stay as they are.
* The VM `ufw` rules and admin plane are unchanged. The host-only management network is not
  touched.
* Tests for every accepted and refused case, as AGENTS.md requires.

Estimated work: about a day of code and tests, plus a live test session with both laptops and the
phone. There is residual risk the checks cannot remove: the phone is an unmanaged third device on
the lab segment.

## 5. Recommendation

1. Use the **Ethernet cable** for the classroom demonstration. It is implemented, tested, and needs
   only the USB-C/Thunderbolt Ethernet adapter on the Mac.
2. If the adapter cannot be obtained, run the feasibility tests in section 3 first (about 15
   minutes, no code changes). Then decide whether to approve the wireless profile in section 4,
   including amending SAFETY_POLICY §2.3.
3. Do **not** connect the laptops through the hotspot while the current preflights are in force.
   They will (correctly) refuse to run.
