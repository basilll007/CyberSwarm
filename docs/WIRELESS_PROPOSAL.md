# Proposal: `two-node-wireless` mode (dedicated offline Android hotspot)

**Status (2026-12-03): implemented as a separate, opt-in mode and validated with synthetic fixtures
and read-only probes on the Mac. It is not validated on the two laptops yet and not approved for
agent runs.** The wired `two-node` mode (cable) is unchanged and remains the fallback.
`docs/SAFETY_POLICY.md` is unchanged. §6 has the amendment the project owner would have to adopt
before any agent runs over the hotspot.

The professor requires an isolated laboratory without internet access; Ethernet itself is not
required. This mode tries to give the same guarantees over a phone hotspot. It does not trust the
phone for any of them.

## 1. Short answer

* **Can the hotspot keep every existing guarantee?** It can keep all of them except one: "lab traffic
  never crosses a shared or radio medium". The rest hold, either unchanged or through stricter
  replacement checks (§2). The remaining residual risk is the phone itself (§3).
* **Does disabling mobile data prove isolation?** No, and this design never relies on it. Neither
  laptop has a default route or a DNS server and the VM has none either, so they cannot use the phone
  as a gateway even if it had one. Preflight then *measures* that the laptop is offline.
* **Is it feasible?** That is unknown until both laptops are tested (§5). The two open questions are
  whether the phone forwards traffic between its clients and whether VirtualBox bridging over a
  MacBook's Wi-Fi works reliably.

## 2. Guarantees: wired mode vs. wireless mode

| Guarantee | `two-node` (cable) | `two-node-wireless` |
|---|---|---|
| Laptop has no internet (TCP + DNS probes) | `host_offline` | **unchanged** (`host_offline`, critical) |
| Laptop cannot route anywhere | Wi-Fi off; no internet uplink | **new** `no_default_route` (critical): no IPv4/IPv6 default route at all. The Wi-Fi adapter is configured with no router and no DNS, so the phone is never a gateway |
| Lab link is only the lab link | `wifi_disconnected`, physical Ethernet NIC | **replaced** by `wifi_lab_hotspot_only` (critical): Wi-Fi associated to the configured hotspot **SSID and BSSID**, WPA2/WPA3 only, and no other Wi-Fi connected. **If the OS hides the SSID/BSSID, the check fails** |
| Attacker lab address | static, on Ethernet | static `10.56.0.1/24` on the configured Wi-Fi adapter, and **no other address on it** (no DHCP lease from the phone) |
| Mac is not on the lab link | `lab_nic_unaddressed` (warning) | `lab_nic_unaddressed` is **critical**: IPv4 off on the Mac's Wi-Fi; only the VM is on the link |
| No unknown host on the lab subnet | `lab_link_neighbors` (warning) | **critical**, and it blocks every packet to the target when it fails |
| VM bridged only onto the lab NIC | only onto the configured physical Ethernet, never Wi-Fi | only onto the configured **Wi-Fi** device (pinned by the checks above); NAT is still refused |
| VM routes nowhere, firewall, no internet | `vm_network_locked_down`, `vm_isolation_probe` | **unchanged** (same `vm_setup.sh`, same checks) |
| Admin SSH only on host-only `192.168.56.0/24` | ufw, `target_admin_ssh_not_exposed` | **unchanged**. The management network is never bridged |
| Ollama only on `127.0.0.1`, dashboards on `127.0.0.1` | critical checks / fixed binding | **unchanged** |
| No SSH server on either laptop | `host_ssh_server_off` | **unchanged** |
| Containers' egress firewall, gates, referee commitment, `NetPolicy` | | **unchanged** |
| No packet to the target before the laptop is proven isolated | `isolation_blockers` | **unchanged**, now also covering the new checks and unknown neighbours |
| Lab traffic is not on a radio/shared medium | the cable | **NOT kept.** Traffic is radio, protected by WPA2/WPA3. The phone (the access point) sees all of it |

The code is in `cyberswarm/config.py` (mode and `hotspot` block), `cyberswarm/hostchecks.py` (read-only
probes: `ipconfig getsummary`, `netstat -rn`, `netsh wlan show interfaces`, `Get-NetRoute`),
`cyberswarm/preflight.py` and `cyberswarm/defender_lab.py` (`vm_nic_policy`). Tests are in
`tests/test_wireless_mode.py`.

## 3. The phone: an unmanaged third device and possible gateway

| Risk | Mitigation | Residual |
|---|---|---|
| Phone gains an upstream (mobile data or Wi-Fi sharing turned on, or an OS feature) | Laptops: no default route, no DNS (`no_default_route`, `host_offline`). VM: no route, ufw `deny outgoing`, `vm_isolation_probe`. Containers: iptables default DROP. None of these depend on the phone | none for the lab hosts |
| Other devices join the hotspot | WPA2/WPA3 with a long random password, "allowed devices only" / max. 2 clients if the phone offers it. A device on the lab subnet trips `lab_link_neighbors` | a device that stays off `10.56.0.0/24` is not seen by the laptops |
| Wrong network joined (e.g. university Wi-Fi) | SSID **and** BSSID pinned on both laptops; open/WEP/WPA1 refused | none if the check passes |
| Evil twin (same SSID) | BSSID pinning plus the WPA2/WPA3 password | needs the hotspot password |
| Phone reaches the laptops' services | Mac: no IP on Wi-Fi; Ollama and dashboards on loopback; no SSH server. Windows: same loopback bindings, Wi-Fi network profile **Public**, no SSH server. VM: only lab ports on the lab NIC | the phone can reach the VM's lab ports (8080/3030/9090) like any lab client |
| Phone reads or changes traffic (it is the access point) | none possible: it terminates WPA2 | **accepted residual risk**: the exercise contains only synthetic data |

Phone settings (operator, before every session): mobile data **off**, Wi-Fi client (upstream) **off**,
USB/Bluetooth tethering **off**, airplane mode **on** if the phone still allows the hotspot in it.
Hotspot: WPA2/WPA3, new long password, 5 GHz if offered, "MAC address type" = **Device MAC** (or the
BSSID changes every time; pinning would then fail closed), auto-off timeout disabled, max. connections 2.

## 4. Validated so far (2026-12-03, Mac only, no hotspot connected)

* `tests/test_wireless_mode.py`: 31 tests, all passing, including the macOS Shortcuts fallback (works; missing, refused, redacted, incomplete, timeout → fail). They cover the parsers on recorded-format output
  (macOS `ipconfig getsummary` including the `<redacted>` form, `netstat -rn`, Windows `netsh wlan`),
  config validation, and both preflights passing or failing closed. Failure cases: wrong SSID, evil twin
  (wrong BSSID), open network, hidden SSID, netsh refused, second Wi-Fi radio, phone as gateway, internet
  reachable, DHCP lease on the lab Wi-Fi, lab address not on Wi-Fi, a third host on the lab subnet, Ollama
  exposed, Mac addressed on Wi-Fi, Mac Wi-Fi without link, VM bridged to the wrong NIC, VM with NAT. On
  every failure, nothing is sent toward the target. A mutation check (disabling the BSSID and
  default-route checks) made the tests fail as expected.
* The new probes on the real Mac (read-only, while it was on home Wi-Fi):
  * `default_routes()` flagged exactly the two home-network defaults on `en0` and correctly ignored
    the interface-scoped `bridge100` (host-only) and `utun0–3` (system) defaults;
  * `wifi_association("en0")` read the security mode (`WPA2_PSK`), but SSID and BSSID came back
    **`<redacted>`**, so the check fails closed.
* Not measured yet: anything involving the hotspot or the Windows laptop.

### Reading the network name on macOS 26 (one-time setup on the Mac)

macOS 14.4 and later hide SSID and BSSID from command-line tools: `ipconfig getsummary` prints
`<redacted>`, and CoreWLAN returns nothing without Location permission. Apple's supported way to read
them is the Shortcuts action **Get Network Details**. The defender preflight uses `ipconfig` when it can.
When the values are hidden, it runs one fixed, read-only shortcut:
`shortcuts run "CyberSwarm Wi-Fi" --output-path - --output-type public.plain-text`. The check still
**fails closed** if the shortcut is missing, is refused Location access, times out, or prints anything
other than a readable `SSID=` and `BSSID=`. The security mode (WPA2/WPA3) is still read from `ipconfig`.

Create the shortcut once, in the Shortcuts app:

1. File → New Shortcut, and name it exactly **CyberSwarm Wi-Fi**.
2. Add **Get Network Details**, set it to **Wi-Fi** and the detail **Network Name**.
3. Add a second **Get Network Details**, set to **Wi-Fi** and **BSSID**.
4. Add **Text** with exactly two lines. Insert the two results as variables:
   `SSID=`*Network Name* and `BSSID=`*BSSID*.
5. Add **Stop and Output** with the Text.
6. In Terminal, run `shortcuts run "CyberSwarm Wi-Fi" --output-path - --output-type public.plain-text`.
   Allow Location access when macOS asks. It must print `SSID=…` and `BSSID=…` with real values.

On Windows 11 24H2 and later, `netsh wlan show interfaces` needs *Location services* (and "Let desktop
apps access your location") to be on. Otherwise the check also fails closed.

## 5. Live validation with both laptops (about 20 minutes, harmless, no agents)

Every step only reads state or uses the existing preflight probes. No agent is started until **all**
of steps 1–6 pass, and §6 has been adopted.

**Mac (defender)**
1. VM powered off. Then: `VBoxManage modifyvm CyberSwarm-Defender --nic2 bridged --bridgeadapter2 en0 --nicpromisc2 deny --cableconnected2 on`
   (NIC2 is pre-staged as "not attached"; `vm_setup.sh` has already configured `enp0s8`).
2. Join the hotspot, then `networksetup -setv4off Wi-Fi` and `networksetup -setv6off Wi-Fi`. In
   `config/defender.yaml`: `mode: two-node-wireless`, the `hotspot` block, `bridge_interface: en0`.
   Start the VM. Run `uv run --offline --locked python -m cyberswarm defender preflight` → `PASSED`.

**Windows (attacker)**
3. Join the hotspot. Then, in an administrator PowerShell:
   ```powershell
   netsh interface ipv4 set address name="Wi-Fi" static 10.56.0.1 255.255.255.0
   netsh interface ipv4 set dnsservers name="Wi-Fi" source=static address=none
   Disable-NetAdapterBinding -Name "Wi-Fi" -ComponentID ms_tcpip6
   Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Public
   ```
   In `config/attacker.yaml`: `mode: two-node-wireless`, `host_interface: "Wi-Fi"`, the same `hotspot` block.
4. Run `uv run --offline --locked python -m cyberswarm attacker preflight` → `PASSED`. This is the
   client-to-client test: `target_is_cyberswarm_lab` can only pass if the phone forwards traffic
   between its clients **and** VirtualBox bridging over the Mac's Wi-Fi works.

**Both**
5. `uv run python -m pytest -m two_node -q` on each laptop → all pass.
6. Negative checks. Each must turn the preflight to `FAILED`:
   * switch one laptop to another Wi-Fi network → `wifi_lab_hotspot_only`;
   * Windows: `netsh interface ipv4 set address name="Wi-Fi" dhcp` → `no_default_route` /
     `lab_link_configured`. Then restore the static address;
   * Mac: `networksetup -setdhcp Wi-Fi` → `no_default_route` / `lab_nic_unaddressed`. Then `-setv4off` again.
7. Record each result in `docs/TEST_RESULTS.md`, copying the preflight evidence from
   `experiments/preflight/`.

If step 4 fails (client isolation, or VirtualBox bridging over Wi-Fi), the wireless design is not
feasible on this hardware. Use the cable.

Afterwards: Windows `netsh interface ipv4 set address name="Wi-Fi" dhcp`,
`netsh interface ipv4 set dnsservers name="Wi-Fi" source=dhcp`,
`Enable-NetAdapterBinding -Name "Wi-Fi" -ComponentID ms_tcpip6`; Mac `networksetup -setdhcp Wi-Fi`,
`networksetup -setv6automatic Wi-Fi`.

## 6. Policy amendment needed before agent runs (owner decision, not applied)

`docs/SAFETY_POLICY.md` §2.3 currently says never over Wi-Fi. Agent runs in `two-node-wireless` mode
need the owner to add, for example:

> *Exception:* a dedicated phone hotspot used for nothing else may carry the lab link in
> `two-node-wireless` mode only. Its mobile data, upstream Wi-Fi and tethering are off, it uses
> WPA2/WPA3 with a password used for nothing else, and the full live validation in
> `docs/WIRELESS_PROPOSAL.md` §5 has passed on this hardware. Every check of that mode must pass
> before each run. Lab traffic is then radio traffic visible to the phone; only synthetic data may
> cross it.

## 7. Recommendation

1. Run the macOS SSID test (§4) first, because it decides whether the Mac side can work at all.
2. When the Windows laptop is available, run §5. It needs no code changes.
3. Only if §5 passes completely: adopt §6, then run one `--dev` rehearsal, then the demo.
4. Keep the cable and the USB-C Ethernet adapter in the bag as the fallback. The wired mode is unchanged.
