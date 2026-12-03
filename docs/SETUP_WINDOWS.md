# Attacker laptop setup (Windows)

Tested target: Windows 11, Docker Desktop (WSL 2 backend, Linux containers), NVIDIA GPU for Ollama.
Do everything marked **(online)** before the demonstration day. The demonstration itself runs offline.

## 1. Software (online)

1. **Docker Desktop**, using Linux containers.
2. **Ollama**, then the model (never pull during a demonstration):
   ```powershell
   ollama pull llama3.2:3b
   ```
3. **uv** and **git**.
4. **The repository.** Clone it, or copy it from a USB stick, to a folder of your choice, for example
   `C:\CyberSwarm`:
   ```powershell
   git clone https://github.com/<your-account>/CyberSwarm.git C:\CyberSwarm
   cd C:\CyberSwarm
   uv sync --locked            # creates .venv from uv.lock (the only step that downloads packages)
   uv run --offline --locked python -m cyberswarm version
   ```

## 2. Ollama on loopback only (required)

Preflight fails if Ollama listens on anything but `127.0.0.1`/`::1`. Pick one of these:

* In the Ollama app's settings, turn **off** "Expose Ollama to the network"; or
* set a user environment variable `OLLAMA_HOST=127.0.0.1:11434`, then quit Ollama from the tray and
  start it again.

Verify:

```powershell
Get-NetTCPConnection -LocalPort 11434 -State Listen | Select-Object LocalAddress   # expect 127.0.0.1 only
```

Also make sure that no SSH server runs on this laptop. The **OpenSSH Server** optional feature must be
off: `Get-Service sshd` shows nothing or `Stopped`.

## 3. Configuration, keys and containers (online once, for the image build)

```powershell
uv run python -m cyberswarm init attacker          # creates config\attacker.yaml (git-ignored)
notepad config\attacker.yaml                       # check the lab_network addresses
uv run python -m cyberswarm attacker keys          # Ed25519 keys, DPAPI-encrypted, in %LOCALAPPDATA%\CyberSwarm\attacker
uv run python -m cyberswarm attacker lab-up        # builds cyberswarm/attacker:2.0 from ubuntu:24.04, starts 2 containers
uv run python -m cyberswarm attacker status
```

`lab-up` needs the internet **once**, to pull `ubuntu:24.04` and the container's apt packages. Later
starts use `lab-up --no-build` and work offline.

The containers are `cyberswarm2-attacker1/2` (SSH on `127.0.0.1:2211/2212`), on network
`cyberswarm2_labnet` (172.30.57.0/24). They do not conflict with a v1 installation.

## 4. The lab link (on demonstration day)

**Classroom link: the Android hotspot** (WIRELESS_PROPOSAL.md). The Wi-Fi adapter gets the lab address
with no gateway and no DNS, only while the lab runs. Windows stores this per adapter, so revert it
afterwards. In an **elevated** PowerShell:

```powershell
Set-NetIPInterface -InterfaceAlias "Wi-Fi" -Dhcp Disabled
New-NetIPAddress -InterfaceAlias "Wi-Fi" -IPAddress 10.56.0.1 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
# afterwards:  Remove-NetIPAddress -InterfaceAlias "Wi-Fi" -IPAddress 10.56.0.1 -Confirm:$false
#              Set-NetIPInterface -InterfaceAlias "Wi-Fi" -Dhcp Enabled
```

Join only the hotspot, and turn off "Connect automatically" for other known networks. Until the
hotspot checks (WIRELESS_PROPOSAL.md §6) exist, the preflight refuses a connected Wi-Fi adapter. That
is by design.

**Fallback: Ethernet.** Use the laptop's built-in Ethernet port, or a USB Ethernet adapter, with **one** cable straight to
the defender laptop's Ethernet adapter. Modern NICs do not need a crossover cable. An offline switch
with nothing else plugged in also works.

Give that adapter a static address with **no gateway and no DNS**. Use Settings → Network & internet
→ Ethernet → IP assignment → Manual: IPv4 `10.56.0.1`, mask `255.255.255.0`, gateway empty, DNS
empty. Or, in an **elevated** PowerShell (replace the adapter name):

```powershell
New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.56.0.1 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ResetServerAddresses
Set-NetConnectionProfile -InterfaceAlias "Ethernet" -NetworkCategory Public
```

Keep the network profile **Public**. Do not add Windows Firewall allow rules: nothing on this laptop
needs to accept connections from the cable.

## 5. Go offline

* Hotspot: Wi-Fi joined **only** to the hotspot, with the static address above. Ethernet fallback:
  Wi-Fi **off**.
* Quit or disconnect every VPN or overlay network (corporate VPN, Tailscale, ZeroTier, WireGuard, …).
* Unplug any other network cable.

## 6. Verify and run

```powershell
uv run --offline --locked python -m cyberswarm attacker preflight
.\scripts\attacker_demo.ps1            # after the defender laptop has started its run
```

The attacker preflight contacts the referee on the VM, so the defender laptop and its VM must be
running and cabled. Expected result: every critical check `PASS`. `lab_link_neighbors` may `WARN` if
you have not yet exchanged traffic.

## Troubleshooting

| Preflight check | Typical cause | Fix |
|---|---|---|
| `host_offline` FAIL | Wi-Fi or another uplink still connected | Wi-Fi off, unplug other cables |
| `vpn_tunnels_down` FAIL | VPN or overlay network up | disconnect / quit it |
| `ollama_listener_loopback_only` FAIL | "expose to network" on | section 2 |
| `host_ssh_server_off` FAIL | Windows OpenSSH Server running | stop/disable the `sshd` service |
| `lab_link_configured` FAIL | no 10.56.0.x address | section 4 |
| `target_is_cyberswarm_lab` FAIL | defender VM off, cable, or wrong `target_ip` | start the VM, check the cable, `ping 10.56.0.10` |
| `target_admin_ssh_not_exposed` FAIL | `vm_setup.sh` not run on the VM | run it (SETUP_MACOS.md, step 8) |
| `attackerN_isolation_probe` FAIL | container firewall missing/old image | `attacker lab-up` (rebuild) |
| `host_ip_forwarding_disabled` FAIL | Internet Connection Sharing / routing enabled | disable ICS on all adapters |

**Docker Desktop NAT.** Container traffic leaves through the laptop's own address, so the VM sees
both attackers as `10.56.0.1`. The defender tells them apart by portal session id. An IP block
affects the whole team.
