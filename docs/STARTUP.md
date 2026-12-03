# Startup: from power-on to a running demonstration

One-time setup is in SETUP_WINDOWS.md and SETUP_MACOS.md. This page is for every later start. Every
run performs its own isolation preflight, and it refuses to start any agent if a check fails, so
there is nothing to verify by hand.

## Lab link: Android hotspot (classroom)

Status: `mode: two-node-wireless` is implemented (WIRELESS_PROPOSAL.md §2). It is not approved for
agent runs until the validation in WIRELESS_PROPOSAL.md §5 has passed and the owner has adopted §6.
Until then, the steps below are for that validation only.

1. Phone: hotspot on, mobile data off, Wi-Fi sharing off, auto-off disabled.
2. Windows: Wi-Fi static `10.56.0.1/24`, no gateway or DNS (SETUP_WINDOWS.md §4); join only the
   hotspot.
3. Mac: join only the hotspot, then `networksetup -setmanual Wi-Fi 10.56.0.2 255.255.255.0` (no router) and `networksetup -setv6off Wi-Fi`
   (WIRELESS_PROPOSAL.md §5).
4. Both laptops: Tailscale and any VPN disconnected.

## Lab link: Ethernet (fallback)

1. Connect the cable: Windows built-in Ethernet port ↔ the Mac's USB-C Ethernet adapter.
2. **Windows** (administrator PowerShell, once per session; undo with the last two lines):
   ```powershell
   New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.56.0.1 -PrefixLength 24
   Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ResetServerAddresses
   # afterwards:  Remove-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.56.0.1 -Confirm:$false
   #              Set-NetIPInterface -InterfaceAlias "Ethernet" -Dhcp Enabled
   ```
3. **Both laptops:** turn Wi-Fi off and disconnect Tailscale or any other VPN.

## Defender laptop (MacBook) — start FIRST

```bash
cd ~/CyberSwarm/CyberSwarm
scripts/defender_demo.sh --start-vm          # VM headless → dashboard → preflight → new round → defender agent
```

Use `--mode monitor` for the ablation without defensive responses. The dashboard opens at
http://127.0.0.1:8501.

## Attacker laptop (Windows) — start within ~10 minutes

```powershell
cd <repository folder>                       # wherever the repository is cloned
.\scripts\attacker_demo.ps1                  # containers → dashboard → preflight → join the round → 2 agents
```

Start Docker Desktop first. The dashboard opens at http://127.0.0.1:8501.

## While it runs and afterwards

* Each laptop stops on its own criteria; the reason is shown at the top of its dashboard.
* Emergency stop: `Ctrl+C` on both laptops, or `uv run python -m cyberswarm defender close-round`
  on the Mac.
* Run folders are written under `experiments/runs/` on each laptop. Combine them with
  `uv run python -m cyberswarm analyze --attacker-run <dir> --defender-run <dir>`.
* For a test run that is never reported, add `-Dev` (Windows) or `--dev` (Mac).
