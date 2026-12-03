# Defender MacBook: offline commands and troubleshooting

For use **after** the Mac is disconnected from the internet. Everything here runs locally: no Claude
Code, GitHub, package index or model download is needed. All commands run from the repository folder:

```bash
cd ~/CyberSwarm/CyberSwarm
```

`uv run --offline --locked` uses only the local environment and never downloads anything. If a
package were missing, it fails with an error instead of fetching it.

## 0. Switch the Mac to the hotspot (after disconnecting from the internet)

Prepared in advance: `config/defender.wireless.yaml` (git-ignored) is the defender config with
`mode: two-node-wireless` and `bridge_interface: en0`. Its `hotspot` values are placeholders, so it is
refused until you fill them in. VM adapter 2 stays "Not attached" until the two-laptop validation
(WIRELESS_PROPOSAL.md §5, step V5).

1. Phone: mobile data off, Wi-Fi off, tethering off, hotspot on (WPA2/WPA3, MAC type "Device MAC").
2. Mac: Control Center → Wi-Fi → join **only** the lab hotspot.
3. Read its identity: `shortcuts run "CyberSwarm Wi-Fi" --output-path - ; echo`.
   Check that `SSID=` is your hotspot's name.
4. `open -e config/defender.wireless.yaml` and replace both `FILL-IN` values with the `SSID` and
   `BSSID` from step 3. Save.
5. Make it the active config, and keep the wired one:
   `cp config/defender.yaml config/defender.wired.yaml && cp config/defender.wireless.yaml config/defender.yaml`
6. Only the static lab address, with no router and no DNS: `networksetup -setmanual Wi-Fi 10.56.0.2 255.255.255.0 && networksetup -setv6off Wi-Fi`.
   (macOS reports the Wi-Fi name only while Wi-Fi has an IP configuration, so IPv4 cannot be turned off.)
7. `uv run --offline --locked python -m cyberswarm defender preflight`. Before the two-laptop test, one
   failure is expected: `vm_network_locked_down` ("lab address 10.56.0.10 not configured"), because
   adapter 2 is not attached. Every other check must PASS, in particular `host_offline`,
   `wifi_lab_hotspot_only`, `no_default_route`, `lab_nic_link` and `lab_nic_unaddressed`. **Do not
   start any run.**

Back to normal afterwards: `cp config/defender.wired.yaml config/defender.yaml`,
`networksetup -setdhcp Wi-Fi`, `networksetup -setv6automatic Wi-Fi`, then rejoin your usual network.

Note: the shortcut's output has no trailing newline. zsh may hide such a last line behind the
prompt, hence the `; echo`.

## 1. Readiness (any time, safe: reads only)

| What | Command | Expected |
|---|---|---|
| Python environment | `uv run --offline --locked python -m cyberswarm version` | `2.0.0` |
| Ollama running | `curl -s http://127.0.0.1:11434/api/version` | `{"version":...}`. If it fails: `open -a Ollama`, wait 10 s |
| Model present | `ollama list` | `llama3.2:3b` |
| Ollama loopback only | `lsof -nP -iTCP:11434 -sTCP:LISTEN` | `127.0.0.1:11434` only |
| VM state | `VBoxManage showvminfo CyberSwarm-Defender --machinereadable \| grep -E '^(VMState\|nic2\|bridgeadapter2)='` | `running`. During local testing `nic2="null"` |
| Start VM | `VBoxManage startvm CyberSwarm-Defender --type headless` | wait about 60 s |
| VM, lab service, round | `uv run --offline --locked python -m cyberswarm defender status` | admin SSH works, service pid |
| Unit tests (no lab) | `uv run --offline --locked python -m pytest -q` | all pass |
| Live defender tests | `uv run --offline --locked python -m pytest -m defender_node -q` | all pass once the VM is hardened |

## 2. Offline validation (fail closed)

```bash
uv run --offline --locked python -m cyberswarm defender preflight
```

It ends with `overall: PASSED` or `overall: FAILED (no agent will run)`. Evidence is written to
`experiments/preflight/defender-<time>/preflight.md` and `.json`. `[FAIL]*` marks a critical check.
Fix every one of them using §5. **Never work around a failed check.**

## 3. Run (only when the attacker laptop is ready and both preflights pass)

```bash
scripts/defender_demo.sh --dev --max-iterations 5 --time-limit 240   # rehearsal (experiments/dev_runs/, never reported)
scripts/defender_demo.sh                                              # the real run (defender first, then attackers within 10 min)
scripts/defender_demo.sh --dashboard-only                             # re-open the dashboard on an earlier run
```

The dashboard opens at http://127.0.0.1:8501, on this Mac only.

## 4. Stop and shut down

| Action | Command |
|---|---|
| Stop the defender | `Ctrl+C` in its terminal |
| End the round early | `uv run --offline --locked python -m cyberswarm defender close-round` |
| Stop a dashboard left running | `pkill -f "streamlit run"` |
| Shut the VM down cleanly | `VBoxManage controlvm CyberSwarm-Defender acpipowerbutton` |
| Emergency isolation | turn the Mac's Wi-Fi off (Control Center); the VM keeps no route to anything |

## 5. Where results are

Each run writes `experiments/runs/run-<time>-defender…/` (dev runs: `experiments/dev_runs/`):

| File | Contents |
|---|---|
| `agent_trace.jsonl` | every defender step: timestamp, iteration, thought, tool, arguments, result; `run_start`/`agent_end`/`run_end` with the **stop reason** |
| `llm_decisions.jsonl` | raw prompt and JSON reply of each LLM decision (real runs) |
| `gate_audit_defender.jsonl`, `vm_audit.json` | every defender gate call on the VM; VM-side audit |
| `defender_blackboard.jsonl` / `.sqlite` / `.json` | every blackboard change, the database and the final snapshot |
| `round_log.jsonl`, `vm_service_log.jsonl` | round status polls; the VM's lab service events (probes, blocks, vault) |
| `preflight.json` / `.md` | the isolation evidence that allowed this run |
| `summary.json`, `run_meta.json`, `config.json`, `code_fingerprint.json` | outcome and stop reason, settings, code version |

## 6. Troubleshooting (by preflight check name)

| Check / symptom | Meaning | Fix |
|---|---|---|
| `host_offline` | the Mac reached the internet | disconnect every uplink; wireless mode: Wi-Fi joined only to the lab hotspot, manual `10.56.0.2/24` without router, IPv6 off |
| `wifi_disconnected` (cable mode) | Wi-Fi is connected | turn Wi-Fi off |
| `wifi_lab_hotspot_only` (wireless) | not on the pinned hotspot, or the SSID/BSSID cannot be read (macOS 26 hides them) | join the lab hotspot; check `hotspot.ssid`/`bssid`; test the shortcut: `shortcuts run "CyberSwarm Wi-Fi" --output-path - --output-type public.plain-text` must print `SSID=`/`BSSID=` (WIRELESS_PROPOSAL.md §4) |
| `no_default_route` (wireless) | the Mac has a gateway | `networksetup -setmanual Wi-Fi 10.56.0.2 255.255.255.0` (no router), `networksetup -setv6off Wi-Fi` |
| `vpn_tunnels_down` | a VPN/overlay is up | quit the VPN client |
| `host_ssh_server_off` | Remote Login is on | System Settings → General → Sharing → Remote Login off |
| `ollama_local_model` | Ollama not running or model missing | `open -a Ollama`; `ollama list`. **Do not pull during the demo** |
| `ollama_listener_loopback_only` | Ollama exposed to the network | Ollama settings: "Expose Ollama to the network" off; quit and restart Ollama |
| `lab_nic_link` | the configured lab NIC has no link | wireless: Wi-Fi associated to the hotspot; cable: plugged in |
| `lab_nic_unaddressed` | cable: the Mac has an address on the lab link (warning). Wireless: Wi-Fi has a DHCP lease, several addresses, or the target's/attacker's address | wireless: `networksetup -setmanual Wi-Fi 10.56.0.2 255.255.255.0`; cable: `networksetup -setv4off <port>` |
| `vm_running` | VM is off | `VBoxManage startvm CyberSwarm-Defender --type headless` |
| `vm_virtual_nics_isolated` | NIC policy violated (NAT, wrong bridge, management network wrong) | VM off, then fix adapter 2 in VirtualBox; adapter 1 must stay on `cyberswarm-mgmt` |
| `vm_admin_plane` | admin SSH to `192.168.56.101` failed | VM booted? `nc -z 192.168.56.101 22`; host-only network `cyberswarm-mgmt` enabled: `VBoxManage list hostonlynets` |
| `vm_network_locked_down` | VM has a route, or ufw is off | log in on the VM console and re-run `vm_setup.sh` (SETUP_MACOS.md §8) |
| `vm_isolation_probe` | VM reached the internet or a laptop's Ollama | stop; check the hotspot and the VM firewall; do not run |
| `defender_gate_restricted` | restricted key/gate not working | `uv run --offline --locked python -m cyberswarm defender deploy` (needs the VM reachable) |
| Keychain prompt during a run | Python asks for the CyberSwarm key | choose **Always Allow** |
| `aborted_no_round` on the attacker | attackers started more than 10 min after the defender | restart the defender, then the attackers |
| Dashboard does not open | port 8501 busy | `pkill -f "streamlit run"`, then retry |
| VM broken | | `VBoxManage snapshot CyberSwarm-Defender restore clean-v2` (VM off; the snapshot is taken after hardening) |
