# Defender MacBook: offline commands and troubleshooting

For use **after** the Mac is disconnected from the internet. Everything here runs locally: no Claude
Code, GitHub, package index or model download is needed. All commands run from the repository folder:

```bash
cd ~/CyberSwarm/CyberSwarm
```

`uv run --offline --locked` uses only the local environment and never downloads anything. If a
package were missing, it fails with an error instead of fetching it.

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
| `host_offline` | the Mac reached the internet | disconnect every uplink; wireless mode: Wi-Fi joined only to the lab hotspot with IPv4/IPv6 off |
| `wifi_disconnected` (cable mode) | Wi-Fi is connected | turn Wi-Fi off |
| `wifi_lab_hotspot_only` (wireless) | not on the pinned hotspot, or the SSID/BSSID cannot be read (macOS 26 hides them) | join the lab hotspot; check `hotspot.ssid`/`bssid`; test the shortcut: `shortcuts run "CyberSwarm Wi-Fi" --output-path - --output-type public.plain-text` must print `SSID=`/`BSSID=` (WIRELESS_PROPOSAL.md §4) |
| `no_default_route` (wireless) | the Mac has a gateway | `networksetup -setv4off Wi-Fi` and `networksetup -setv6off Wi-Fi` |
| `vpn_tunnels_down` | a VPN/overlay is up | quit the VPN client |
| `host_ssh_server_off` | Remote Login is on | System Settings → General → Sharing → Remote Login off |
| `ollama_local_model` | Ollama not running or model missing | `open -a Ollama`; `ollama list`. **Do not pull during the demo** |
| `ollama_listener_loopback_only` | Ollama exposed to the network | Ollama settings: "Expose Ollama to the network" off; quit and restart Ollama |
| `lab_nic_link` | the configured lab NIC has no link | wireless: Wi-Fi associated to the hotspot; cable: plugged in |
| `lab_nic_unaddressed` | the Mac has an address on the lab link | `networksetup -setv4off Wi-Fi` |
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
