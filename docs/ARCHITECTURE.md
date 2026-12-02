# Architecture

## 1. Components per laptop

| | Attacker laptop (Windows) | Defender laptop (Intel macOS) |
|---|---|---|
| Agents | `attacker1` (team lead), `attacker2` (operator) | `defender` |
| LLM | local Ollama, `llama3.2:3b`, loopback only | local Ollama, `llama3.2:3b`, loopback only |
| Blackboard | team blackboard (SQLite + JSONL), shared by both attackers | defender blackboard (private) |
| Execution plane | 2 Docker containers, each an SSH forced-command gate with an egress firewall | VM forced-command gate (defender key) |
| Lab plane | Docker Compose, container host-key pinning | VM admin SSH: `labctl.py` (reset, round, audit, probes) |
| Orchestrator | `cyberswarm/attacker_node.py` | `cyberswarm/defender_node.py` |
| Preflight | `AttackerPreflight` | `DefenderPreflight` |
| Dashboard | `dashboard/app.py` (`CYBERSWARM_ROLE=attacker`) | `dashboard/app.py` (`CYBERSWARM_ROLE=defender`) |
| Keys | `attacker1`, `attacker2` (DPAPI) | `vm_admin`, `defender_agent` (AES-GCM + Keychain) |

The **defender VM** (Ubuntu Server, VirtualBox on the Mac) runs:

* `service.py` — the synthetic target: Lab Portal (HTTP 8080), Lab Vault (TCP 3030), a VM-local
  admin API (127.0.0.1:8099) and the **referee** (HTTP 9090, see COMMUNICATION.md);
* `gate.py` — the defender agent's forced command (monitoring + bounded responses);
* `labctl.py` — admin-plane controller invoked by the defender orchestrator only;
* `vm_setup.sh` — a one-time hardening script the operator runs with sudo (addresses, ufw, sshd).

## 2. Networks and trust boundaries

```
attacker laptop                           cable 10.56.0.0/24                     defender laptop
┌──────────────────────────────┐     (dedicated, offline)        ┌───────────────────────────────┐
│ orchestrator ──HTTP──────────┼──────────────► referee :9090    │ orchestrator                  │
│ containers ──TCP (gated)─────┼──────────────► portal :8080     │   │ admin SSH (vm_admin key)  │
│   (firewall: target only,    │                vault  :3030     │   │ agent SSH (forced gate)   │
│    referee port REJECTED)    │                [22 REJECTED]    │   ▼ 192.168.56.0/24 host-only │
│ Ollama 127.0.0.1 only        │       ┌──────── bridged NIC ────┼── VM ── management NIC        │
└──────────────────────────────┘       │   VM (ufw: lab ports in, │                Ollama 127.0.0.1│
                                       │   SSH only on mgmt NIC,  └───────────────────────────────┘
                                       │   no outbound, no route)
```

| Boundary | Enforcement | Verified by |
|---|---|---|
| LLM → actions | JSON-schema decision, tool allowlist, pydantic arguments | unit tests |
| Host → container/VM | forced-command gates; `restrict` keys; `from=` on VM keys | preflight (`DENIED` for arbitrary commands) |
| Containers → network | iptables: default DROP, TCP to the target only, referee port REJECT, DNS REJECT | preflight (rule check + in-container probes) |
| VM → network | no default route, no DNS, ufw `deny outgoing`, `reject incoming` except lab ports | preflight (`net_facts`, `isolation_probe`) |
| Attacker laptop → VM admin | ufw: SSH accepted only on the management NIC | attacker preflight (`target_admin_ssh_not_exposed`) |
| Laptops → internet | Wi-Fi off, no VPN, no default route | both preflights (`host_offline`, `wifi_disconnected`, `vpn_tunnels_down`) |
| Ollama exposure | must listen on loopback only | both preflights (critical) |
| Orchestrator egress | `NetPolicy`: loopback + configured RFC 1918 lab network only, IP literals only | unit tests |

## 3. Run lifecycle

**Defender laptop** (`defender run`): preflight → `labctl reset` (new flag, access code and admin
token, round opened for `time_limit_s + round_grace_s`) → defender agent and a live VM-log mirror →
agent stops (budget, time limit, `round_captured`, or `vm_unreachable`) → tail until the round
ends → `close_round` → export evidence → `summary.json`.

**Attacker laptop** (`attacker run`): preflight → wait for a fresh open round (`round_wait_s`,
`max_round_age_s`) → record the commitment → reset container state → agents → stop (verified flag,
budget, time limit, `round_closed`/`round_expired`, or `lab_link_lost`) → export evidence →
`summary.json`.

Both orchestrators use the same agent loop as v1 (`cyberswarm/agents.py`): read the blackboard → ask
the LLM → apply coordination operations → execute the chosen tool through the gate → record the
observation → check the stopping criteria. Invalid LLM output is retried with feedback. If it is
still invalid, the turn is a no-op. There is never a scripted fallback action.

## 4. Run folders (per laptop, `experiments/runs/` or `experiments/dev_runs/`)

| File | Attacker | Defender | Content |
|---|---|---|---|
| `config.json`, `code_fingerprint.json` | ✓ | ✓ | exact config and SHA-256 of the code that ran |
| `preflight.json/.md` | ✓ | ✓ | isolation evidence for this run |
| `round.json` / `lab_reset.json` | ✓ | ✓ | round commitment (attacker) / reset record with flag **hash** (defender) |
| `llm_decisions.jsonl` | ✓ | ✓ | every LLM attempt: prompts, raw reply, validity, latency, tokens |
| `agent_trace.jsonl` | ✓ | ✓ | every agent step: thought, tool, args, result, coordination ops |
| `team_blackboard.*` / `defender_blackboard.*` | ✓ | ✓ | SQLite board, JSONL mutation log, JSON export |
| `referee_log.jsonl` / `round_log.jsonl` | ✓ | ✓ | round polls, submissions, final round state |
| `gate_audit_*.jsonl` | ✓ | ✓ | every SSH gate request |
| `vm_service_log.jsonl`, `vm_audit.json` | | ✓ | what the VM observed (requests, probes, disclosures, defences, referee) |
| `run_meta.json`, `summary.json` | ✓ | ✓ | stop reason, submissions, metrics computed from the files above |

`python -m cyberswarm analyze --attacker-run A --defender-run D` merges one round from both laptops
and checks that they agree, using the round id and the outcome. It also estimates the clock offset
between the attacker laptop and the VM.

## 5. v1 → v2: Windows-specific dependencies found and how v2 handles them

| v1 dependency | Where | v2 |
|---|---|---|
| DPAPI keystore (`ctypes.windll`) | `keystore.py` | pluggable protector: DPAPI on Windows, AES-256-GCM + macOS Keychain (`keyring`) on macOS, Secret Service on Linux |
| `icacls` with the user's SID | `lab.py` | `platform_support.harden_dir`: SID ACL on Windows, `chmod 700/600` on POSIX |
| PowerShell host probes (`Get-NetIPInterface`, `Get-NetTCPConnection`) | `preflight.py` | `hostchecks.py`: PowerShell / `netstat`+`ifconfig`+`networksetup`+`arp`+`sysctl` / `ss`+`ip`, with parsers unit-tested on recorded output |
| Hard-coded `docker.exe` and `VBoxManage.exe` paths | `config/lab.yaml` | `auto` discovery (PATH, then the default install locations per OS) |
| Conda environment path in launchers | `scripts/*.ps1` | `uv` + `uv.lock` (one lockfile for win32 + darwin + linux) |
| `.ps1`/`.bat` demo launcher only | `scripts/` | `attacker_demo.ps1` (Windows) and `defender_demo.sh` (macOS) |
| Secrets and pinned host keys inside the project folder | `.secrets/`, `config/known_hosts` | per-user state directory outside the repository |
| One process owns everything (one RunContext stops all agents) | `orchestrator.py` | two independent orchestrators; cross-laptop coordination only via the VM referee |
| VM reachable only from the same host (host-only NIC) | VM | two NICs: host-only management + bridged dedicated lab NIC; ufw separates them |
| Flag verified via the admin plane on the same host | `verifier.py` | commitment + VM referee confirmation; the attacker laptop has no admin access |
| `cryptography==50.0.2` pin (no Intel-macOS wheel exists) | `requirements.txt` | `cryptography==48.0.1`: the newest release with an Intel-macOS wheel (49+ dropped x86_64 macOS); a unit test checks every locked package has binary wheels for both laptops |

The synthetic game itself is unchanged. The portal pages, the vault banner and the hint chain are
byte-identical to v1, and a unit test pins their SHA-256. The one addition is that the vault refuses
`GETFLAG` after the round has ended, so actions that land late cannot change a finished round's outcome.
