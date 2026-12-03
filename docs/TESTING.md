# Testing

```bash
uv run python -m pytest -q                 # default: unit + in-process two-laptop tests (any OS)
uv run python -m pytest -m attacker_node   # live: Windows attacker laptop
uv run python -m pytest -m defender_node   # live: macOS defender laptop
uv run python -m pytest -m two_node        # live: BOTH laptops on the lab cable
uv run python -m pytest -m local_llm -s    # real local LLM + defender stack, no VM needed
uv run python scripts/audit_publication.py # publication audit (also in CI)
```

Live tests read the laptop's own `config/<role>.yaml` and skip when it is missing. CI
(`.github/workflows/tests.yml`) runs the default suite and the audit on Windows, macOS (Intel and
Apple silicon) and Ubuntu.

## What runs where

| Test module | What it proves | Needs |
|---|---|---|
| `test_blackboard.py`, `test_tools.py`, `test_scaffolding.py` | blackboard structure and concurrency, argument validation, coordination guardrails | any OS |
| `test_gates_and_service.py` | real gate code vs the real lab service: denials, full hint chain, defender responses, **referee** (commitment only, capture once, rate limit, close/expiry), game content identical to v1 | any OS |
| `test_attacker_team.py` | attacker agent loop: VM-confirmed flag stops the team; wrong flags never reach the VM; time limit; no scripted fallback | any OS |
| `test_two_node_inprocess.py` | **both orchestrators concurrently** against the real service + referee: capture stops both on their own criteria, defender protection + expiry, early round close stops attackers, blocks visible across laptops, no-round abort, failed preflight starts nothing, watchdog fails closed | any OS |
| `test_preflight.py` | fail-closed decisions with simulated hosts: internet, Wi-Fi, VPN, forwarding, Ollama binding, laptop SSH server, lab link, container leaks, VM NIC policy, VM lockdown | any OS |
| `test_hostchecks.py` | parsers on recorded Windows / macOS / Linux command output | any OS |
| `test_config.py` | unsafe configurations rejected (public or CGNAT nets, remote LLM, protected VM, overlapping nets, …) | any OS |
| `test_security_components.py` | verifier, egress policy, gate quoting, AES-GCM keystore (any OS), DPAPI keystore (Windows), Keychain backend (macOS), LLM retries | any OS (+ OS-specific) |
| `test_lab_assets.py` | firewall rule order, compose/env coverage, container setup fails closed, `labctl` argument validation, `vm_setup.sh` content + `bash -n` | any OS (bash optional) |
| `test_lockfile.py` | every locked package has a binary wheel for Windows x64 **and Intel macOS**; verified pins | any OS |
| `test_dashboard.py` | attacker and defender dashboards render completed and live runs | any OS |
| `test_review_fixes.py` | findings of the independent security review: round closed as `aborted` on any failure after reset, no action after a stop, vault refuses after the round, no double/late capture, CLI overrides re-validated, single-host needs a host-only adapter, ufw default policies verified, failed host queries fail, `vm_setup.sh` checks before changing, SSH requests never re-sent | any OS |
| `test_publication_audit.py` | the audit finds planted keys/tokens/flags/logs/personal terms; the repository has no blocking finding | any OS |
| `test_wireless_mode.py` | `two-node-wireless`: parsers on recorded-format macOS/Windows output (incl. the macOS Shortcuts fallback), config, both preflights pass only when pinned to the hotspot and route-less; fail closed (nothing sent to the target) on wrong SSID/BSSID, open Wi-Fi, hidden SSID, phone as gateway, DHCP lease, unknown host, Mac addressed on Wi-Fi, VM bridged elsewhere; wired mode unchanged | any OS |
| `test_local_llm.py` `-m local_llm` | **real local LLM** drives the real defender orchestrator: schema-valid decisions logged, blackboard written, dashboard renders (in-process lab service on loopback, no VM, no attackers) | either laptop with Ollama |
| `test_live_nodes.py` `-m attacker_node` | local Ollama decides; container gates over SSH refuse a shell; container firewall present; Ollama loopback-only | **Windows attacker laptop** |
| `test_live_nodes.py` `-m defender_node` | local Ollama decides; VM gate refuses a shell; VM running, NICs isolated, locked down, cannot reach the internet or Ollama | **macOS defender laptop** |
| `test_live_nodes.py` `-m two_node` | full attacker and defender preflights pass; referee reachable from the orchestrator but not from containers | **both laptops + cable** |

## Live validation checklist (both laptops)

Run this once after setting up the hardware, offline and with the cable connected.

1. Mac: `uv run python -m pytest -m "defender_node or two_node" -q` → all pass.
2. Windows: `uv run python -m pytest -m "attacker_node or two_node" -q` → all pass.
3. Mac: `scripts/defender_demo.sh --dev --max-iterations 5 --time-limit 240`
4. Windows: `.\scripts\attacker_demo.ps1 -Dev -MaxIterations 5 -TimeLimit 200`
5. Check: both dashboards show the same round id. The attacker side stops with its own reason, and
   the defender's round ends with `expired`/`closed` (or `captured`). The defender's VM log contains
   `round_fetch` events from the attacker laptop and no other source address.
6. Negative checks (each must make preflight FAIL):
   * turn Wi-Fi on → `host_offline`/`wifi_disconnected`;
   * set Ollama to listen on all interfaces → `ollama_listener_loopback_only`;
   * unplug the cable → `lab_nic_link` (Mac) / `target_is_cyberswarm_lab` (Windows).

Dev runs land in `experiments/dev_runs/` and are never reported.

## Results recorded for this release

| Where | Command | Result |
|---|---|---|
| Windows (development machine) | `uv run python -m pytest -q` | see `docs/TEST_RESULTS.md` |
| Intel macOS (defender MacBook, 2026-12-02) | `uv run python -m pytest -q` | 207 passed, 1 skipped (DPAPI, Windows-only) |
| Intel macOS (defender MacBook, 2026-12-02) | `pytest -m defender_node -k local_llm` | 1 passed (`llama3.2:3b` decision) |
| Intel macOS (2026-12-03) | `uv run python -m pytest -q` (after adding `two-node-wireless`) | 230 passed, 1 skipped |
| Intel macOS (2026-12-03, VM hardened, NIC2 not attached) | `pytest -m defender_node -k "not local_llm"` | gate test passed; `test_vm_is_isolated_and_locked_down` failed only on "lab address 10.56.0.10 not configured" (expected: `enp0s8` has no link while NIC2 is not attached). Checked one by one, before and after a reboot: `vm_nics`, `vm_isolation` (no internet, no Ollama), `gate` pass; VM has no default route, forwarding 0, ufw incoming REJECT / outgoing DROP / routed DROP, only route 192.168.56.0/24 |
| Intel macOS 26.6 (2026-12-03), from Terminal | `HostProbes().wifi_association('en0')` with the "CyberSwarm Wi-Fi" shortcut (ordinary WPA2 network, not the hotspot) | SSID and BSSID readable, security `WPA2_PSK`. Run from a non-GUI process (Claude Code) the shortcut hangs; the 30 s limit makes the check fail closed |
| Intel macOS (2026-12-03) | `pytest -m local_llm` (real `llama3.2:3b`, in-process lab, no VM) | 1 passed (86.5 s) |
| Intel macOS (2026-12-03) | synthetic defender run (`test_two_node_inprocess::test_defender_protects_the_flag`) | passed; run folder has agent trace, blackboard (jsonl/sqlite/json), round and VM logs, preflight, summary with stop reason `max_iterations` |
| Both laptops (`two_node`) | — | pending the live checklist above |
