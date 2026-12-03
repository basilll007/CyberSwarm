# Test results for v2.0.0

Recorded on 2026-12-02 on the **Windows attacker laptop** (Windows 11, Python 3.10.20 via uv, Docker
Desktop with Linux containers). Each result below was produced by the command shown. Nothing here was
measured on the Mac or on the two-laptop setup yet.

## 1. Unit + in-process two-laptop suite

```
uv run python -m pytest -q
180 passed, 1 skipped, 11 deselected
```

* skipped: `test_default_protector_on_macos_is_keychain` (runs on macOS only);
* deselected: the 11 live tests (`attacker_node`, `defender_node`, `two_node` markers).

## 2. Live tests on the attacker laptop

```
uv run python -m pytest -m attacker_node -q
```

| Test | First run | After Ollama was restricted to 127.0.0.1 |
|---|---|---|
| local Ollama returns a schema-valid decision | passed | passed |
| `attacker1` gate over SSH: `ping` answered, `id` → `DENIED` | passed | passed |
| `attacker2` gate over SSH: `ping` answered, `id` → `DENIED` | passed | passed |
| egress firewall present in both live containers (referee reject before target allow) | passed | passed |
| host checks: Ollama listener on loopback only, model present | **failed**: Ollama listened on all interfaces (`::`) | passed (listener `127.0.0.1` only) |
| **total** | 4 passed, 1 failed | **5 passed** |

The fix was the operator-approved host change from SETUP_WINDOWS.md §2: "Expose Ollama to the
network" turned off. Ollama's own log now reports `OLLAMA_HOST:http://127.0.0.1:11434`.

## 3. Real attacker preflight with the laptop online (fail-closed check)

`uv run python -m cyberswarm attacker preflight` with the two-node example configuration, while the
laptop was on Wi-Fi and had no lab cable: **overall FAILED, no agent will run.**

* Failed critical checks:
  * `host_offline`;
  * `wifi_disconnected`;
  * `vpn_tunnels_down`;
  * `ollama_listener_loopback_only` (fixed afterwards, see §2);
  * `lab_link_configured`.

  Wi-Fi and the VPN stay connected on purpose during development and are disconnected before the
  classroom run.
* `target_is_cyberswarm_lab`, `target_admin_ssh_not_exposed` and both container isolation probes
  were **not attempted**, so no packet was sent toward the lab target.
* Passed: IP forwarding off, no SSH server, model present, both containers running, both egress
  firewalls correct.

## 4. Lab assets exercised in throwaway containers

* `firewall.sh 10.56.0.10 9090` in the real attacker image: `iptables -S` output exactly matches the
  rule strings and the order the preflight checks.
* `firewall.sh` with a non-numeric referee port: exits 1.
* `setup_container.py` with a public target (`8.8.8.0/24`): exits with "not an RFC 1918 private
  network".
* `vm_setup.sh --dry-run` in `ubuntu:24.04`: prints the expected netplan (no routes, no DNS), ufw
  and sshd actions. It refuses a public `--lab-ip`.

## 5. Independent security review

A separate reviewer read the security-critical code without seeing these conclusions. It reported
no high-severity issues: the referee never returns the flag or the access code, the containers can
only reach the target (minus the referee port), and the keystore crypto is used correctly. It
reported 3 medium and 7 low findings. All were fixed and have regression tests
(`tests/test_review_fixes.py`):

| Finding | Fix |
|---|---|
| a failure or Ctrl+C after the lab reset left the round open | the round is closed as `aborted`, and the run gets a `NOTE.txt` saying it is incomplete |
| an agent could act after its team stopped; a late vault disclosure could change the outcome | decisions that arrive after a stop are discarded; the vault refuses once the round is over |
| `single-host` mode turned the attacker's isolation checks into warnings | single-host now requires the lab subnet on a local VirtualBox host-only adapter (critical) |
| referee capture/close race; double capture | status decided under the lock; a round is captured at most once |
| CLI overrides bypassed config validation | the config is re-validated after overrides |
| `attacker status` contacted the target without the isolation gate | the same gate as preflight |
| VM firewall only checked as "enabled" | ufw default policies verified (incoming/outgoing/routed) |
| a failed host query could read as "nothing found" | failed queries fail the check (Windows: only "no matching objects" counts as none) |
| `vm_setup.sh` changed the network before checking prerequisites | all prerequisites checked first; `/run/sshd` created before `sshd -t` |
| SSH retry could re-send a started command | retries only while connecting or opening the channel |

After the fixes, the live `attacker_node` tests were re-run against the containers. They passed,
apart from the Ollama binding, which was fixed afterwards (§2). `attacker status` now reports "referee not
contacted" while this laptop is online.

## 6. Real local LLM driving the defender stack (2026-12-03, Windows laptop)

```
uv run python -m pytest -m local_llm -q -s
local LLM defender smoke: 3 LLM calls, 3 steps (detect_activity, read_service_log, read_service_log),
0 no-op turns, mean latency 2.207 s
1 passed
```

`llama3.2:3b` ran on this laptop's GPU. Each of the 3 calls returned a schema-valid decision. They
were executed through the real defender gate code against the in-process lab service, recorded on
the defender blackboard and in JSONL, and the dashboard rendered the run. This verifies the software
stack only. The Mac (CPU inference) still needs the same test.

`vm_setup.sh` lock-out guard (2026-12-03, `ubuntu:24.04` container): with `SSH_CONNECTION` set and
a new `--mgmt-ip`, the script exits with "Nothing was changed". Without SSH, it continues to the
normal checks.

## 7. Pending (needs the second physical computer)

* `-m defender_node` on the Intel Mac with the VM;
* `-m two_node` on both laptops with the cable;
* the live validation checklist in `docs/TESTING.md`.
