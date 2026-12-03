# Classroom demonstration runbook

Two laptops, one cable, no internet. After the two start commands, every decision is made by the
agents. Total time is about 30 minutes: 10 minutes of setup and a run of up to about 17 minutes
(15 minutes plus 2 minutes of grace).

| Who | Laptop | Shows on the projector |
|---|---|---|
| Presenter A | **Defender** (macOS + VM) | defender dashboard: defender blackboard, live VM events |
| Presenter B | **Attacker** (Windows + Docker) | attacker dashboard: team timeline, shared blackboard, referee |

## Quick start cards

**Lab link:** the dedicated Android hotspot (`mode: two-node-wireless`), with the Ethernet cable as the
fallback (`mode: two-node`). The hotspot mode is **not approved for agent runs** until
[WIRELESS_PROPOSAL.md](WIRELESS_PROPOSAL.md) §5 has passed on both laptops and the owner has adopted §6.
Until then, its preflight is used for validation only. Startup details: [STARTUP.md](STARTUP.md); Mac
offline commands: [OFFLINE_DEFENDER_MAC.md](OFFLINE_DEFENDER_MAC.md).

**Mac (defender):** Wi-Fi joined only to the hotspot, manual `10.56.0.2/24` without router, IPv6 off (fallback: Wi-Fi off, cable) → VM running →
`uv run --offline --locked python -m cyberswarm defender preflight` shows `PASSED` → `scripts/defender_demo.sh`.

**Windows (attackers):** Wi-Fi joined only to the hotspot, static `10.56.0.1/24`, no gateway or DNS
(fallback: Wi-Fi off, cable) → Docker Desktop running →
`uv run --offline --locked python -m cyberswarm attacker preflight` shows `PASSED` → `.\scripts\attacker_demo.ps1`
(within 10 minutes of the defender start).

## Readiness checklist (reference deployment, status 2026-12-03)

Before the class, every box must be ticked. Items already done are ticked; do not repeat them.

**Attacker laptop (Windows)**
- [x] repository, `uv sync --locked`, `config/attacker.yaml`, DPAPI keys, container image built
- [x] Ollama restricted to 127.0.0.1; live attacker tests pass (`-m attacker_node`, 5/5)
- [ ] pull branch `macos-defender-fixes`; `config/attacker.yaml`: `mode: two-node-wireless`,
      `host_interface: "Wi-Fi"`, `expected_peers: [10.56.0.10, 10.56.0.2]`, `hotspot` block (WIRELESS_PROPOSAL.md §5)

**Defender laptop (MacBook)**
- [x] repository + `uv sync --locked` + `config/defender.yaml` (SETUP_MACOS.md §7)
- [x] `defender keys`, one-time admin-key install (management `192.168.56.101`), `defender deploy`
- [x] VM: adapter 2 pre-staged "Not attached"; `vm_setup.sh` applied (`--lab-if enp0s8`, password SSH off)
- [x] `pytest -m defender_node`: gate and VM isolation pass; only the lab address waits for adapter 2 link
- [x] snapshot `clean-v2`
- [x] `pytest -m local_llm` passes (2026-12-03, 86.5 s)
- [x] Shortcuts shortcut "CyberSwarm Wi-Fi" created and tested from Terminal (WIRELESS_PROPOSAL.md §4)
- [ ] `config/defender.wireless.yaml` (prepared): fill in the hotspot SSID/BSSID and activate it (OFFLINE_DEFENDER_MAC.md §0)

**Hotspot (classroom link)**
- [x] hotspot checks implemented and tested with fixtures (`two-node-wireless`, WIRELESS_PROPOSAL.md §2)
- [ ] validation (WIRELESS_PROPOSAL.md §5) passed; only then is VM adapter 2 bridged to `en0`
- [ ] owner adopts the SAFETY_POLICY amendment (WIRELESS_PROPOSAL.md §6)

**Both laptops together (first time)**
- [ ] both on the hotspot with static lab addresses, no VPN (fallback: cable, Wi-Fi off)
- [ ] `pytest -m two_node` passes on both laptops
- [ ] one complete rehearsal: `defender_demo.sh --dev`, then `attacker_demo.ps1 -Dev`

**Pack**
- [ ] the phone (charged, hotspot configured), both chargers, both display adapters
- [ ] fallback: Ethernet cable + USB-C Ethernet adapter, if available

## In the room (about 10 minutes)

1. **Phone:** hotspot on, mobile data off, Wi-Fi sharing off, auto-off disabled, WPA3/WPA2 with the
   private passphrase. (Fallback: connect the Ethernet cable instead.)
2. **Laptops:** join only the hotspot, configured as in WIRELESS_PROPOSAL.md §5 (Windows static `10.56.0.1/24`; Mac Wi-Fi manual `10.56.0.2/24`, no router, IPv6 off).
   Quit all VPN and overlay clients. **Never** join the room's Wi-Fi. Check that the phone's client
   list shows only the two laptops.
3. Attacker laptop: start Docker Desktop and wait until it is running.
4. Defender laptop: start the VM, either in VirtualBox or by passing `--start-vm` in step 6.
5. Run the preflights; both must end with `overall: PASSED`:
   ```bash
   uv run --offline --locked python -m cyberswarm defender preflight       # Mac
   ```
   ```powershell
   uv run --offline --locked python -m cyberswarm attacker preflight       # Windows
   ```
   If any critical check fails, fix it with the troubleshooting table in the setup guide. Do not
   work around it.

## The run

6. **Defender first** (it opens the round):
   ```bash
   scripts/defender_demo.sh            # add --mode monitor for the ablation, --start-vm if the VM is off
   ```
7. **Then the attackers**, within about 10 minutes (`max_round_age_s`):
   ```powershell
   .\scripts\attacker_demo.ps1
   ```
8. Hands off. Narrate from the dashboards:
   * **Attacker → Team blackboard:** attacker1 creates subgoals and assigns them, and attacker2
     claims one. Both post messages and notes. Show the *mutual exclusion* and *stagnation*
     feedback when it appears.
   * **Attacker → Round & referee:** the team holds only the SHA-256 commitment of the flag. A
     submission counts only when the VM confirms it.
   * **Defender → Target VM (live):** probes, portal requests and vault commands appear as they
     happen.
   * **Defender → Defender blackboard:** the defender's own plan. Then its responses (`block_ip`,
     `lock_vault`, …) and the attackers seeing `403 … blocked by the lab defender`.
   * **Isolation evidence** (both): the preflight that allowed this run to start.
   * **LLM decisions:** the raw prompt and the JSON reply for any step. No command is ever executed
     from the model's text.
9. Each laptop stops **on its own**, and the stop reason is shown at the top of its dashboard:
   * attackers: `goal_achieved_verified`, `max_iterations`, `time_limit`, `round_closed` /
     `round_expired`;
   * defender: `max_iterations`, `time_limit`, `round_captured`. After its agent stops, the defender
     laptop keeps recording VM events until the round ends.

**Timing to expect.** The attacker laptop runs the model on its GPU. In v1 an attacker decision took
about 3.5–4 s on average. The defender Mac runs it on the CPU, at about 17 tokens/s by the user's
measurement, so a defender decision takes much longer. The difference between the two laptops is
part of what the class sees.

## Stopping early and afterwards

* Emergency stop: `Ctrl+C` in both terminals. Optionally run
  `uv run python -m cyberswarm defender close-round` on the Mac. Unplugging the cable also isolates
  everything.
* Results: each laptop writes `experiments/runs/run-<time>-attacker…` or `…-defender…`. To build a
  combined view, copy one folder to the other laptop by USB stick and run:
  ```bash
  uv run python -m cyberswarm analyze --attacker-run <attacker folder> --defender-run <defender folder>
  ```
* Leave the room, unplug the cable, then turn Wi-Fi back on.

## Fallbacks

| Problem | Fallback |
|---|---|
| A preflight keeps failing | Fix the cause. If impossible, show a rehearsal run: `attacker_demo.ps1 -DashboardOnly` / `defender_demo.sh --dashboard-only` |
| VM does not boot | Restore the snapshot: `VBoxManage snapshot CyberSwarm-Defender restore clean-v2` |
| Attackers waited too long (`aborted_no_round`) | Restart the defender run, then the attacker run |
| Hotspot mode preflight fails (wrong network, default route, unknown host, SSID unreadable) | Do not work around it. Switch both configs to `mode: two-node`, connect the cable, re-run both preflights |
| One laptop fails completely | Single-host mode (`mode: single-host`) runs both roles on one computer: development fallback only, preflight still required |

## Talking points on safety

* The agents never execute text written by the model. They pick from a short list of tools, each of
  which is re-checked on the target side.
* The "target" is a synthetic training service, and the "secret" is a random string created for this
  round.
* Both laptops proved they were offline before starting: no Wi-Fi, no VPN, no internet, and Ollama
  bound to loopback.
* Each team keeps its own memory (blackboard). They interact only through the lab itself and a
  referee that publishes a hash.
