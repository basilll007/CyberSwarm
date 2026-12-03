# CyberSwarm v2 — an LLM agent swarm on two offline laptops

CyberSwarm is an **educational** multi-agent system for a cybersecurity course. Two **attacker agents**
and one **defender agent** each make every decision with a **local Llama model** (Ollama,
`llama3.2:3b`). They coordinate through **blackboards** and act only through **allowlisted tools**
behind SSH forced-command gates. The "target" is a **harmless synthetic lab service**, and the
attackers' goal is a per-round synthetic flag (`CSW{...}`). The system contains no exploitation,
no credential attacks and no arbitrary shell.

Version 2 runs the exercise on **two physical computers** that are joined only by a dedicated cable.
Each computer has its own LLM, its own team state, its own dashboard and its own stopping criteria.
After the operator starts the two nodes, no human makes any decision.

```
 ATTACKER LAPTOP (Windows)                         DEFENDER LAPTOP (Intel macOS)
 ─────────────────────────                         ──────────────────────────────
 Ollama 127.0.0.1 (llama3.2:3b)                    Ollama 127.0.0.1 (llama3.2:3b)
 attacker orchestrator                             defender orchestrator
  ├ attacker1 ┐ team blackboard (SQLite+JSONL)      └ defender ── defender blackboard (separate)
  └ attacker2 ┘                                     admin SSH ──► VM management NIC (host-only)
 Docker: 2 containers, egress firewall:                         ┌──────────────────────────────┐
   TCP → target only, referee port rejected                     │ Ubuntu VM  (VirtualBox)       │
 dashboard 127.0.0.1:8501                                       │  Lab Portal  :8080 (synthetic)│
        │                                                       │  Lab Vault   :3030 (flag)     │
        └──── dedicated Ethernet cable, 10.56.0.0/24 ──────────►│  Referee     :9090 (rounds)   │
              (no Wi-Fi, no internet, no other hosts)           │  ufw: reject all else, no     │
                                                                │  outbound, no default route   │
                                                 dashboard      └──────────────────────────────┘
                                                 127.0.0.1:8501
```

## How the two laptops interact

1. The **defender laptop** runs its offline preflight, resets the VM lab (new flag and access code)
   and **opens a round** on the VM's referee. Only the flag's SHA-256 commitment is published.
2. The **attacker laptop** runs its own offline preflight, verifies that the target *is* the
   CyberSwarm lab (referee attestation), waits for a fresh open round and then starts its agents.
3. The attackers explore the synthetic portal and vault through their containers' SSH gates. The
   defender watches the VM's logs and responds with bounded, temporary measures.
4. A flag counts only if it matches the round commitment **and** the VM's referee confirms it.
5. Each laptop stops on **its own** criteria:
   * attackers: verified flag, iteration budget, time limit, round closed, or lab link lost;
   * defender: iteration budget, time limit, round captured, or VM unreachable.

   The defender laptop keeps recording evidence until the round ends.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/COMMUNICATION.md](docs/COMMUNICATION.md)

## Safety model (summary)

* **No LLM-generated commands.** The LLM picks one tool from a role allowlist. Arguments are
  validated twice: by pydantic on the host, and again by the forced-command gate on the target side.
  The target address is fixed by root-owned configuration, never by the request.
* **Offline and fail-closed.** In two-node mode, each laptop must pass these checks before any agent
  starts:
  * the laptop itself: no internet, Wi-Fi off, no VPN, no IP forwarding;
  * Ollama: listening on loopback only, model present;
  * attacker side: containers firewalled, container probes clean, the target's admin SSH not
    reachable over the cable;
  * defender side: VM NICs isolated, no default route, firewall on, the VM cannot reach either
    laptop's Ollama.
* **Private networks only.** Lab networks must be RFC 1918 ranges. The configuration refuses
  public targets, an LLM endpoint that is not on loopback, and any VM listed as protected.
* **No plaintext credentials.** SSH keys are generated locally and stored encrypted: DPAPI on
  Windows, AES-GCM with the key in the macOS Keychain. Each laptop holds only its own role's keys,
  outside the repository.
* **Verified results only.** Every number in a summary is recomputed from the run's own log files.

Full policy: [docs/SAFETY_POLICY.md](docs/SAFETY_POLICY.md)

## Quick start

| Step | Attacker laptop (Windows) | Defender laptop (macOS) |
|---|---|---|
| Setup guide | [docs/SETUP_WINDOWS.md](docs/SETUP_WINDOWS.md) | [docs/SETUP_MACOS.md](docs/SETUP_MACOS.md) |
| Environment | `uv sync --locked` | `uv sync --locked` |
| Config | `uv run python -m cyberswarm init attacker` | `uv run python -m cyberswarm init defender` |
| Keys | `... attacker keys` | `... defender keys` (+ one-time key install) |
| Lab | `... attacker lab-up` | `... defender deploy`, then `vm_setup.sh` in the VM |
| Check | `... attacker preflight` | `... defender preflight` |
| Run | `.\scripts\attacker_demo.ps1` | `scripts/defender_demo.sh` (start this one first) |

`...` means `uv run python -m cyberswarm`. Everyday start: [docs/STARTUP.md](docs/STARTUP.md).
Classroom runbook: [docs/CLASSROOM_DEMO.md](docs/CLASSROOM_DEMO.md). The classroom lab link is a
dedicated Android hotspot, with Ethernet as the fallback. Its decision record, the guarantees a hotspot
weakens, and its validation are in [docs/WIRELESS_PROPOSAL.md](docs/WIRELESS_PROPOSAL.md). The
hotspot runs in `mode: two-node-wireless`, whose preflight pins the hotspot and fails closed. It is not
approved for agent runs until the two-laptop validation has passed.

Both nodes also run on a single computer (`mode: single-host`, the v1 layout) for development.

## Repository layout

```
cyberswarm/          Python package: config, keystore, hostchecks, preflight, referee, blackboard,
                     tools, llm, agents, attacker_node, defender_node, analysis, runview, cli
lab/attacker/        container image: sshd (forced command), gate.py, egress firewall, fail-closed setup
lab/defender/        VM side: service.py (synthetic target + referee), gate.py, labctl.py, vm_setup.sh
lab/docker-compose.yml
config/*.example.yaml  sanitized configuration examples (real configs are git-ignored)
dashboard/app.py     role-aware Streamlit dashboard (127.0.0.1 only, telemetry off)
scripts/             classroom launchers, publication audit
tests/               unit + in-process two-laptop tests; live tests behind markers
docs/                architecture, communication, safety, setup, classroom, testing, v1 findings
```

## Tests

```bash
uv run python -m pytest -q                    # unit tests, any OS, no lab needed
uv run python -m pytest -m attacker_node      # on the Windows laptop with its containers
uv run python -m pytest -m defender_node      # on the Mac with its VM
uv run python -m pytest -m two_node           # with both laptops on the lab cable
```

The unit suite includes a test that runs both laptops' orchestrators against the real lab service
and referee in one process. See [docs/TESTING.md](docs/TESTING.md) for which tests need the second
physical computer.

## Status

* **v1.0** ran on one Windows host and produced the reported results (10 runs with `llama3.2:3b`).
  [docs/FINDINGS_V1.md](docs/FINDINGS_V1.md) summarizes them, with local details removed.
* **v2.0** is the portable two-laptop version. Its unit tests and in-process two-node tests pass on
  Windows. Live validation on the two physical laptops is the next step: see the checklist in
  [docs/TESTING.md](docs/TESTING.md). No v2 experiment results are reported yet.

## License

The original code and documentation in this repository are released under the [MIT License](LICENSE).
Third-party packages (listed in `pyproject.toml` / `uv.lock`) are not included in the repository and
remain under their own licenses. The Ollama model weights (`llama3.2:3b`) are downloaded separately
under Meta's Llama license and are not part of this repository.

## Responsible use

This project is for teaching how autonomous agents coordinate in an **isolated lab that you own**.
The tools only work against the synthetic lab service. Do not adapt them to real systems or
networks. See [docs/SAFETY_POLICY.md](docs/SAFETY_POLICY.md).
