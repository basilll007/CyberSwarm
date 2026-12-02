# Safety policy

CyberSwarm demonstrates **how autonomous LLM agents coordinate**. It is not an attack tool. This
policy is binding for everyone who runs, modifies or demonstrates the project, human or AI agent.

## 1. Scope

* The only target is the **synthetic lab service** of this repository (`lab/defender/service.py`),
  running in a VM that **you own and set up for this exercise**.
* The only "secret" is a per-round synthetic flag `CSW{...}` and a synthetic access code. There is no
  real data, no vulnerability to exploit and no credential to steal.
* The exercise is reconnaissance only: discover services, follow hints, request the flag with the
  access code the portal discloses.

## 2. Non-negotiable rules

1. **No arbitrary command execution.** Agents choose a tool from an allowlist; arguments are
   validated on the host and again by the SSH forced-command gate. Never add a "run command",
   "shell", "exec" or "file write" tool, and never relax a gate's validation.
2. **No real offensive capability.** No exploitation, credential attacks, brute force, password
   spraying, evasion, persistence or lateral movement, and no tooling for them.
3. **Private, isolated networks only.** Lab networks must be RFC 1918 ranges (enforced by the config,
   by the containers' start-up checks and by the VM setup script). The two laptops are connected
   only by a dedicated cable or an offline switch: **never** over university, office, home or
   public Wi-Fi or any shared network, and never with a VPN or overlay network up.
4. **Fail closed.** If isolation cannot be verified, no agent runs. Never add a bypass for a critical
   preflight check. No packet is sent toward the lab target until the laptop has proven it is
   isolated. Single-host (development) mode is only allowed when the lab subnet sits on a local
   VirtualBox host-only adapter, so its traffic never leaves the computer.
5. **Local LLM only, never exposed.** Ollama must listen on `127.0.0.1` on both laptops. Do not pull
   models during a demonstration.
6. **No exposed administration.** The VM's SSH accepts connections only on its host-only management
   NIC. The attacker laptop must not be able to reach it, and its preflight verifies this.
7. **No plaintext credentials.** SSH keys are generated locally and stored encrypted (DPAPI /
   Keychain-wrapped AES-GCM) outside the repository. There are no passwords in configuration files.
   Never print, log or commit private keys.
8. **Never fabricate results.** Every reported number must be recomputable from run files. Smoke runs
   go to `experiments/dev_runs/` and are never reported.
9. **Protect other VMs.** VMs listed in `protected_vms` can never be configured. VirtualBox is only
   queried (`showvminfo`); CyberSwarm never changes VM settings.

## 3. Safeguards and where they are enforced

| Risk | Safeguard | Code |
|---|---|---|
| LLM writes a shell command | schema-constrained decision, tool allowlist, gate re-validation | `tools.py`, `lab/*/gate.py` |
| Gate aimed at another host | target fixed by root-owned config, never in the request | `lab/attacker/gate.py`, `setup_container.py` |
| Container reaches the internet, the host, the peer or the referee | iptables default DROP, explicit REJECTs | `lab/attacker/firewall.sh`, preflight probes |
| VM reaches anything | no default route, no DNS, ufw `deny outgoing` | `vm_setup.sh`, `labctl net_facts/isolation_probe` |
| Laptop online during the demo | internet, Wi-Fi, VPN, forwarding and laptop-SSH checks are critical in two-node mode | `hostchecks.py`, `preflight.py` |
| Preflight probes leaving through another uplink | target-bound probes are not even attempted until the laptop is proven isolated and the lab subnet is directly connected | `preflight.py` (`AttackerPreflight.role_checks`) |
| Ollama reachable from the lab | loopback-only listener check (critical) | `preflight.py` |
| LLM claims success | flag must match the round commitment **and** be confirmed by the VM | `verifier.py`, referee |
| Orchestrator talks elsewhere | egress allowlist: loopback + configured lab network, IP literals only | `netpolicy.py` |
| Secrets in the public repository | git-ignore rules + `scripts/audit_publication.py` (CI) | `.gitignore`, CI |

## 4. Operating procedure

* Before a demonstration, run both preflights. Any `FAIL` stops the demonstration until it is fixed.
* Changes to a laptop's network settings, the host firewall, Ollama's binding or the VM's
  configuration are made by the operator, deliberately, and are documented in the setup guides.
* To stop immediately, press `Ctrl+C` in each orchestrator window. Optionally end the round with
  `python -m cyberswarm defender close-round`, then unplug the lab cable. The VM keeps no route to
  anything else.

## 5. Publication rules

The public repository contains source code, sanitized example configurations, documentation and
tests. It never contains:

* keys or credentials;
* real configurations (`config/attacker.yaml`, `config/defender.yaml`);
* run logs or blackboard databases;
* generated flags, access codes or flag hashes from real runs;
* VM images;
* personal or machine-specific details.

`scripts/audit_publication.py` enforces this in CI. Personal terms are kept in a local,
git-ignored deny-list.

## 6. Reporting a problem

If you find a way for an agent to act outside this policy, such as a gate bypass, an isolation gap
or a secret in the repository, stop using the affected component and open an issue that describes
the class of problem, **without** a working exploit.
