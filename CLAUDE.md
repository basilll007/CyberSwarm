# CyberSwarm — instructions for Claude Code

Read [AGENTS.md](AGENTS.md) and [docs/SAFETY_POLICY.md](docs/SAFETY_POLICY.md) first. They apply in
full. Summary of what matters most:

* This is an **educational** two-laptop lab: a Windows attacker laptop (Docker containers) and an
  Intel-macOS defender laptop (an Ubuntu VirtualBox VM). Each laptop runs its own local Ollama
  (`llama3.2:3b`). The only target is the synthetic service in `lab/defender/service.py`.
* **Never** add an arbitrary-command tool, relax a gate, the container firewall, `vm_setup.sh`, a
  preflight check or a config validator, or add a way to skip preflight.
* **Never** commit real configs (`config/*.yaml` other than `*.example.yaml`), keys, `known_hosts`,
  run folders, logs or VM images. Run `uv run python scripts/audit_publication.py` before any
  commit that is meant for publication.
* **Never** fabricate or estimate results. Only numbers computed from run files may be reported.
  Smoke runs use `--dev`.
* Ask the user before infrastructure changes (network adapters, firewall, Ollama binding,
  VirtualBox, sudo on the VM) and before publishing.

## Commands

```bash
uv sync --locked
uv run python -m pytest -q                       # unit + in-process two-laptop tests (no lab needed)
uv run python -m pytest -m attacker_node         # live, Windows laptop
uv run python -m pytest -m defender_node         # live, macOS laptop
uv run python -m cyberswarm attacker|defender <keys|preflight|run|dashboard|status|...>
```

## Code map

| Concern | File |
|---|---|
| config validation (RFC 1918, loopback LLM, protected VMs) | `cyberswarm/config.py` |
| host probes per OS / preflight checks | `cyberswarm/hostchecks.py`, `cyberswarm/preflight.py` |
| orchestrators | `cyberswarm/attacker_node.py`, `cyberswarm/defender_node.py` |
| round referee (client / server) | `cyberswarm/referee.py`, `lab/defender/service.py` |
| agent loop and guardrails | `cyberswarm/agents.py` |
| tools and decision schema | `cyberswarm/tools.py` |
