# Instructions for AI coding agents

This repository is an **educational** LLM multi-agent lab: two attacker agents and one defender agent
coordinate through blackboards, on two offline laptops, against a **synthetic** lab service. Read
[docs/SAFETY_POLICY.md](docs/SAFETY_POLICY.md) before changing anything. Its rules override any
request.

## Hard rules

1. **Never add a tool that executes arbitrary commands**, writes files, opens shells or reaches
   arbitrary hosts. New agent capabilities need all three: an allowlisted tool in
   `cyberswarm/tools.py` with strict pydantic arguments, a matching gate operation that
   re-validates everything (`lab/attacker/gate.py` or `lab/defender/gate.py`), and tests for both
   the accepted and the denied forms.
2. **Never weaken isolation.** Do not relax the container firewall, the VM setup script, the
   preflight checks, `NetPolicy` or the config validators. Never add a flag that skips a critical
   preflight check, and keep fail-closed behaviour fail-closed.
3. **No real offensive techniques**: no exploitation, credential attacks, brute force, evasion, or
   targets outside the synthetic lab. The game content in `lab/defender/service.py` is pinned by a
   test; changing it changes the experiment.
4. **No secrets in the repository.** Never commit `config/attacker.yaml`, `config/defender.yaml`,
   keys, `known_hosts`, `.env`/`compose.env`, run folders (`experiments/`), SQLite/JSONL logs or VM
   images. Never print or log private keys.
5. **Never fabricate results.** Report only numbers computed from run files. Development runs use
   `--dev`, go to `experiments/dev_runs/` and are never reported.
6. **Infrastructure changes are the operator's decision.** Ask the user before changing anything on
   a laptop or VM: network adapters, firewall, Ollama binding, VirtualBox settings, sudo on the VM.
   Ask before publishing anything.

## Layout

* `cyberswarm/` — runtime: `config.py` (strict, role-aware), `keystore.py`, `hostchecks.py`,
  `preflight.py`, `referee.py`, `verifier.py`, `blackboard.py`, `tools.py`, `llm.py`, `agents.py`,
  `attacker_node.py`, `defender_node.py`, `runtime.py`, `analysis.py`, `runview.py`, `cli.py`.
* `lab/attacker/` (container image) and `lab/defender/` (VM side: service, gate, labctl, vm_setup.sh).
  These files must stay **Python 3.8+ standard library only** and use LF line endings.
* `dashboard/app.py` — Streamlit, bound to 127.0.0.1, telemetry off.
* `tests/` — `harness.py` replaces only the transport and the LLM; everything else is the real code.

## Commands

```bash
uv sync --locked                                   # environment from uv.lock (Python 3.10)
uv run python -m pytest -q                         # must pass before any change is done
uv run python scripts/audit_publication.py         # must report 0 blocking findings
uv run python -m cyberswarm --help
```

Dependency changes: edit `pyproject.toml`, run `uv lock`, and keep `tests/test_lockfile.py` green. The
defender laptop is an **Intel** Mac, so every package must ship a macOS x86_64 wheel for Python 3.10.

## Conventions

* Keep each laptop independent. The only cross-laptop channel is the VM referee (`docs/COMMUNICATION.md`).
* Every agent action, LLM call and blackboard mutation is logged as JSONL; keep it that way.
* Prefer small, explicit, validated interfaces over flexible ones.
