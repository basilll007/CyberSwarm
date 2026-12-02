import hashlib
import importlib.util
import json
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

TEST_FLAG = "CSW{0123456789abcdef01234567}"  # synthetic test constant (allowlisted in the publication audit)
TEST_CODE = "AC-1A2B3C4D"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def attacker_gate():
    return load_module("attacker_gate", ROOT / "lab" / "attacker" / "gate.py")


@pytest.fixture(scope="session")
def defender_gate_mod():
    return load_module("defender_gate", ROOT / "lab" / "defender" / "gate.py")


@pytest.fixture(scope="session")
def service_mod():
    return load_module("lab_service", ROOT / "lab" / "defender" / "service.py")


@pytest.fixture(scope="session")
def labctl_mod():
    return load_module("labctl", ROOT / "lab" / "defender" / "labctl.py")


@pytest.fixture()
def lab_service(tmp_path, service_mod):
    """The real lab service (portal, vault, admin API, referee) on ephemeral loopback ports, with an open round."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (tmp_path / "logs").mkdir()
    now = time.time()
    secret = {"flag": TEST_FLAG, "access_code": TEST_CODE, "code_version": 1, "run_id": "test-round",
              "round_opened": now, "round_deadline": now + 600}
    (state_dir / "secret.json").write_text(json.dumps(secret))
    (state_dir / "admin_token").write_text("t" * 48)
    state = service_mod.LabState(str(state_dir / "secret.json"), str(tmp_path / "logs" / "service.jsonl"), "t" * 48)
    servers = service_mod.build_servers(state, "127.0.0.1", 0, 0, 0, referee_port=0)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
    for t in threads:
        t.start()
    portal, vault, admin, referee = servers
    info = {"state": state, "dir": tmp_path, "secret": secret, "flag_sha256": hashlib.sha256(TEST_FLAG.encode()).hexdigest(),
            "portal_port": portal.server_address[1], "vault_port": vault.server_address[1],
            "admin_port": admin.server_address[1], "referee_port": referee.server_address[1],
            "log": tmp_path / "logs" / "service.jsonl", "servers": servers}
    yield info
    for s in servers:
        s.shutdown()
        s.server_close()


def make_config(tmp_path: Path, role: str, **sections):
    """Example config with all paths redirected into tmp_path, plus per-section overrides."""
    from cyberswarm.config import Config
    data = yaml.safe_load((ROOT / "config" / f"{role}.example.yaml").read_text(encoding="utf-8"))
    data["paths"] = {"experiments_dir": str(tmp_path / f"{role}-experiments"), "state_dir": str(tmp_path / f"{role}-state")}
    for section, values in sections.items():
        if isinstance(values, dict) and isinstance(data.get(section), dict):
            data[section].update(values)
        else:
            data[section] = values
    return Config.model_validate(data)


@pytest.fixture()
def swarm(tmp_path, lab_service, attacker_gate):
    """Attacker team on the real agent loop + real gate code + real lab service (scripted LLM)."""
    from harness import LocalGate, ScriptedDecider
    from cyberswarm.agents import RunContext
    from cyberswarm.attacker_node import build_attackers
    from cyberswarm.llm import JsonlWriter
    from cyberswarm.runtime import supervise
    from cyberswarm.verifier import FlagVerifier

    attacker_gate.COOKIE_JAR = str(tmp_path / "cookies.json")

    def run(scripts, max_iterations=6, time_limit=30.0):
        cfg = make_config(tmp_path, "attacker", simulation={"max_iterations": max_iterations, "time_limit_s": time_limit,
                                                             "step_delay_s": 0.05, "start_stagger_s": 0.1})
        run_dir = tmp_path / "run"
        run_dir.mkdir(exist_ok=True)
        gates = {n: LocalGate(lambda r, n=n: attacker_gate.dispatch(r, {"agent": n, "target": "127.0.0.1"}))
                 for n in ("attacker1", "attacker2")}
        expected = lab_service["flag_sha256"]
        verifier = FlagVerifier(expected, confirm=lambda flag: lab_service["state"].referee_submit(
            "test-round", flag, "127.0.0.1")[1]["valid"])
        ctx = RunContext(time_limit, max_iterations)
        trace = JsonlWriter(run_dir / "agent_trace.jsonl")
        decider = ScriptedDecider(scripts)
        agents, team, executor = build_attackers(cfg, run_dir, ctx, decider, gates, verifier, trace)
        trace.write({"ts": time.time(), "kind": "run_start", "role": "attacker"})
        supervise(agents, ctx, poll_s=0.05)
        trace.write({"ts": time.time(), "kind": "run_end"})
        return {"ctx": ctx, "agents": {a.agent_name: a for a in agents}, "team": team, "executor": executor,
                "gates": gates, "decider": decider, "run_dir": run_dir}

    return run
