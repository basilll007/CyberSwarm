"""Live tests on the real laptops. They are deselected by default (see pyproject.toml) and only run with:

    uv run python -m pytest -m attacker_node    # Windows attacker laptop: Docker containers + Ollama
    uv run python -m pytest -m defender_node    # macOS defender laptop: VirtualBox VM + Ollama
    uv run python -m pytest -m two_node         # either laptop, with BOTH laptops on the lab cable

Each test uses the laptop's own config/<role>.yaml and skips when that file does not exist.
"""
import pytest

from conftest import ROOT
from cyberswarm.config import load_config
from cyberswarm.llm import JsonlWriter, OllamaDecider
from cyberswarm.tools import attacker_toolbox, decision_schema, defender_toolbox, parse_decision


def _cfg(role):
    path = ROOT / "config" / f"{role}.yaml"
    if not path.exists():
        pytest.skip(f"config/{role}.yaml not present on this computer")
    return load_config(path, role=role)


@pytest.fixture(scope="module")
def attacker_lab():
    from cyberswarm.attacker_lab import AttackerLab
    return AttackerLab(_cfg("attacker"))


@pytest.fixture(scope="module")
def defender_lab():
    from cyberswarm.defender_lab import DefenderLab
    lab = DefenderLab(_cfg("defender"))
    yield lab
    lab.close()


def _decide(cfg, policy, tb, tmp_path):
    d = OllamaDecider(cfg.llm, JsonlWriter(tmp_path / "llm.jsonl"), policy)

    def validator(data):
        dec = parse_decision(data, tb)
        tb.validate(dec.tool, dec.args)
        return dec

    return d.decide("probe", 1, "You are a lab agent. Tools:\n" + tb.describe(),
                    "Nothing is known yet. Choose your first action.", decision_schema(tb, ["probe"]), validator)


# ------------------------------------------------------------------ attacker laptop
@pytest.mark.attacker_node
def test_attacker_local_llm_decides(attacker_lab, tmp_path):
    out = _decide(attacker_lab.cfg, attacker_lab.policy, attacker_toolbox(), tmp_path)
    assert out.decision is not None


@pytest.mark.attacker_node
@pytest.mark.parametrize("name", ["attacker1", "attacker2"])
def test_attacker_gate_over_ssh_refuses_shell(attacker_lab, name):
    g = attacker_lab.attacker_gate(name)
    try:
        assert g.call("ping").output == f"pong agent={name}"
        denied = g.endpoint.exec("id")
        assert denied.exit_code == 2 and denied.output.startswith("DENIED")
    finally:
        g.close()


@pytest.mark.attacker_node
def test_attacker_containers_are_isolated(attacker_lab):
    from cyberswarm.preflight import AttackerPreflight
    pf = AttackerPreflight(attacker_lab.cfg, attacker_lab)
    for n in attacker_lab.cfg.attacker.nodes:
        ok, summary, _ = pf.container_firewall(n.container)
        assert ok, summary


@pytest.mark.attacker_node
def test_attacker_host_checks(attacker_lab):
    from cyberswarm.preflight import AttackerPreflight
    report = {c.name: c for c in AttackerPreflight(attacker_lab.cfg, attacker_lab).host_checks()}
    assert report["ollama_listener_loopback_only"].passed, report["ollama_listener_loopback_only"].summary
    assert report["ollama_local_model"].passed, report["ollama_local_model"].summary


# ------------------------------------------------------------------ defender laptop
@pytest.mark.defender_node
def test_defender_local_llm_decides(defender_lab, tmp_path):
    out = _decide(defender_lab.cfg, defender_lab.policy, defender_toolbox("active"), tmp_path)
    assert out.decision is not None


@pytest.mark.defender_node
def test_defender_gate_refuses_shell(defender_lab):
    g = defender_lab.defender_gate()
    try:
        assert g.call("ping").output == "pong defender-gate"
        assert g.endpoint.exec("cat /etc/passwd").exit_code == 2
    finally:
        g.close()


@pytest.mark.defender_node
def test_vm_is_isolated_and_locked_down(defender_lab):
    from cyberswarm.preflight import DefenderPreflight
    pf = DefenderPreflight(defender_lab.cfg, defender_lab)
    for fn in (pf.vm_running, pf.vm_nics, pf.vm_network, pf.vm_isolation):
        ok, summary, _ = fn()
        assert ok, summary


# ------------------------------------------------------------------ both laptops
@pytest.mark.two_node
def test_two_node_attacker_preflight_passes():
    from cyberswarm.attacker_lab import AttackerLab
    from cyberswarm.preflight import AttackerPreflight
    cfg = _cfg("attacker")
    report = AttackerPreflight(cfg, AttackerLab(cfg)).run()
    assert report["passed"], [c for c in report["checks"] if c["critical"] and not c["passed"]]


@pytest.mark.two_node
def test_two_node_defender_preflight_passes():
    from cyberswarm.defender_lab import DefenderLab
    from cyberswarm.preflight import DefenderPreflight
    cfg = _cfg("defender")
    lab = DefenderLab(cfg)
    try:
        report = DefenderPreflight(cfg, lab).run()
    finally:
        lab.close()
    assert report["passed"], [c for c in report["checks"] if c["critical"] and not c["passed"]]


@pytest.mark.two_node
def test_two_node_referee_reachable_only_from_the_orchestrator():
    from cyberswarm.attacker_lab import AttackerLab
    from cyberswarm.preflight import AttackerPreflight
    cfg = _cfg("attacker")
    lab = AttackerLab(cfg)
    info = lab.referee().round()
    assert info.status in ("open", "captured", "closed", "expired", "idle")
    pf = AttackerPreflight(cfg, lab)
    for n in cfg.attacker.nodes:
        ok, summary, res = pf.container_isolation(n.container, "172.30.57.254")
        assert ok and not res["referee"]["reachable"], summary
