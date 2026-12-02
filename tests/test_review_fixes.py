"""Regression tests for the findings of the independent security review of v2.0."""
import argparse
import http.client
import json

import paramiko
import pytest
import yaml
from pydantic import ValidationError

from conftest import ROOT, TEST_CODE, TEST_FLAG, make_config
from cyberswarm.netpolicy import NetPolicy
from cyberswarm.referee import RefereeClient
from harness import D, LocalVmLab, PassingPreflight


# 1. an exception after the lab reset closes the round as "aborted" and marks the run incomplete
def test_defender_failure_after_reset_closes_the_round(tmp_path, lab_service, labctl_mod, defender_gate_mod):
    from cyberswarm.defender_node import DefenderNode
    cfg = make_config(tmp_path, "defender", defender={"log_mirror_s": 1})

    def broken_decider(c, log):
        raise RuntimeError("keychain refused")

    node = DefenderNode(cfg, lab=LocalVmLab(lab_service, labctl_mod, defender_gate_mod),
                        preflight_factory=lambda c, l: PassingPreflight("defender"), decider_factory=broken_decider)
    with pytest.raises(RuntimeError):
        node.run(print_fn=lambda *_: None)
    st = lab_service["state"]
    assert st.round_status() == "closed" and st.round_closed == "aborted"
    run_dir = next((cfg.experiments_dir / "runs").iterdir())
    assert "must not be reported" in (run_dir / "NOTE.txt").read_text()


# 2a. a decision that arrives after the team stopped is discarded, never executed
def test_no_action_after_stop(tmp_path):
    from cyberswarm.agents import AgentRunner, RunContext, ToolExecutor
    from cyberswarm.blackboard import Blackboard
    from cyberswarm.llm import DecisionOutcome, JsonlWriter
    from cyberswarm.tools import attacker_toolbox
    from harness import LocalGate

    ctx = RunContext(60, 5)
    gate = LocalGate(lambda r: (0, "ok"))

    class SlowDecider:
        def decide(self, agent, iteration, system, user, schema, validator):
            ctx.request_stop("time_limit")  # the stop arrives while the LLM is "thinking"
            return DecisionOutcome(validator(D("grab_banner", {"port": 3030})), 1, 0.0, [])

    board = Blackboard("team", tmp_path, ["attacker1"])
    a = AgentRunner("attacker1", "attacker", board, attacker_toolbox(), SlowDecider(),
                    ToolExecutor({"attacker1": gate}, ctx), ctx, "", "", JsonlWriter(tmp_path / "t.jsonl"))
    a.iteration = 1
    a.step()
    assert gate.calls == []
    assert "decision_discarded_after_stop" in (tmp_path / "t.jsonl").read_text()


# 2b. the vault refuses once the round is over, so late actions cannot change the outcome
def test_vault_refuses_after_the_round(attacker_gate, lab_service, tmp_path):
    attacker_gate.COOKIE_JAR = str(tmp_path / "c.json")
    lab_service["state"].close_round("deadline")
    code, out = attacker_gate.dispatch(f"send {lab_service['vault_port']} 'GETFLAG {TEST_CODE}'",
                                       {"agent": "attacker1", "target": "127.0.0.1"})
    assert "round is over" in out and TEST_FLAG not in out
    events = [json.loads(l)["event"] for l in lab_service["log"].read_text().splitlines()]
    assert "flag_disclosed" not in events and "round_over_attempt" in events


# 4. capture/close race and double capture
def test_referee_never_captures_a_closed_round_or_twice(lab_service):
    st = lab_service["state"]
    st.close_round("defender_finished")
    code, body = st.referee_submit("test-round", TEST_FLAG, "127.0.0.1")
    assert body["valid"] is False and st.captured is None and st.round_status() == "closed"
    with st.lock:
        st.round_closed = None
    assert st.referee_submit("test-round", TEST_FLAG, "a")[1]["valid"] is True
    first = dict(st.captured)
    assert st.referee_submit("test-round", TEST_FLAG, "b")[1]["valid"] is False
    assert st.captured == first


# 5. CLI overrides are re-validated
def test_cli_overrides_cannot_bypass_validation(tmp_path):
    from cyberswarm import cli
    data = yaml.safe_load((ROOT / "config" / "attacker.example.yaml").read_text())
    path = tmp_path / "attacker.yaml"
    path.write_text(yaml.safe_dump(data))
    base = dict(config=str(path), role="attacker", max_iterations=None, time_limit_s=None, defender_mode=None,
                step_delay_s=None, model=None)
    assert cli._cfg(argparse.Namespace(**{**base, "time_limit_s": 120})).simulation.time_limit_s == 120
    for bad in ({"time_limit_s": -5}, {"max_iterations": 1_000_000}, {"step_delay_s": -1}):
        with pytest.raises(ValidationError):
            cli._cfg(argparse.Namespace(**{**base, **bad}))


# 3 + 6. single-host needs a local host-only adapter; isolation gate is reusable (e.g. by `status`)
def test_single_host_requires_a_host_only_adapter(tmp_path, monkeypatch):
    from cyberswarm import preflight
    from test_preflight import FakeAttackerLabForPreflight, FakeProbes
    monkeypatch.setattr(preflight.BasePreflight, "ollama_model", lambda self: (True, "ok", {}))
    cfg = make_config(tmp_path, "attacker", lab_network={"mode": "single-host", "subnet": "192.168.56.0/24",
                                                         "target_ip": "192.168.56.101", "attacker_host_ip": "192.168.56.1",
                                                         "expected_peers": []})
    on_lan = FakeProbes(interfaces=[{"name": "Ethernet", "description": "Realtek PCIe GbE", "kind": "ethernet",
                                     "connected": True, "link": True, "ipv4": ["192.168.56.1"]}])
    pf = preflight.AttackerPreflight(cfg, FakeAttackerLabForPreflight(cfg), on_lan)
    assert "lab_link_configured" in pf.isolation_blockers()
    r = pf.run()
    assert not r["passed"] and "not attempted" in {c["name"]: c for c in r["checks"]}["target_is_cyberswarm_lab"]["summary"]
    host_only = FakeProbes(interfaces=[{"name": "Ethernet 2", "description": "VirtualBox Host-Only Ethernet Adapter",
                                        "kind": "ethernet", "connected": True, "link": True, "ipv4": ["192.168.56.1"]}])
    assert preflight.AttackerPreflight(cfg, FakeAttackerLabForPreflight(cfg), host_only).isolation_blockers() == []


# 7. ufw default policies are verified, not just "enabled"
def test_vm_firewall_policies_are_checked(tmp_path, monkeypatch):
    from cyberswarm import preflight
    from test_preflight import MAC_IFS, FakeDefenderLab, FakeProbes
    monkeypatch.setattr(preflight.BasePreflight, "ollama_model", lambda self: (True, "ok", {}))
    cfg = make_config(tmp_path, "defender")
    lab = FakeDefenderLab(facts={"interfaces": {"enp0s8": ["10.56.0.10/24"]}, "default_route": False,
                                 "ufw_enabled": True, "ufw_policies": {"input": "REJECT", "output": "ACCEPT",
                                                                        "forward": "DROP"}})
    r = preflight.DefenderPreflight(cfg, lab, FakeProbes(interfaces=MAC_IFS)).run()
    check = {c["name"]: c for c in r["checks"]}["vm_network_locked_down"]
    assert not r["passed"] and not check["passed"] and "default policies" in check["summary"]


def test_labctl_reads_ufw_policies(labctl_mod, tmp_path, monkeypatch):
    f = tmp_path / "ufw"
    f.write_text('IPV6=yes\nDEFAULT_INPUT_POLICY="REJECT"\nDEFAULT_OUTPUT_POLICY="DROP"\nDEFAULT_FORWARD_POLICY="DROP"\n')
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: real_open(f if p == "/etc/default/ufw" else p, *a, **k))
    assert labctl_mod.ufw_policies() == {"input": "REJECT", "output": "DROP", "forward": "DROP"}


# 8. a failed host query is a failed check, never "nothing found"
def test_failed_host_queries_fail_the_check():
    from cyberswarm.hostchecks import PS_NONE_OK, ProbeFailed, checked

    class P:
        returncode, stdout, stderr = 1, "", "The term 'Get-NetTCPConnection' is not recognized"

    with pytest.raises(ProbeFailed):
        checked(P(), "Get-NetTCPConnection")
    P.returncode = 0
    assert checked(P(), "x") is not None
    assert "CmdletizationQuery_NotFound" in PS_NONE_OK and "exit 3" in PS_NONE_OK


# 9. vm_setup.sh checks prerequisites before changing anything
def test_vm_setup_checks_before_changing():
    text = (ROOT / "lab" / "defender" / "vm_setup.sh").read_text()
    assert text.index("prerequisites (before ANY change)") < text.index("run netplan apply")
    assert text.index("mkdir -p /run/sshd") < text.index("run sshd -t")


# 10. an SSH request that may have started is never re-sent
def test_ssh_request_is_not_retried_after_it_started(tmp_path):
    from cyberswarm.sshgate import SSHEndpoint
    sent = []

    class Chan:
        def settimeout(self, t):
            pass

        def exec_command(self, cmd):
            sent.append(cmd)
            raise EOFError("connection dropped after the request was sent")

        def close(self):
            pass

    class Transport:
        def is_active(self):
            return True

        def open_session(self, timeout=None):
            return Chan()

    class Client:
        def get_transport(self):
            return Transport()

        def close(self):
            pass

    ep = SSHEndpoint("t", "127.0.0.1", 22, "u", None, tmp_path / "kh", NetPolicy())
    ep._connect = lambda: Client()
    with pytest.raises(EOFError):
        ep.exec("reset r1 900 9090")
    assert sent == ["reset r1 900 9090"]  # exactly once

    attempts = []

    def flaky_connect():
        attempts.append(1)
        if len(attempts) == 1:
            raise paramiko.SSHException("banner timeout")
        return Client()

    ep2 = SSHEndpoint("t", "127.0.0.1", 22, "u", None, tmp_path / "kh", NetPolicy())
    ep2._connect = flaky_connect
    with pytest.raises(EOFError):
        ep2.exec("ping")
    assert len(attempts) == 2  # connection set-up failures are retried once
