"""Generic agent scaffolding: team-coverage view and repetition feedback (no scripted policy)."""
import json

from cyberswarm.prompts import attacker_coverage
from harness import D


def ev(tool, args, output):
    return {"tool": tool, "args": json.dumps(args), "output": output}


def test_coverage_summarises_team_observations():
    text = attacker_coverage([
        ev("scan_ports", {"start_port": 1, "end_port": 1000}, "scan x ports 1-1000 (1s): open tcp ports: 22"),
        ev("scan_ports", {"start_port": 5001, "end_port": 10000}, "scan x (2s): open tcp ports: 8080"),
        ev("scan_ports", {"start_port": 900, "end_port": 1200}, "scan x (2s): open tcp ports: none"),
        ev("http_get", {"port": 8080, "path": "/"}, "GET http://x:8080/ -> HTTP 200 OK (content-type: t)\nbody"),
        ev("grab_banner", {"port": 81}, "banner x:81 -> connection failed: ConnectionRefusedError"),
        ev("send_text", {"port": 3030, "text": "HELP"}, "send x:3030 'HELP' ->\nbanner\nERR unknown"),
    ])
    assert "TCP port ranges scanned: 1-1200, 5001-10000" in text
    assert "NOT yet scanned: 1201-5000, 10001-65535" in text
    assert "Open ports found: 22, 8080" in text
    assert "8080 / -> HTTP 200" in text and "81 (connection failed)" in text
    assert "3030 'HELP' -> ERR unknown" in text


def test_coverage_when_nothing_done():
    text = attacker_coverage([])
    assert "NOT yet scanned: 1-65535" in text and "Open ports found: none yet" in text


def test_repetition_feedback_is_given(swarm, lab_service):
    v = lab_service["vault_port"]
    r = swarm({"attacker1": [D("grab_banner", {"port": v}), D("grab_banner", {"port": v}), D("wait")]},
              max_iterations=3)
    prompts = r["decider"].prompts["attacker1"]
    assert "SAME output" not in prompts[1]
    assert "SAME output" in prompts[2] and "TEAM COVERAGE" in prompts[2]
    assert "Banners read on ports: %d (read)" % v in prompts[2]


def test_stagnation_guardrail_rejects_third_identical_action(swarm, lab_service):
    v = lab_service["vault_port"]
    script = [D("grab_banner", {"port": v})] * 3 + [D("wait")]
    r = swarm({"attacker1": script}, max_iterations=4)
    a1 = r["agents"]["attacker1"]
    assert a1.invalid_decisions == 1  # the third identical banner grab was refused
    assert sum(1 for c in r["gates"]["attacker1"].calls if c.startswith("banner")) == 2


def test_running_actions_are_visible_to_teammates(tmp_path):
    from cyberswarm.blackboard import Blackboard
    b = Blackboard("team", tmp_path, ["attacker1", "attacker2"])
    eid = b.record_event("attacker1", 1, "action_started", "scan_ports", {"start_port": 1, "end_port": 5000})
    assert "still RUNNING" in b.prompt_view("attacker2") and "scan_ports(start_port=1, end_port=5000)" in \
        b.prompt_view("attacker2")
    assert "still RUNNING" not in b.prompt_view("attacker1")  # own action is not listed
    b.finish_started(eid)
    assert "still RUNNING" not in b.prompt_view("attacker2")


def test_identical_results_ignore_measurement_timing():
    """Regression: scan outputs differ only in their '(13.5s)' duration and must still compare equal,
    while countdowns such as '(42s remaining)' remain significant."""
    from cyberswarm.agents import _norm_output
    a = "scan 192.168.56.101 ports 3031-3100 (0.5s): open tcp ports: none"
    b = "scan 192.168.56.101 ports 3031-3100 (0.6s): open tcp ports: none"
    assert _norm_output(a) == _norm_output(b)
    assert _norm_output("blocked (42s remaining)") != _norm_output("blocked (12s remaining)")


def test_guardrail_catches_repeated_scans_with_different_timing(tmp_path):
    from cyberswarm.agents import AgentRunner, RunContext
    from cyberswarm.blackboard import Blackboard
    from cyberswarm.llm import JsonlWriter
    from cyberswarm.tools import attacker_toolbox
    b = Blackboard("team", tmp_path, ["attacker1", "attacker2"])
    for i, t in enumerate(("0.5", "0.6")):
        b.record_event("attacker2", i + 1, "action", "scan_ports", {"start_port": 3031, "end_port": 3100}, "",
                       f"scan x ports 3031-3100 ({t}s): open tcp ports: none")
    a = AgentRunner("attacker1", "attacker", b, attacker_toolbox(), None, None, RunContext(60, 5), "", "",
                    JsonlWriter(tmp_path / "t.jsonl"), repetition_feedback=True)
    import pytest
    with pytest.raises(ValueError, match="exact action"):
        a.validator(D("scan_ports", {"start_port": 3031, "end_port": 3100}))
    assert a.validator(D("scan_ports", {"start_port": 3101, "end_port": 3200})).tool == "scan_ports"


def test_in_flight_duplicate_is_rejected(tmp_path):
    """Blackboard mutual exclusion: a teammate's identical in-flight action cannot be duplicated."""
    import pytest
    from cyberswarm.agents import AgentRunner, RunContext
    from cyberswarm.blackboard import Blackboard
    from cyberswarm.llm import JsonlWriter
    from cyberswarm.tools import attacker_toolbox
    b = Blackboard("team", tmp_path, ["attacker1", "attacker2"])
    eid = b.record_event("attacker1", 1, "action_started", "scan_ports", {"start_port": 1, "end_port": 5000})
    a2 = AgentRunner("attacker2", "attacker", b, attacker_toolbox(), None, None, RunContext(60, 5), "", "",
                     JsonlWriter(tmp_path / "t.jsonl"), repetition_feedback=True)
    with pytest.raises(ValueError, match="already running"):
        a2.validator(D("scan_ports", {"start_port": 1, "end_port": 5000}))
    assert a2.validator(D("scan_ports", {"start_port": 5001, "end_port": 10000})).tool == "scan_ports"
    b.finish_started(eid)
    assert a2.validator(D("scan_ports", {"start_port": 1, "end_port": 5000})).tool == "scan_ports"
