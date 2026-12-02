"""Both laptops' orchestrators in one process: real AttackerNode + DefenderNode, real lab service with
the referee, real gate code. Only SSH/Docker/VM transport and the LLM are replaced (see harness.py).

These tests prove the v2 protocol: separate state, the round handshake, VM-confirmed flags and
independent stopping criteria, without needing the second physical computer."""
import json
import threading
import time

import pytest

from conftest import TEST_CODE, TEST_FLAG, make_config
from cyberswarm.attacker_node import AttackerNode, NoRound, PreflightFailed, round_watchdog
from cyberswarm.defender_node import DefenderNode
from cyberswarm.defender_node import PreflightFailed as DefenderPreflightFailed
from cyberswarm.runtime import Watchdog
from harness import D, FakeAttackerLab, LocalVmLab, PassingPreflight, ScriptedDecider


@pytest.fixture()
def nodes(tmp_path, lab_service, attacker_gate, defender_gate_mod, labctl_mod):
    attacker_gate.COOKIE_JAR = str(tmp_path / "cookies.json")
    with lab_service["state"].lock:  # the defender node must open the round itself
        lab_service["state"].round_deadline = 0.0

    def build(attacker_scripts, defender_scripts, a_sim=None, d_sim=None, tail=True, a_preflight=True,
              d_preflight=True, round_wait_s=20.0):
        acfg = make_config(tmp_path, "attacker", simulation={"step_delay_s": 0.05, "start_stagger_s": 0.1, **(a_sim or {})},
                           attacker={"round_poll_s": 1, "round_wait_s": round_wait_s, "max_round_age_s": 60})
        dcfg = make_config(tmp_path, "defender", simulation={"step_delay_s": 0.05, **(d_sim or {})},
                           defender={"round_poll_s": 1, "log_mirror_s": 1, "round_grace_s": 0})
        alab = FakeAttackerLab(attacker_gate, lab_service["referee_port"])
        dlab = LocalVmLab(lab_service, labctl_mod, defender_gate_mod)
        a_dec, d_dec = ScriptedDecider(attacker_scripts), ScriptedDecider(defender_scripts)
        anode = AttackerNode(acfg, lab=alab, preflight_factory=lambda c, l: PassingPreflight("attacker", a_preflight),
                             decider_factory=lambda c, log: a_dec)
        dnode = DefenderNode(dcfg, lab=dlab, preflight_factory=lambda c, l: PassingPreflight("defender", d_preflight),
                             decider_factory=lambda c, log: d_dec)
        out = {"alab": alab, "dlab": dlab, "a_dec": a_dec, "d_dec": d_dec, "acfg": acfg, "dcfg": dcfg}

        def run_both(defender_first_delay=0.0):
            res = {}

            def a():
                try:
                    res["a"] = anode.run(tag="t", print_fn=lambda *_: None)
                except Exception as exc:  # surfaced by the assertions below
                    res["a_exc"] = exc

            def d():
                time.sleep(defender_first_delay)
                try:
                    res["d"] = dnode.run(tag="t", tail=tail, print_fn=lambda *_: None)
                except Exception as exc:
                    res["d_exc"] = exc

            threads = [threading.Thread(target=a), threading.Thread(target=d)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=120)
            assert not any(t.is_alive() for t in threads), "a node did not stop"
            return res

        out["run_both"] = run_both
        return out

    return build


def _winning(lab):
    p, v = lab["portal_port"], lab["vault_port"]
    return {"attacker1": [D("http_get", {"port": p, "path": "/robots.txt"},
                            create_subgoals=[{"description": "read staff area", "assign_to": "attacker2"}]),
                          D("http_get", {"port": p, "path": "/staff/vault-access.txt"}, note=f"code {TEST_CODE}"),
                          D("send_text", {"port": v, "text": f"GETFLAG {TEST_CODE}"}),
                          D("submit_flag", {"flag": TEST_FLAG}, goal_achieved=True)],
            "attacker2": [D("http_get", {"port": p, "path": "/"}, claim_subgoal=1, message="portal root read")]}


def test_capture_stops_both_laptops_on_their_own_criteria(nodes, lab_service):
    n = nodes(_winning(lab_service), {"defender": [D("detect_activity", {"window_seconds": 300})]},
              a_sim={"max_iterations": 20, "time_limit_s": 60}, d_sim={"max_iterations": 400, "time_limit_s": 60,
                                                                        "step_delay_s": 0.2})
    res = n["run_both"](defender_first_delay=0.5)
    assert "a_exc" not in res and "d_exc" not in res, res
    a, d = res["a"], res["d"]
    assert a["outcome"] == "attackers_captured_flag" and a["stop_reason"] == "goal_achieved_verified"
    assert d["outcome"] == "attackers_captured_flag" and d["stop_reason"] == "round_captured"
    assert a["round_id"] == d["round_id"]
    # separate state on each laptop: different run folders, different boards
    adir = next((n["acfg"].experiments_dir / "runs").iterdir())
    ddir = next((n["dcfg"].experiments_dir / "runs").iterdir())
    assert (adir / "team_blackboard.json").exists() and not (adir / "defender_blackboard.json").exists()
    assert (ddir / "defender_blackboard.json").exists() and not (ddir / "team_blackboard.json").exists()
    # the attacker laptop only ever held the commitment, never the flag in clear text outside tool output
    rnd = json.loads((adir / "round.json").read_text())
    assert rnd["flag_sha256"] == lab_service["flag_sha256"] and TEST_FLAG not in json.dumps(rnd)
    # the defender's VM log shows the referee capture; the defender's agent never saw referee events
    vm_events = [json.loads(l) for l in (ddir / "vm_service_log.jsonl").read_text().splitlines()]
    assert any(e.get("event") == "round_captured" for e in vm_events)
    for prompt in n["d_dec"].prompts.get("defender", []):
        assert "referee" not in prompt


def test_defender_protects_the_flag(nodes, lab_service):
    n = nodes({}, {"defender": [D("block_ip", {"ip": "127.0.0.1", "seconds": 60})]},
              a_sim={"max_iterations": 3, "time_limit_s": 30},
              d_sim={"max_iterations": 4, "time_limit_s": 30, "step_delay_s": 1.0}, tail=False)
    res = n["run_both"]()
    assert "a_exc" not in res and "d_exc" not in res, res
    assert res["a"]["outcome"] == "flag_not_captured" and res["a"]["stop_reason"] in ("max_iterations", "round_closed")
    d = res["d"]
    assert d["outcome"] == "defender_protected_flag" and d["round_status"] == "closed"
    assert d["defender"]["response_actions"] == {"block_ip": 1}


def test_defender_keeps_recording_until_the_round_ends(tmp_path):
    """After its agent stops, the defender laptop waits for the VM round to end, then closes it."""
    statuses = iter(["open", "open", "expired"])
    calls = []

    class Lab:
        def vm_round(self):
            st = next(statuses, "expired")
            calls.append(st)
            return {"status": st, "deadline_in_s": 1.0}

        def vm_close_round(self, reason):
            calls.append("close:" + reason)
            return {"ok": True}

    from cyberswarm.llm import JsonlWriter
    cfg = make_config(tmp_path, "defender")
    node = DefenderNode(cfg, lab=Lab(), sleep=lambda s: None)
    final = node._finish_round(True, 60, JsonlWriter(tmp_path / "r.jsonl"), lambda *_: None)
    assert calls[:3] == ["open", "open", "expired"] and "close:deadline" in calls
    assert final["status"] == "expired"


def test_round_closed_by_defender_stops_attackers(nodes, lab_service):
    n = nodes({}, {}, a_sim={"max_iterations": 500, "time_limit_s": 60, "step_delay_s": 0.1},
              d_sim={"max_iterations": 3, "time_limit_s": 30, "step_delay_s": 1.5}, tail=False)
    res = n["run_both"]()
    assert "a_exc" not in res and "d_exc" not in res, res
    assert res["a"]["stop_reason"] == "round_closed"
    assert res["d"]["round_status"] == "closed"


def test_defender_block_is_seen_by_attackers(nodes, lab_service):
    p = lab_service["portal_port"]
    n = nodes({"attacker1": [D("wait"), D("wait"), D("wait"), D("http_get", {"port": p, "path": "/"})]},
              {"defender": [D("block_ip", {"ip": "127.0.0.1", "seconds": 60})]},
              a_sim={"max_iterations": 4, "time_limit_s": 30, "step_delay_s": 0.5},
              d_sim={"max_iterations": 6, "time_limit_s": 30, "step_delay_s": 1.0}, tail=False)
    res = n["run_both"]()
    assert "a_exc" not in res, res
    assert res["a"]["blocked_responses_seen"] >= 1


def test_attacker_aborts_when_no_round_opens(tmp_path, lab_service, attacker_gate):
    with lab_service["state"].lock:
        lab_service["state"].round_deadline = 0.0  # idle: the defender laptop never opened a round
    cfg = make_config(tmp_path, "attacker", attacker={"round_poll_s": 1, "round_wait_s": 1.5})
    node = AttackerNode(cfg, lab=FakeAttackerLab(attacker_gate, lab_service["referee_port"]),
                        preflight_factory=lambda c, l: PassingPreflight(), decider_factory=lambda c, log: ScriptedDecider({}))
    with pytest.raises(NoRound):
        node.run(print_fn=lambda *_: None)
    run_dir = next((cfg.experiments_dir / "runs").iterdir())
    assert json.loads((run_dir / "summary.json").read_text())["status"] == "aborted_no_round"
    assert not (run_dir / "agent_trace.jsonl").exists()


def test_failed_preflight_starts_no_agent_on_either_laptop(nodes, lab_service):
    n = nodes({}, {}, a_preflight=False, d_preflight=False)
    res = n["run_both"]()
    assert isinstance(res["a_exc"], PreflightFailed) and isinstance(res["d_exc"], DefenderPreflightFailed)
    assert lab_service["state"].round_status() == "idle"  # the lab was never reset / no round opened
    for cfg in (n["acfg"], n["dcfg"]):
        run_dir = next((cfg.experiments_dir / "runs").iterdir())
        assert json.loads((run_dir / "summary.json").read_text())["status"] == "aborted_preflight"
        assert not (run_dir / "agent_trace.jsonl").exists()


def test_watchdog_fails_closed_when_the_link_is_lost():
    calls = []

    def broken():
        calls.append(1)
        raise OSError("cable unplugged")

    w = Watchdog(broken, every_s=0, failure_reason="lab_link_lost", max_failures=3)
    assert [w.poll(now=i + 1.0) for i in range(3)] == [None, None, "lab_link_lost"]


def test_round_watchdog_reasons():
    class R:
        def __init__(self, rid, status):
            self.round_id, self.status = rid, status

    class Ref:
        def __init__(self, r):
            self.r = r

        def round(self):
            return self.r

    class Ex:
        flag_submissions = []

    assert round_watchdog(Ref(R("x", "open")), "x", Ex())() is None
    assert round_watchdog(Ref(R("y", "open")), "x", Ex())() == "round_replaced"
    assert round_watchdog(Ref(R("x", "expired")), "x", Ex())() == "round_expired"
    assert round_watchdog(Ref(R("x", "captured")), "x", Ex())() == "round_captured"
    Ex.flag_submissions = [{"valid": True}]
    assert round_watchdog(Ref(R("x", "captured")), "x", Ex())() == "goal_achieved_verified"
