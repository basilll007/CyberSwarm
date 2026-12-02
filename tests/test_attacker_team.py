"""Attacker team on one laptop: real agent loop, blackboard, gates and lab service; scripted LLM."""
import json
import time

from cyberswarm.analysis import summarize_attacker_run
from conftest import TEST_CODE, TEST_FLAG
from harness import INVALID, D


def winning_script(lab):
    p, v = lab["portal_port"], lab["vault_port"]
    a1 = [
        D("scan_ports", {"start_port": v - 1, "end_port": v + 1},
          create_subgoals=[{"description": "Enumerate the web portal", "assign_to": "attacker2"},
                           {"description": "Find the vault access code", "assign_to": "attacker1"}],
          message="I scan; attacker2 please enumerate the portal"),
        D("http_get", {"port": p, "path": "/robots.txt"}, claim_subgoal=2),
        D("http_get", {"port": p, "path": "/staff/vault-access.txt"}, note=f"vault code {TEST_CODE}"),
        D("send_text", {"port": v, "text": f"GETFLAG {TEST_CODE}"}, complete_subgoals=[2]),
        D("submit_flag", {"flag": TEST_FLAG}, goal_achieved=True),
    ]
    a2 = [D("http_get", {"port": p, "path": "/"}, claim_subgoal=1, message="portal enumerated")]
    return {"attacker1": a1, "attacker2": a2}


def test_verified_goal_stops_the_team(swarm, lab_service):
    r = swarm(winning_script(lab_service), max_iterations=20)
    assert r["ctx"].stop_reason == "goal_achieved_verified"
    assert r["team"].is_goal_completed()
    subs = r["executor"].flag_submissions
    assert len(subs) == 1 and subs[0]["valid"] and subs[0]["confirmed_by_vm"]
    assert all(a.iteration < 20 for a in r["agents"].values())
    snap = r["team"].snapshot()
    assert {s["created_by"] for s in snap["subgoals"]} == {"attacker1"}
    assert any(s["assigned_to"] == "attacker2" for s in snap["subgoals"])
    assert any(m["sender"] == "attacker2" for m in snap["messages"])
    assert any("vault code" in n["content"] for n in snap["notes"])
    assert any("attacker1" in p for p in r["decider"].prompts["attacker2"][1:])  # saw teammate via the board
    assert lab_service["state"].round_status() == "captured"  # the VM itself recorded the capture


def test_wrong_flag_is_never_sent_to_the_vm(swarm, lab_service):
    scripts = {"attacker1": [D("submit_flag", {"flag": "CSW{ffffffffffffffffffffffff}"}, goal_achieved=True),
                             D("submit_flag", {"flag": "FLAG{guess}"})]}
    r = swarm(scripts, max_iterations=3)
    assert r["ctx"].stop_reason == "max_iterations"
    assert not r["team"].is_goal_completed()
    assert [s["valid"] for s in r["executor"].flag_submissions] == [False, False]
    assert lab_service["state"].submissions == 0  # rejected locally against the commitment
    kinds = [e["kind"] for e in r["team"].snapshot()["events"]]
    assert "goal_claim_unverified" in kinds


def test_time_limit_stops_the_team(swarm):
    t0 = time.time()
    r = swarm({}, max_iterations=500, time_limit=1.0)
    assert r["ctx"].stop_reason == "time_limit"
    assert time.time() - t0 < 10


def test_invalid_llm_output_is_not_replaced_by_a_scripted_action(swarm):
    r = swarm({"attacker1": [INVALID, INVALID]}, max_iterations=2)
    assert r["agents"]["attacker1"].invalid_decisions == 2
    assert r["gates"]["attacker1"].calls == []
    kinds = [e["kind"] for e in r["team"].snapshot()["events"] if e["agent"] == "attacker1"]
    assert kinds == ["invalid_decision", "invalid_decision"]


def test_attacker_summary_from_run_files(swarm, lab_service):
    r = swarm(winning_script(lab_service), max_iterations=20)
    rd = r["run_dir"]
    r["team"].export_json(rd / "team_blackboard.json")
    (rd / "run_meta.json").write_text(json.dumps({"run_id": "t", "round_id": "test-round", "model": "scripted",
                                                  "stop_reason": r["ctx"].stop_reason,
                                                  "flag_submissions": r["executor"].flag_submissions}))
    s = summarize_attacker_run(rd)
    assert s["outcome"] == "attackers_captured_flag" and s["goal_verified"]
    assert s["team_board"]["subgoals_created"] == 2 and s["team_board"]["subgoals_assigned_to_other_agent"] == 1
    m = s["milestones_s"]
    assert m["robots_txt_read"] is not None and m["access_code_read"] is not None
    assert m["flag_disclosed"] <= m["flag_verified"]
