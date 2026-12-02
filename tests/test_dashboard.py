"""Both laptops' dashboards render completed and in-progress runs (temp folders only)."""
import json
import shutil
from pathlib import Path

from streamlit.testing.v1 import AppTest

from conftest import make_config
from cyberswarm.analysis import summarize_attacker_run
from cyberswarm.defender_node import DefenderNode
from cyberswarm.runview import list_runs, load_run
from harness import D, LocalVmLab, PassingPreflight, ScriptedDecider
from test_attacker_team import winning_script

APP = str(Path(__file__).resolve().parent.parent / "dashboard" / "app.py")


def test_attacker_dashboard(swarm, lab_service, tmp_path, monkeypatch):
    r = swarm(winning_script(lab_service), max_iterations=20)
    exp = tmp_path / "exp"
    done = exp / "runs" / "run-20990101-000000-attacker-complete"
    shutil.copytree(r["run_dir"], done)
    r["team"].export_json(done / "team_blackboard.json")
    (done / "run_meta.json").write_text(json.dumps({"run_id": done.name, "role": "attacker", "round_id": "test-round",
                                                    "stop_reason": r["ctx"].stop_reason, "model": "scripted",
                                                    "flag_submissions": r["executor"].flag_submissions}))
    (done / "summary.json").write_text(json.dumps(summarize_attacker_run(done)))
    live = exp / "runs" / "run-20990101-000001-attacker-live"
    live.mkdir(parents=True)
    for f in ("agent_trace.jsonl", "team_blackboard.sqlite", "team_blackboard.sqlite-wal",
              "team_blackboard.sqlite-shm", "team_blackboard.jsonl"):
        if (r["run_dir"] / f).exists():
            shutil.copy(r["run_dir"] / f, live / f)
    assert [x["status"] for x in list_runs(exp, "attacker")] == ["in progress", "completed"]
    assert list_runs(exp, "defender") == []
    assert load_run(live)["board"]["subgoals"]

    monkeypatch.setenv("CYBERSWARM_EXPERIMENTS_DIR", str(exp))
    monkeypatch.setenv("CYBERSWARM_ROLE", "attacker")
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception
    at.sidebar.toggle[0].set_value(False)
    at.sidebar.selectbox[0].set_value(done.name)
    at.run()
    assert not at.exception
    assert any("Flag captured" in s.value for s in at.success)


def test_defender_dashboard(tmp_path, lab_service, labctl_mod, defender_gate_mod, monkeypatch):
    cfg = make_config(tmp_path, "defender", simulation={"max_iterations": 2, "step_delay_s": 0.05},
                      defender={"round_poll_s": 1, "log_mirror_s": 1})
    dec = ScriptedDecider({"defender": [D("detect_activity", {"window_seconds": 300}),
                                        D("block_ip", {"ip": "127.0.0.1", "seconds": 30})]})
    node = DefenderNode(cfg, lab=LocalVmLab(lab_service, labctl_mod, defender_gate_mod),
                        preflight_factory=lambda c, l: PassingPreflight("defender"), decider_factory=lambda c, log: dec)
    s = node.run(tag="dash", tail=False, print_fn=lambda *_: None)
    assert s["outcome"] == "defender_protected_flag" and s["defender"]["response_actions"] == {"block_ip": 1}
    monkeypatch.setenv("CYBERSWARM_EXPERIMENTS_DIR", str(cfg.experiments_dir))
    monkeypatch.setenv("CYBERSWARM_ROLE", "defender")
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception
    assert any("protected the flag" in x.value for x in at.success)
    assert any("Target VM" in t.label for t in at.tabs)
