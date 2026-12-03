"""Defender stack with the REAL local LLM (no VM, no attackers, no network beyond loopback).

    uv run python -m pytest -m local_llm -q

Runs the real DefenderNode orchestrator: genuine Ollama decisions (llama3.2:3b on 127.0.0.1), the real
defender blackboard, JSONL logging, the real defender gate code and the real lab service (in-process,
on loopback), then renders the defender dashboard from the run folder. Useful on the defender laptop
before the VM is ready. Results land in a temporary folder and are never reported.
"""
import json
import urllib.request

import pytest
from streamlit.testing.v1 import AppTest

from conftest import ROOT, make_config
from cyberswarm.defender_node import DefenderNode
from harness import LocalVmLab, PassingPreflight

pytestmark = pytest.mark.local_llm


def _model_available(host, model):
    try:
        with urllib.request.urlopen(host + "/api/tags", timeout=5) as r:
            return model in [m["name"] for m in json.load(r).get("models", [])]
    except OSError:
        return False


def test_defender_stack_with_the_real_local_llm(tmp_path, lab_service, labctl_mod, defender_gate_mod, monkeypatch):
    cfg = make_config(tmp_path, "defender", simulation={"max_iterations": 3, "step_delay_s": 0.1, "time_limit_s": 900},
                      defender={"log_mirror_s": 1, "round_poll_s": 2})
    if not _model_available(cfg.llm.host, cfg.llm.model):
        pytest.skip(f"{cfg.llm.model} not available at {cfg.llm.host}")
    node = DefenderNode(cfg, lab=LocalVmLab(lab_service, labctl_mod, defender_gate_mod),
                        preflight_factory=lambda c, l: PassingPreflight("defender"))  # real OllamaDecider
    summary = node.run(tag="llm-smoke", subdir="dev_runs", tail=False, print_fn=lambda *_: None)
    run_dir = next((cfg.experiments_dir / "dev_runs").iterdir())

    # genuine LLM decisions, every attempt logged with prompts and raw replies
    llm = [json.loads(l) for l in (run_dir / "llm_decisions.jsonl").read_text(encoding="utf-8").splitlines()]
    assert llm and all("raw_response" in r or "error" in r for r in llm)
    assert all(r["model"] == cfg.llm.model for r in llm)
    assert any(r.get("valid") for r in llm), "the local model produced no schema-valid decision"
    assert llm[0]["system_prompt"].startswith("You are defender")

    # the agent loop ran to its iteration budget; each turn is either an executed step or a logged no-op
    trace = [json.loads(l) for l in (run_dir / "agent_trace.jsonl").read_text(encoding="utf-8").splitlines()]
    steps = [t for t in trace if t.get("kind") == "step"]
    invalid = [t for t in trace if t.get("kind") == "invalid_decision"]
    assert summary["stop_reason"] == "max_iterations" and len(steps) + len(invalid) == 3
    assert all(s["tool"] in ("detect_activity", "read_service_log", "read_auth_log", "list_connections",
                             "service_status", "block_ip", "block_session", "rotate_access_code", "lock_vault",
                             "wait") for s in steps)

    # the defender's own blackboard recorded the run (events + verified "protected" completion)
    board = json.loads((run_dir / "defender_blackboard.json").read_text(encoding="utf-8"))
    assert board["members"] == ["defender"] and board["goal_completed"] is True
    assert sum(1 for e in board["events"] if e["kind"] == "action") == len(steps)
    assert (run_dir / "defender_blackboard.jsonl").stat().st_size > 0
    assert summary["outcome"] == "defender_protected_flag"

    # the defender dashboard renders this run
    monkeypatch.setenv("CYBERSWARM_EXPERIMENTS_DIR", str(cfg.experiments_dir))
    monkeypatch.setenv("CYBERSWARM_ROLE", "defender")
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=60)
    at.run()
    assert not at.exception
    print(f"\nlocal LLM defender smoke: {len(llm)} LLM calls, {len(steps)} steps "
          f"({', '.join(s['tool'] for s in steps)}), {len(invalid)} no-op turns, "
          f"mean latency {summary['llm']['latency_mean_s']} s")
