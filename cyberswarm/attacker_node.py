"""Attacker laptop orchestrator (two attacker agents + their shared team blackboard).

Lifecycle of one run (no human decisions after it starts):
  1. create experiments/<runs|dev_runs>/run-<stamp>-attacker[-tag]/, snapshot config + code fingerprint
  2. mandatory offline preflight; abort on any critical failure (fail closed)
  3. wait for the defender laptop to open a fresh round on the VM referee; record its commitment
  4. reset container state (cookie jars, gate audit) and start the agents (one thread each)
  5. stop on this team's own criteria: verified flag | iteration budgets | time limit |
     round no longer open | lab link lost (referee unreachable 3x)
  6. export the team blackboard, gate audits, referee log, run_meta.json and summary.json
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .agents import AgentRunner, RunContext, ToolExecutor
from .analysis import summarize_attacker_run
from .attacker_lab import AttackerLab
from .blackboard import Blackboard
from .config import Config
from .llm import Decider, JsonlWriter, OllamaDecider
from .preflight import AttackerPreflight, write_evidence
from .prompts import ATTACKER_GOAL, ATTACKER_ROLE_HINTS, ATTACKER_SYSTEM, attacker_coverage
from .referee import RefereeClient, RoundInfo
from .runtime import Watchdog, prepare_run_dir, supervise
from .tools import attacker_toolbox
from .verifier import FlagVerifier


class PreflightFailed(RuntimeError):
    pass


class NoRound(RuntimeError):
    pass


def build_attackers(cfg: Config, run_dir: Path, ctx: RunContext, decider: Decider, gates: Dict[str, Any],
                    verifier: Optional[FlagVerifier], trace: JsonlWriter):
    sim = cfg.simulation
    names = [n.name for n in cfg.attacker.nodes]
    target = cfg.lab_network.target_ip
    team = Blackboard("team_blackboard", run_dir, names)
    team.add_goal(ATTACKER_GOAL.format(target=target))
    executor = ToolExecutor(gates, ctx, verifier, team)
    tools = attacker_toolbox()
    agents: List[AgentRunner] = []
    for k, name in enumerate(names):
        system = ATTACKER_SYSTEM.format(name=name, teammates=", ".join(a for a in names if a != name),
                                        role_hint=ATTACKER_ROLE_HINTS.get(name, ATTACKER_ROLE_HINTS["attacker2"]),
                                        target=target, goal=ATTACKER_GOAL.format(target=target),
                                        tools=tools.describe())
        agents.append(AgentRunner(name, "attacker", team, tools, decider, executor, ctx, system,
                                  "ATTACKER TEAM BLACKBOARD", trace, sim.step_delay_s, sim.history_window,
                                  sim.board_window, coverage=attacker_coverage,
                                  start_delay_s=k * sim.start_stagger_s, repetition_feedback=True))
    return agents, team, executor


def round_watchdog(referee: RefereeClient, round_id: str, executor: ToolExecutor) -> Callable[[], Optional[str]]:
    def check() -> Optional[str]:
        info = referee.round()
        if info.round_id != round_id:
            return "round_replaced"
        if info.status == "open":
            return None
        if info.status == "captured":
            return "goal_achieved_verified" if any(s.get("valid") for s in executor.flag_submissions) \
                else "round_captured"
        return f"round_{info.status}"
    return check


class AttackerNode:
    def __init__(self, cfg: Config, lab: Optional[AttackerLab] = None, referee: Optional[RefereeClient] = None,
                 preflight_factory: Optional[Callable[[Config, Any], Any]] = None,
                 decider_factory: Optional[Callable[[Config, JsonlWriter], Decider]] = None,
                 config_path: Optional[Path] = None, sleep: Callable[[float], None] = time.sleep):
        self.cfg = cfg
        self.lab = lab or AttackerLab(cfg)
        self.referee = referee or self.lab.referee()
        self.preflight_factory = preflight_factory or (lambda c, l: AttackerPreflight(c, l))
        self.decider_factory = decider_factory or (lambda c, log: OllamaDecider(c.llm, log, self.lab.policy))
        self.config_path, self.sleep = config_path, sleep

    def run(self, tag: str = "", subdir: str = "runs", print_fn: Callable[[str], None] = print) -> Dict[str, Any]:
        cfg, sim, acfg = self.cfg, self.cfg.simulation, self.cfg.attacker
        run_dir = prepare_run_dir(cfg, "attacker", tag, subdir, self.config_path)
        print_fn(f"[attacker] run {run_dir.name} -> {run_dir}")

        # ---- 2. preflight (mandatory, fail closed)
        report = self.preflight_factory(cfg, self.lab).run()
        write_evidence(report, [run_dir])
        if not report["passed"]:
            failed = [c["name"] for c in report["checks"] if c["critical"] and not c["passed"]]
            self._abort(run_dir, "aborted_preflight", failed_checks=failed)
            raise PreflightFailed(f"isolation/readiness not verified: {failed}; run aborted")
        print_fn("[attacker] preflight passed; waiting for the defender laptop to open a round ...")

        # ---- 3. join a fresh round
        rlog = JsonlWriter(run_dir / "referee_log.jsonl")
        info: Optional[RoundInfo] = self.referee.wait_for_open_round(
            acfg.round_wait_s, acfg.max_round_age_s, acfg.round_poll_s, rlog.write, self.sleep)
        if info is None:
            self._abort(run_dir, "aborted_no_round", waited_s=acfg.round_wait_s)
            raise NoRound(f"no fresh open round within {acfg.round_wait_s:.0f}s")
        (run_dir / "round.json").write_text(json.dumps(info.to_dict(), indent=2), encoding="utf-8")
        print_fn(f"[attacker] joined round {info.round_id} (opened {info.age_s:.0f}s ago, "
                 f"{info.deadline_in_s:.0f}s left on the VM)")

        # ---- 4. agents
        self.lab.reset_attacker_state()
        referee, round_id = self.referee, info.round_id

        def confirm(flag: str) -> bool:
            res = referee.submit(round_id, flag)
            rlog.write({"ts": time.time(), "kind": "submit", "valid": res.get("valid"), "status": res.get("status"),
                        "reason": res.get("reason")})
            return bool(res.get("valid"))

        verifier = FlagVerifier(info.flag_sha256, confirm=confirm)
        trace = JsonlWriter(run_dir / "agent_trace.jsonl")
        decider = self.decider_factory(cfg, JsonlWriter(run_dir / "llm_decisions.jsonl"))
        gates = {n.name: self.lab.attacker_gate(n.name) for n in acfg.nodes}
        ctx = RunContext(sim.time_limit_s, sim.max_iterations)
        agents, team, executor = build_attackers(cfg, run_dir, ctx, decider, gates, verifier, trace)
        watchdog = Watchdog(round_watchdog(referee, round_id, executor), acfg.round_poll_s, "lab_link_lost",
                            log=rlog.write)
        trace.write({"ts": time.time(), "kind": "run_start", "role": "attacker", "run_id": run_dir.name,
                     "round_id": round_id, "model": cfg.llm.model, "max_iterations": sim.max_iterations,
                     "time_limit_s": sim.time_limit_s, "mode": cfg.lab_network.mode})
        print_fn(f"[attacker] agents started: {[a.agent_name for a in agents]}")
        try:
            supervise(agents, ctx, watchdog=watchdog)
        finally:
            for g in gates.values():
                g.close()
        trace.write({"ts": time.time(), "kind": "run_end", "stop_reason": ctx.stop_reason,
                     "elapsed_s": round(ctx.elapsed(), 2)})
        print_fn(f"[attacker] stopped: {ctx.stop_reason} after {ctx.elapsed():.0f}s")

        # ---- 6. evidence
        try:
            final = self.referee.round().to_dict()
        except Exception as exc:
            final = {"error": str(exc)}
        rlog.write({"ts": time.time(), "kind": "round_final", **final})
        try:
            self.lab.export_attacker_audit(run_dir)
        except Exception as exc:
            print_fn(f"[attacker] warning: gate audit export failed: {exc}")
        team.export_json(run_dir / "team_blackboard.json")
        meta = {"run_id": run_dir.name, "role": "attacker", "status": "completed", "round_id": round_id,
                "stop_reason": ctx.stop_reason, "elapsed_s": round(ctx.elapsed(), 2), "model": cfg.llm.model,
                "mode": cfg.lab_network.mode, "flag_commitment_sha256": info.flag_sha256,
                "flag_submissions": executor.flag_submissions, "round_final": final,
                "agents": {a.agent_name: {"iterations": a.iteration, "invalid_decisions": a.invalid_decisions,
                                          "finished_reason": a.finished_reason, "error": a.error} for a in agents}}
        (run_dir / "run_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        team.close()
        summary = summarize_attacker_run(run_dir)
        (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print_fn(f"[attacker] outcome: {summary['outcome']}")
        return summary

    @staticmethod
    def _abort(run_dir: Path, status: str, **extra: Any) -> None:
        (run_dir / "summary.json").write_text(json.dumps({"run_id": run_dir.name, "role": "attacker",
                                                          "status": status, **extra}, indent=2), encoding="utf-8")
        (run_dir / "NOTE.txt").write_text(f"Run aborted ({status}); no agent was started.\n", encoding="utf-8")
