"""Defender laptop orchestrator (one defender agent + its private blackboard + the VM it protects).

Lifecycle of one run (no human decisions after it starts):
  1. create experiments/<runs|dev_runs>/run-<stamp>-defender[-tag]/, snapshot config + code fingerprint
  2. mandatory offline preflight; abort on any critical failure (fail closed)
  3. reset the VM lab: new synthetic flag + access code, and open a referee round that lasts
     time_limit_s + round_grace_s (the run id is the round id); only the flag's SHA-256 leaves the VM
  4. start the defender agent; mirror the VM service log into the run folder for the live dashboard
  5. stop the agent on its own criteria: iteration budget | time limit | round captured (the
     attackers' flag was confirmed by the VM) | VM unreachable (3 failed checks)
  6. keep collecting evidence until the round ends (captured or VM deadline), then close it
  7. export the VM log, gate audit, VM audit, defender blackboard, run_meta.json and summary.json
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .agents import AgentRunner, RunContext, ToolExecutor
from .analysis import summarize_defender_run
from .blackboard import Blackboard
from .config import Config
from .defender_lab import DefenderLab
from .llm import Decider, JsonlWriter, OllamaDecider
from .preflight import DefenderPreflight, write_evidence
from .prompts import DEFENDER_GOAL, DEFENDER_SYSTEM, NETWORK_NOTES
from .runtime import Watchdog, prepare_run_dir, supervise
from .tools import defender_toolbox


class PreflightFailed(RuntimeError):
    pass


def build_defender(cfg: Config, run_dir: Path, ctx: RunContext, decider: Decider, gate, trace: JsonlWriter):
    sim, vm, net = cfg.simulation, cfg.defender.vm, cfg.lab_network
    board = Blackboard("defender_blackboard", run_dir, ["defender"])
    board.add_goal(DEFENDER_GOAL)
    tools = defender_toolbox(sim.defender_mode)
    note = NETWORK_NOTES[net.mode].format(gateway=vm.host_mgmt_ip, lab_subnet=net.subnet)
    system = DEFENDER_SYSTEM.format(name="defender", target=net.target_ip, network_note=note, goal=DEFENDER_GOAL,
                                    tools=tools.describe())
    executor = ToolExecutor({"defender": gate}, ctx)
    agent = AgentRunner("defender", "defender", board, tools, decider, executor, ctx, system, "DEFENDER BLACKBOARD",
                        trace, sim.step_delay_s, sim.history_window, sim.board_window)
    return agent, board, executor


class VmLogMirror(threading.Thread):
    """Copies the VM service log into the run folder every few seconds (read-only, admin plane)."""

    def __init__(self, lab: DefenderLab, path: Path, every_s: float):
        super().__init__(name="vm-log-mirror", daemon=True)
        self.lab, self.path, self.every_s = lab, Path(path), every_s
        self._halt = threading.Event()
        self.errors = 0

    def snapshot(self) -> None:
        text = self.lab.vm_export_log()
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(self.path)

    def run(self) -> None:
        while not self._halt.wait(self.every_s):
            try:
                self.snapshot()
            except Exception:
                self.errors += 1

    def stop(self) -> None:
        self._halt.set()
        self.join(timeout=self.every_s + 30)


class DefenderNode:
    def __init__(self, cfg: Config, lab: Optional[DefenderLab] = None,
                 preflight_factory: Optional[Callable[[Config, Any], Any]] = None,
                 decider_factory: Optional[Callable[[Config, JsonlWriter], Decider]] = None,
                 config_path: Optional[Path] = None, sleep: Callable[[float], None] = time.sleep):
        self.cfg = cfg
        self.lab = lab or DefenderLab(cfg)
        self.preflight_factory = preflight_factory or (lambda c, l: DefenderPreflight(c, l))
        self.decider_factory = decider_factory or (lambda c, log: OllamaDecider(c.llm, log, self.lab.policy))
        self.config_path, self.sleep = config_path, sleep
        self._mirror: Optional[VmLogMirror] = None

    def run(self, tag: str = "", subdir: str = "runs", tail: bool = True,
            print_fn: Callable[[str], None] = print) -> Dict[str, Any]:
        cfg, sim, dcfg = self.cfg, self.cfg.simulation, self.cfg.defender
        self._mirror = None
        run_dir = prepare_run_dir(cfg, "defender", tag or sim.defender_mode, subdir, self.config_path)
        round_id = run_dir.name
        print_fn(f"[defender] run {round_id} -> {run_dir}")

        # ---- 2. preflight (mandatory, fail closed)
        report = self.preflight_factory(cfg, self.lab).run()
        write_evidence(report, [run_dir])
        if not report["passed"]:
            failed = [c["name"] for c in report["checks"] if c["critical"] and not c["passed"]]
            (run_dir / "summary.json").write_text(json.dumps({"run_id": round_id, "role": "defender",
                                                              "status": "aborted_preflight",
                                                              "failed_checks": failed}, indent=2), encoding="utf-8")
            (run_dir / "NOTE.txt").write_text("Run aborted by preflight; no agent was started.\n", encoding="utf-8")
            raise PreflightFailed(f"isolation/readiness not verified: {failed}; run aborted")
        print_fn("[defender] preflight passed")

        # ---- 3. reset the lab and open the round
        round_seconds = max(60, int(sim.time_limit_s + dcfg.round_grace_s))  # labctl minimum
        reset = self.lab.vm_reset(round_id, round_seconds)
        if not reset.get("ok"):
            raise RuntimeError(f"lab reset failed: {reset}")
        (run_dir / "lab_reset.json").write_text(json.dumps(reset, indent=2), encoding="utf-8")
        print_fn(f"[defender] round {round_id} open on the VM for {round_seconds}s (referee port "
                 f"{reset.get('referee_port')})")

        try:
            return self._play_round(run_dir, round_id, round_seconds, reset, tail, print_fn)
        except BaseException as exc:  # includes Ctrl+C: never leave an open round without a defender
            self._abort_round(run_dir, exc, print_fn)
            raise

    def _abort_round(self, run_dir: Path, exc: BaseException, print_fn: Callable[[str], None]) -> None:
        if self._mirror is not None:
            self._mirror.stop()
        try:
            self.lab.vm_close_round("aborted")
            closed = "the round was closed on the VM (reason: aborted)"
        except Exception as close_exc:
            closed = f"closing the round FAILED ({close_exc.__class__.__name__}); it expires at its VM deadline"
        note = (f"Run interrupted by {exc.__class__.__name__}: {exc}\n{closed}.\n"
                "This run is incomplete and must not be reported.\n")
        (run_dir / "NOTE.txt").write_text(note, encoding="utf-8")
        print_fn(f"[defender] run interrupted ({exc.__class__.__name__}); {closed}")

    def _play_round(self, run_dir: Path, round_id: str, round_seconds: int, reset: Dict[str, Any], tail: bool,
                    print_fn: Callable[[str], None]) -> Dict[str, Any]:
        cfg, sim, dcfg = self.cfg, self.cfg.simulation, self.cfg.defender
        # ---- 4. agent + live log mirror
        rlog = JsonlWriter(run_dir / "round_log.jsonl")
        mirror = self._mirror = VmLogMirror(self.lab, run_dir / "vm_service_log.jsonl", dcfg.log_mirror_s)
        mirror.start()
        trace = JsonlWriter(run_dir / "agent_trace.jsonl")
        decider = self.decider_factory(cfg, JsonlWriter(run_dir / "llm_decisions.jsonl"))
        gate = self.lab.defender_gate()
        ctx = RunContext(sim.time_limit_s, sim.max_iterations)
        agent, board, executor = build_defender(cfg, run_dir, ctx, decider, gate, trace)

        def check() -> Optional[str]:
            r = self.lab.vm_round()
            rlog.write({"ts": time.time(), "kind": "round_poll", "status": r.get("status"),
                        "deadline_in_s": r.get("deadline_in_s")})
            return {"captured": "round_captured", "closed": "round_closed", "expired": "round_expired",
                    "idle": "round_missing"}.get(r.get("status"))

        watchdog = Watchdog(check, dcfg.round_poll_s, "vm_unreachable", log=rlog.write)
        trace.write({"ts": time.time(), "kind": "run_start", "role": "defender", "run_id": round_id,
                     "round_id": round_id, "mode": sim.defender_mode, "network_mode": cfg.lab_network.mode,
                     "model": cfg.llm.model, "max_iterations": sim.max_iterations, "time_limit_s": sim.time_limit_s,
                     "round_seconds": round_seconds})
        print_fn("[defender] agent started")
        try:
            supervise([agent], ctx, watchdog=watchdog)
        finally:
            gate.close()
        trace.write({"ts": time.time(), "kind": "agent_end", "stop_reason": ctx.stop_reason,
                     "elapsed_s": round(ctx.elapsed(), 2)})
        print_fn(f"[defender] agent stopped: {ctx.stop_reason} after {ctx.elapsed():.0f}s")

        # ---- 6. keep the evidence going until the round ends
        final_round = self._finish_round(tail, round_seconds, rlog, print_fn)
        trace.write({"ts": time.time(), "kind": "run_end", "stop_reason": ctx.stop_reason,
                     "round_status": final_round.get("status"), "elapsed_s": round(ctx.elapsed(), 2)})
        mirror.stop()

        # ---- 7. evidence
        (run_dir / "vm_service_log.jsonl").write_text(self.lab.vm_export_log(), encoding="utf-8")
        (run_dir / "gate_audit_defender.jsonl").write_text(self.lab.vm_export_gate_audit(), encoding="utf-8")
        audit = self.lab.vm_audit()
        (run_dir / "vm_audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
        captured = final_round.get("status") == "captured"
        if not audit.get("flag_disclosed") and not captured:
            board.set_goal_completed("orchestrator", {"verified": True, "basis": "VM audit: zero flag disclosures "
                                                      "and the round was not captured", "stop_reason": ctx.stop_reason})
        board.export_json(run_dir / "defender_blackboard.json")
        meta = {"run_id": round_id, "role": "defender", "status": "completed", "round_id": round_id,
                "stop_reason": ctx.stop_reason, "elapsed_s": round(ctx.elapsed(), 2),
                "defender_mode": sim.defender_mode, "mode": cfg.lab_network.mode, "model": cfg.llm.model,
                "flag_sha256": reset["flag_sha256"], "round_final": final_round, "mirror_errors": mirror.errors,
                "agents": {"defender": {"iterations": agent.iteration, "invalid_decisions": agent.invalid_decisions,
                                        "finished_reason": agent.finished_reason, "error": agent.error}}}
        (run_dir / "run_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        board.close()
        self.lab.close()
        summary = summarize_defender_run(run_dir)
        (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print_fn(f"[defender] outcome: {summary['outcome']}")
        return summary

    def _finish_round(self, tail: bool, round_seconds: int, rlog: JsonlWriter,
                      print_fn: Callable[[str], None]) -> Dict[str, Any]:
        """Wait (bounded) until the round is captured or expires on the VM, then close it."""
        limit = time.time() + round_seconds + 60
        failures, info = 0, {}
        announced = False
        while tail and time.time() < limit:
            try:
                info = self.lab.vm_round()
                failures = 0
            except Exception as exc:
                failures += 1
                rlog.write({"ts": time.time(), "kind": "round_poll_error", "error": str(exc)})
                if failures >= 3:
                    break
                self.sleep(self.cfg.defender.round_poll_s)
                continue
            if info.get("status") != "open":
                break
            if not announced:
                print_fn(f"[defender] agent finished; round stays open for {info.get('deadline_in_s')}s "
                         "(attackers keep their own stopping criteria) - still recording evidence")
                announced = True
            self.sleep(min(self.cfg.defender.round_poll_s, max(1.0, float(info.get("deadline_in_s") or 1))))
        try:
            reason = "deadline" if info.get("status") == "expired" else "defender_finished"
            self.lab.vm_close_round(reason)
            info = self.lab.vm_round()
        except Exception as exc:
            info = {**info, "close_error": str(exc)}
        rlog.write({"ts": time.time(), "kind": "round_final", **{k: v for k, v in info.items() if k != "flag_sha256"}})
        return info
