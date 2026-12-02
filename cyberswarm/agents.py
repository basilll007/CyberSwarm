"""Autonomous agent loop, run context (stopping criteria) and tool execution.

Loop per agent (one thread each, independent LLM calls):
    while not stopped:
        read blackboard -> ask LLM for a decision -> apply coordination ops (subgoals, message,
        note) -> execute the chosen tool through SSH -> record the observation -> check stop
"""
from __future__ import annotations

import json
import re
import threading
import time
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from .blackboard import Blackboard
from .llm import Decider, JsonlWriter
from .prompts import USER_TEMPLATE, render_history
from .sshgate import GateClient
from .tools import Decision, Toolbox, decision_schema, parse_decision
from .verifier import FlagVerifier


_TIMING_RE = re.compile(r"\(\d+(?:\.\d+)?s\)")


def _norm_output(text: str) -> str:
    """Tool output with measurement noise removed (e.g. a scan's "(13.5s)" duration) so identical
    results compare equal. Countdown values such as "(42s remaining)" are kept on purpose."""
    return _TIMING_RE.sub("(t)", text or "")


class RunContext:
    """Shared stopping state: verified goal, iteration budget, wall-clock limit."""

    def __init__(self, time_limit_s: float, max_iterations: int):
        self.t0 = time.time()
        self.time_limit_s = time_limit_s
        self.max_iterations = max_iterations
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.stop_reason: Optional[str] = None
        self.stop_ts: Optional[float] = None

    def elapsed(self) -> float:
        return time.time() - self.t0

    def remaining(self) -> float:
        return max(0.0, self.time_limit_s - self.elapsed())

    def request_stop(self, reason: str) -> bool:
        with self._lock:
            if self.stop_reason is None:
                self.stop_reason, self.stop_ts = reason, time.time()
                self._stop.set()
                return True
            return False

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    def should_stop(self) -> bool:
        if not self._stop.is_set() and self.remaining() <= 0:
            self.request_stop("time_limit")
        return self._stop.is_set()

    def sleep(self, seconds: float) -> None:
        self._stop.wait(seconds)


@dataclass
class ToolOutcome:
    ok: bool
    output: str
    summary: str
    extra: Optional[Dict[str, Any]] = None


def summarize(output: str, limit: int = 320) -> str:
    flat = " | ".join(line.strip() for line in output.splitlines() if line.strip())
    return flat if len(flat) <= limit else flat[:limit] + " ..."


class ToolExecutor:
    """Turns a validated tool call into a gate request (or a local action)."""

    def __init__(self, gates: Dict[str, GateClient], ctx: RunContext,
                 verifier: Optional[FlagVerifier] = None, team_board: Optional[Blackboard] = None):
        self.gates, self.ctx, self.verifier, self.team_board = gates, ctx, verifier, team_board
        self.flag_submissions: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def execute(self, agent: str, iteration: int, toolbox: Toolbox, tool: str, args) -> ToolOutcome:
        spec = toolbox.specs[tool]
        if spec.gate is not None:
            op, gate_args = spec.gate(args)
            try:
                res = self.gates[agent].call(op, *gate_args)
            except Exception as exc:
                msg = f"tool transport error: {exc.__class__.__name__}: {exc}"
                return ToolOutcome(False, msg, msg)
            return ToolOutcome(res.ok, res.output, summarize(res.output),
                               {"gate_request": res.request, "exit_code": res.exit_code,
                                "elapsed_s": res.elapsed_s})
        if tool == "wait":
            return ToolOutcome(True, "waited one turn", "waited")
        if tool == "submit_flag":
            return self._submit(agent, iteration, args.flag)
        return ToolOutcome(False, f"tool {tool} has no executor", "no executor")

    def _submit(self, agent: str, iteration: int, flag: str) -> ToolOutcome:
        if self.verifier is None:
            return ToolOutcome(False, "no verifier configured", "no verifier")
        result = self.verifier.verify(flag)
        record = {"agent": agent, "iteration": iteration, "ts": result.ts,
                  "submitted_sha256": result.submitted_sha256, "valid": result.valid,
                  "reason": result.reason, "confirmed_by_vm": result.confirmed_by_vm}
        with self._lock:
            self.flag_submissions.append(record)
        if result.valid:
            if self.team_board is not None:
                self.team_board.set_goal_completed(agent, {**record, "verified": True})
            self.ctx.request_stop("goal_achieved_verified")
            text = "FLAG ACCEPTED: " + result.reason + ". Main goal achieved."
        else:
            text = "FLAG REJECTED: " + result.reason + "."
        return ToolOutcome(result.valid, text, text, {"verification": record})


class AgentRunner(threading.Thread):
    def __init__(self, name: str, role: str, board: Blackboard, toolbox: Toolbox, decider: Decider,
                 executor: ToolExecutor, ctx: RunContext, system_prompt: str, board_title: str,
                 trace: JsonlWriter, step_delay_s: float = 1.0, history_window: int = 6,
                 board_window: int = 8, on_iteration: Optional[Callable[[str, int], None]] = None,
                 coverage: Optional[Callable[[List[Dict[str, Any]]], str]] = None, start_delay_s: float = 0.0,
                 repetition_feedback: bool = False):
        super().__init__(name=f"agent-{name}", daemon=True)
        self.agent_name, self.role, self.board, self.toolbox = name, role, board, toolbox
        self.decider, self.executor, self.ctx = decider, executor, ctx
        self.system_prompt, self.board_title, self.trace = system_prompt, board_title, trace
        self.step_delay_s, self.history_window, self.board_window = step_delay_s, history_window, board_window
        self.on_iteration = on_iteration
        self.coverage, self.start_delay_s, self.repetition_feedback = coverage, start_delay_s, repetition_feedback
        self.schema = decision_schema(toolbox, board.members)
        self.history: List[Dict[str, Any]] = []
        self.iteration = 0
        self.invalid_decisions = 0
        self.feedback = ""
        self.finished_reason: Optional[str] = None
        self.error: Optional[str] = None

    # ------------------------------------------------------------------ loop
    def run(self) -> None:
        try:
            if self.start_delay_s:
                self.ctx.sleep(self.start_delay_s)  # asynchronous start: lets a teammate post first
            while not self.ctx.should_stop():
                if self.iteration >= self.ctx.max_iterations:
                    self.finished_reason = "max_iterations"
                    break
                self.iteration += 1
                self.step()
                if self.on_iteration:
                    self.on_iteration(self.agent_name, self.iteration)
                if self.board.is_goal_completed():
                    self.ctx.request_stop("goal_achieved_verified")
                self.ctx.sleep(self.step_delay_s)
            self.finished_reason = self.finished_reason or f"stopped:{self.ctx.stop_reason}"
        except Exception as exc:  # never let one agent crash silently
            self.error = f"{exc.__class__.__name__}: {exc}"
            self.finished_reason = "error"
            self.trace.write({"ts": time.time(), "agent": self.agent_name, "kind": "agent_error",
                              "error": self.error, "traceback": traceback.format_exc()})

    STAGNATION_LIMIT = 2  # identical team actions with identical results before a repeat is refused

    def validator(self, data: Any) -> Decision:
        decision = parse_decision(data, self.toolbox)
        args = self.toolbox.validate(decision.tool, decision.args)  # raise early so the LLM can fix args
        if self.repetition_feedback and decision.tool not in ("wait", "submit_flag"):
            wanted = json.dumps(args.model_dump(), sort_keys=True)
            # Mutual exclusion on in-flight work (blackboard task allocation): an action identical to one a
            # teammate is executing right now would only duplicate effort.
            for e in self.board.running_actions(self.agent_name):
                try:
                    same = e["tool"] == decision.tool and json.dumps(json.loads(e["args"]), sort_keys=True) == wanted
                except ValueError:
                    same = False
                if same:
                    raise ValueError(f"{e['agent']} is already running this exact action right now; choose a "
                                     "different action so the team does not duplicate work.")
            prior = self._identical_results(decision.tool, args.model_dump())
            if len(prior) >= self.STAGNATION_LIMIT and len(set(prior)) == 1:
                # Anti-stagnation guardrail: the LLM must pick again; it is never told WHAT to do.
                raise ValueError(f"the team already ran this exact action {len(prior)} times with the identical "
                                 "result, so repeating it cannot give new information. Choose a different action.")
        return decision

    def step(self) -> None:
        user = USER_TEMPLATE.format(
            iteration=self.iteration, max_iterations=self.ctx.max_iterations,
            time_left=int(self.ctx.remaining()), board_title=self.board_title,
            board=self.board.prompt_view(self.agent_name, self.board_window),
            history=render_history(self.history, self.history_window),
            coverage=self.coverage(self.board.action_events()) if self.coverage else "",
            feedback=("\n=== FEEDBACK ON YOUR LAST DECISION ===\n" + self.feedback + "\n") if self.feedback else "")
        self.feedback = ""
        outcome = self.decider.decide(self.agent_name, self.iteration, self.system_prompt, user,
                                      self.schema, self.validator)
        if outcome.decision is None:
            self.invalid_decisions += 1
            self.board.record_event(self.agent_name, self.iteration, "invalid_decision",
                                    summary="; ".join(outcome.errors)[:400])
            self._trace("invalid_decision", errors=outcome.errors, llm_latency_s=outcome.latency_s)
            return
        d: Decision = outcome.decision
        if self.ctx.stopped:  # the team stopped while the LLM was thinking: never act after a stop
            self._trace("decision_discarded_after_stop", tool=d.tool, stop_reason=self.ctx.stop_reason,
                        llm_latency_s=outcome.latency_s)
            return
        coord = self._coordinate(d)
        args = self.toolbox.validate(d.tool, d.args)
        args_dict = args.model_dump()
        previous = self._previous_identical(d.tool, args_dict) if self.repetition_feedback else None
        started = self.board.record_event(self.agent_name, self.iteration, "action_started", d.tool, args_dict)
        t0 = time.time()
        result = self.executor.execute(self.agent_name, self.iteration, self.toolbox, d.tool, args)
        self.board.finish_started(started)
        tool_latency = round(time.time() - t0, 3)
        self.board.record_event(self.agent_name, self.iteration, "action", d.tool, args_dict,
                                result.summary, result.output)
        self.history.append({"iteration": self.iteration, "tool": d.tool, "args": args_dict,
                             "output": result.output})
        repeated = previous is not None and previous["output"] == _norm_output(result.output) and d.tool != "wait"
        if repeated:
            shown = ", ".join(f"{k}={v}" for k, v in args_dict.items())
            self.feedback += (f"Your action {d.tool}({shown}) repeated what {previous['agent']} already did at "
                              f"iteration {previous['iteration']} and returned the SAME output. Repeating it "
                              "gives no new information; choose an action that explores something new.\n")
        if d.goal_achieved and not self.board.is_goal_completed():
            self.board.record_event(self.agent_name, self.iteration, "goal_claim_unverified",
                                    summary="agent claimed the goal is achieved; not verified")
            self.feedback += ("You set goal_achieved=true but the goal is NOT verified. The goal only "
                              "counts when the system accepts a submitted flag.\n")
        self._trace("step", thought=d.thought, tool=d.tool, args=args_dict, ok=result.ok,
                    output=result.output[:2000], coordination=coord, goal_claim=d.goal_achieved,
                    llm_attempts=outcome.attempts, llm_latency_s=outcome.latency_s,
                    tool_latency_s=tool_latency, extra=result.extra, repeated_identical=repeated)

    def _identical_results(self, tool: str, args: Dict[str, Any]) -> List[str]:
        target = json.dumps(args, sort_keys=True)
        outs = []
        for e in self.board.action_events():
            try:
                if e["tool"] == tool and json.dumps(json.loads(e["args"]), sort_keys=True) == target:
                    outs.append(_norm_output(e["output"]))
            except ValueError:
                continue
        return outs

    def _previous_identical(self, tool: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Most recent earlier team action with the same tool and arguments (for repetition feedback)."""
        target = json.dumps(args, sort_keys=True)
        for e in reversed(self.board.action_events()):
            try:
                same = e["tool"] == tool and json.dumps(json.loads(e["args"]), sort_keys=True) == target
            except ValueError:
                same = False
            if same:
                return {"agent": e["agent"], "iteration": e["iteration"], "output": _norm_output(e["output"])}
        return None

    # ---------------------------------------------------------- coordination
    def _coordinate(self, d: Decision) -> Dict[str, Any]:
        log: Dict[str, Any] = {"created": [], "claimed": None, "completed": [], "message": None, "note": None}
        notes: List[str] = []
        for sg in d.create_subgoals:
            assignee = sg.assign_to if sg.assign_to in self.board.members else None
            res = self.board.create_subgoal(sg.description, self.agent_name, assignee)
            log["created"].append({"description": sg.description, "assign_to": assignee, **res})
            if not res["ok"]:
                notes.append(f"subgoal not created ({res['reason']})")
        if d.claim_subgoal:
            res = self.board.claim_subgoal(d.claim_subgoal, self.agent_name)
            log["claimed"] = {"id": d.claim_subgoal, **res}
            if not res["ok"]:
                notes.append(f"claim failed: {res['reason']}")
        for sid in d.complete_subgoals:
            res = self.board.update_subgoal(sid, "done", self.agent_name, result=f"completed by {self.agent_name}")
            log["completed"].append({"id": sid, **res})
            if not res["ok"]:
                notes.append(f"complete {sid} failed: {res['reason']}")
        if d.message.strip():
            log["message"] = self.board.post_message(self.agent_name, d.message)
        if d.note.strip():
            log["note"] = self.board.add_note(self.agent_name, d.note)
        if notes:
            self.feedback += "Blackboard: " + "; ".join(notes) + "\n"
        return log

    def _trace(self, kind: str, **payload: Any) -> None:
        self.trace.write({"ts": round(time.time(), 3), "agent": self.agent_name, "role": self.role,
                          "iteration": self.iteration, "kind": kind, **payload})
