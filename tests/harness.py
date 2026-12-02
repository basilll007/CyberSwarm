"""Test doubles. They replace only the transport (SSH, VM admin channel, Docker) and the LLM;
every other component under test is the real code: agent loop, blackboards, gates, lab service,
referee, orchestrators, verifier."""
from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path

from cyberswarm.llm import DecisionOutcome
from cyberswarm.netpolicy import NetPolicy
from cyberswarm.referee import RefereeClient
from cyberswarm.sshgate import GateClient, GateResult

INVALID = object()


def D(tool, args=None, **kw):
    base = {"thought": f"use {tool}", "tool": tool, "args": args or {}, "create_subgoals": [],
            "claim_subgoal": 0, "complete_subgoals": [], "message": "", "note": "", "goal_achieved": False}
    base.update(kw)
    return base


class ScriptedDecider:
    """Test double for the LLM: replays per-agent decision scripts, then waits."""

    def __init__(self, scripts):
        self.scripts = {k: list(v) for k, v in scripts.items()}
        self.prompts = {}
        self.lock = threading.Lock()

    def decide(self, agent, iteration, system, user, schema, validator):
        with self.lock:
            self.prompts.setdefault(agent, []).append(user)
            queue = self.scripts.get(agent, [])
            item = queue.pop(0) if queue else D("wait")
        if item is INVALID:
            return DecisionOutcome(None, 3, 0.0, ["JSONDecodeError: scripted invalid output"])
        try:
            return DecisionOutcome(validator(item), 1, 0.01, [])
        except Exception as exc:  # same contract as OllamaDecider: invalid -> None
            return DecisionOutcome(None, 1, 0.01, [f"{exc.__class__.__name__}: {exc}"])


class LocalGate:
    """Emulates the SSH transport by invoking the real gate dispatcher in-process."""

    def __init__(self, dispatch):
        self.dispatch, self.calls = dispatch, []

    def call(self, op, *args, timeout=60):
        req = GateClient.build_request(op, args)
        code, out = self.dispatch(req)
        self.calls.append(req)
        return GateResult(code, out, 0.0, req)

    def close(self):
        pass


class PassingPreflight:
    """Stands in for the host/VM probes in tests (the real preflight is tested separately)."""

    def __init__(self, role="attacker", passed=True):
        self.role, self.passed = role, passed

    def run(self):
        return {"role": self.role, "mode": "two-node", "ts": time.time(), "duration_s": 0.0, "passed": self.passed,
                "checks": [{"name": "simulated", "passed": self.passed, "critical": True,
                            "summary": "test double", "details": None}]}


class FakeAttackerLab:
    """Attacker laptop lab plane without Docker: gates run the real gate code against the local service."""

    def __init__(self, gate_mod, referee_port):
        self.gate_mod, self.referee_port = gate_mod, referee_port
        self.policy = NetPolicy()
        self.gates = {}

    def reset_attacker_state(self):
        pass

    def export_attacker_audit(self, run_dir):
        for n in ("attacker1", "attacker2"):
            (Path(run_dir) / f"gate_audit_{n}.jsonl").write_text("", encoding="utf-8")

    def attacker_gate(self, name):
        g = LocalGate(lambda r: self.gate_mod.dispatch(r, {"agent": name, "target": "127.0.0.1"}))
        self.gates[name] = g
        return g

    def referee(self):
        return RefereeClient("127.0.0.1", self.referee_port, self.policy, timeout=3)

    def close(self):
        pass


class LocalVmLab:
    """Defender laptop lab plane without SSH: drives the in-process lab service like labctl does."""

    def __init__(self, lab_service, labctl_mod, defender_gate_mod):
        self.svc, self.state = lab_service, lab_service["state"]
        self.labctl, self.gate_mod = labctl_mod, defender_gate_mod
        self.policy = NetPolicy()
        m = defender_gate_mod
        m.LOG_PATH = str(lab_service["log"])
        m.TOKEN_PATH = str(lab_service["dir"] / "state" / "admin_token")
        m.ADMIN_PORT = lab_service["admin_port"]
        labctl_mod.LOG = str(lab_service["log"])
        self.gate = None

    def vm_reset(self, round_id, round_seconds):
        st = self.state
        with st.lock:
            st.run_id, st.round_opened = round_id, time.time()
            st.round_deadline, st.round_closed, st.captured, st.submissions = time.time() + round_seconds, None, None, 0
        return {"ok": True, "run_id": round_id, "round_seconds": round_seconds,
                "referee_port": self.svc["referee_port"],
                "flag_sha256": hashlib.sha256(st.flag.encode()).hexdigest(), "service": {"started": True}}

    def vm_round(self):
        return self.state.admin_round()

    def vm_close_round(self, reason):
        return {"ok": True, "status": self.state.close_round(reason)}

    def vm_export_log(self):
        p = Path(self.svc["log"])
        return p.read_text(encoding="utf-8") if p.exists() else ""

    def vm_export_gate_audit(self):
        return ""

    def vm_audit(self):
        return self.labctl.cmd_audit()

    def defender_gate(self):
        self.gate = LocalGate(self.gate_mod.dispatch)
        return self.gate

    def close(self):
        pass
