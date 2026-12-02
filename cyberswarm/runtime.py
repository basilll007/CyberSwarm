"""Shared run machinery for both laptops: run folders, code fingerprint, supervision, stop watchdog."""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional

from . import __version__
from .agents import AgentRunner, RunContext
from .config import PROJECT_ROOT, Config


def code_fingerprint(config_path: Optional[Path] = None) -> Dict[str, str]:
    """SHA-256 over every file that influences a run (package, lab assets, the config used)."""
    files = sorted(list((PROJECT_ROOT / "cyberswarm").glob("*.py")) + list((PROJECT_ROOT / "lab").rglob("*.py"))
                   + list((PROJECT_ROOT / "lab").rglob("*.sh")) + [PROJECT_ROOT / "lab" / "attacker" / "Dockerfile",
                                                                  PROJECT_ROOT / "lab" / "docker-compose.yml"])
    if config_path and Path(config_path).exists():
        files.append(Path(config_path))
    total = hashlib.sha256()
    for f in files:
        try:
            rel = f.resolve().relative_to(PROJECT_ROOT).as_posix()
        except ValueError:
            rel = f.name
        total.update(rel.encode() + b"\0" + f.read_bytes().replace(b"\r\n", b"\n"))
    return {"code_sha256": total.hexdigest(), "files": str(len(files)), "version": __version__}


def new_run_id(role: str, tag: str = "") -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    clean = "".join(c for c in tag if c.isalnum() or c in "-_.")[:20]
    return f"run-{stamp}-{role}" + (f"-{clean}" if clean else "")


def prepare_run_dir(cfg: Config, role: str, tag: str, subdir: str, config_path: Optional[Path]) -> Path:
    if subdir not in ("runs", "dev_runs"):
        raise ValueError("subdir must be runs or dev_runs")
    run_dir = cfg.experiments_dir / subdir / new_run_id(role, tag)
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "config.json").write_text(cfg.model_dump_json(indent=2, by_alias=True), encoding="utf-8")
    (run_dir / "code_fingerprint.json").write_text(json.dumps(code_fingerprint(config_path), indent=2),
                                                   encoding="utf-8")
    return run_dir


class Watchdog:
    """Periodic external stop check (round state on the VM). Fail closed: if the check keeps failing
    (lab link or VM unreachable), the node stops instead of running blind."""

    def __init__(self, check: Callable[[], Optional[str]], every_s: float, failure_reason: str,
                 max_failures: int = 3, log: Callable[[Dict], None] = lambda r: None):
        self.check, self.every_s, self.failure_reason = check, every_s, failure_reason
        self.max_failures, self.log = max_failures, log
        self.failures = 0
        self._last = 0.0

    def poll(self, now: Optional[float] = None) -> Optional[str]:
        now = now or time.time()
        if now - self._last < self.every_s:
            return None
        self._last = now
        try:
            reason = self.check()
            self.failures = 0
            return reason
        except Exception as exc:
            self.failures += 1
            self.log({"ts": now, "kind": "watchdog_error", "error": f"{exc.__class__.__name__}: {exc}",
                      "consecutive_failures": self.failures})
            return self.failure_reason if self.failures >= self.max_failures else None


def supervise(agents: List[AgentRunner], ctx: RunContext, poll_s: float = 0.5,
              watchdog: Optional[Watchdog] = None) -> None:
    """Run one laptop's team until its own stopping criteria fire:
    verified goal (set by the executor), iteration budgets, time limit, or a watchdog reason."""
    for a in agents:
        a.start()
    while any(a.is_alive() for a in agents):
        ctx.should_stop()  # enforces the time limit even while agents wait on the LLM
        if not ctx.stopped and watchdog is not None:
            reason = watchdog.poll()
            if reason:
                ctx.request_stop(reason)
        if not ctx.stopped and all(not a.is_alive() for a in agents):
            break
        time.sleep(poll_s)
    if ctx.stop_reason is None:
        reasons = {a.finished_reason for a in agents}
        ctx.request_stop("max_iterations" if reasons == {"max_iterations"} else "agents_finished")
