"""Read-only access to one laptop's run folders (used by its dashboard; works on in-progress runs)."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from .analysis import _json, _jsonl

AGENT_COLORS = {"attacker1": "#257de0", "attacker2": "#f47230", "defender": "#00b894"}
ROLE_AGENTS = {"attacker": ["attacker1", "attacker2"], "defender": ["defender"]}
ROLE_BOARD = {"attacker": "team_blackboard", "defender": "defender_blackboard"}


def run_role(run_dir: Path) -> Optional[str]:
    name = Path(run_dir).name
    for role in ("attacker", "defender"):
        if f"-{role}" in name:
            return role
    meta = _json(Path(run_dir) / "run_meta.json") or {}
    return meta.get("role")


def list_runs(experiments_dir: Path, role: str) -> List[Dict[str, Any]]:
    dirs = []
    for sub in ("runs", "dev_runs"):
        base = Path(experiments_dir) / sub
        if base.exists():
            dirs += [p for p in base.iterdir() if p.is_dir() and run_role(p) == role]
    out = []
    for d in sorted(dirs, key=lambda p: p.name, reverse=True):
        summary = _json(d / "summary.json") or {}
        status = summary.get("status") or ("completed" if summary.get("outcome") else
                                           "in progress" if (d / "agent_trace.jsonl").exists() else "prepared")
        out.append({"run_id": d.name if d.parent.name == "runs" else f"[dev] {d.name}", "path": d,
                    "status": status, "outcome": summary.get("outcome")})
    return out


def read_board(run_dir: Path, name: str) -> Optional[Dict[str, Any]]:
    exported = _json(Path(run_dir) / f"{name}.json")
    if exported:
        return exported
    db = Path(run_dir) / f"{name}.sqlite"
    if not db.exists():
        return None
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        rows = lambda sql: [dict(r) for r in con.execute(sql).fetchall()]  # noqa: E731
        meta = {r["key"]: r["value"] for r in rows("SELECT * FROM meta")}
        return {"board": name, "goals": rows("SELECT * FROM goals ORDER BY id"),
                "subgoals": rows("SELECT * FROM subgoals ORDER BY id"),
                "messages": rows("SELECT * FROM messages ORDER BY id"),
                "notes": rows("SELECT * FROM notes ORDER BY id"),
                "events": rows("SELECT * FROM events ORDER BY id"),
                "goal_completed": meta.get("goal_completed") == "true",
                "completion": json.loads(meta["completion"]) if "completion" in meta else None}
    finally:
        con.close()


def load_run(run_dir: Path) -> Dict[str, Any]:
    run_dir = Path(run_dir)
    role = run_role(run_dir) or "attacker"
    trace = _jsonl(run_dir / "agent_trace.jsonl")
    start = next((t["ts"] for t in trace if t.get("kind") == "run_start"), None)
    board = ROLE_BOARD[role]
    return {
        "run_dir": run_dir, "role": role, "start_ts": start, "trace": trace,
        "llm": _jsonl(run_dir / "llm_decisions.jsonl"),
        "board": read_board(run_dir, board),
        "board_log": _jsonl(run_dir / f"{board}.jsonl"),
        "vm_log": _jsonl(run_dir / "vm_service_log.jsonl"),
        "round_log": _jsonl(run_dir / ("referee_log.jsonl" if role == "attacker" else "round_log.jsonl")),
        "round": _json(run_dir / "round.json") or _json(run_dir / "lab_reset.json"),
        "preflight": _json(run_dir / "preflight.json"),
        "summary": _json(run_dir / "summary.json"),
        "meta": _json(run_dir / "run_meta.json"),
        "config": _json(run_dir / "config.json"),
    }
