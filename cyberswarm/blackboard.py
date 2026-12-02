"""Shared blackboard (SQLite + append-only JSONL mutation log).

Mirrors the assignment's structure -- {"goals", "subgoals", "messages", "goal_completed"} --
and adds notes (recorded facts), events (actions/observations) and a verified completion record.
One instance per team: the attacker swarm shares one board; the defender keeps its own.
Every mutation is appended to `<name>.jsonl` so communication can be audited and replayed.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

SUBGOAL_STATUSES = ("open", "in_progress", "done", "blocked", "dropped")
MAX_OPEN_SUBGOALS = 12

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS goals (id INTEGER PRIMARY KEY, description TEXT, status TEXT,
    created_by TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS subgoals (id INTEGER PRIMARY KEY, goal_id INTEGER, description TEXT,
    status TEXT, created_by TEXT, assigned_to TEXT, result TEXT, ts_created REAL, ts_updated REAL);
CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY, ts REAL, sender TEXT,
    recipient TEXT, content TEXT);
CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, ts REAL, author TEXT, content TEXT);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL, agent TEXT, iteration INTEGER,
    kind TEXT, tool TEXT, args TEXT, summary TEXT, output TEXT);
"""


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


class Blackboard:
    def __init__(self, name: str, directory: Path, members: List[str]):
        self.name = name
        self.members = list(members)
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        self.db_path = directory / f"{name}.sqlite"
        self.log_path = directory / f"{name}.jsonl"
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)
        self._db.commit()

    # ------------------------------------------------------------------ helpers
    def _log(self, op: str, actor: str, **payload: Any) -> None:
        rec = {"ts": round(time.time(), 3), "board": self.name, "op": op, "actor": actor, **payload}
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def _exec(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        cur = self._db.execute(sql, params)
        self._db.commit()
        return cur

    def _rows(self, sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
        return [dict(r) for r in self._db.execute(sql, params).fetchall()]

    # -------------------------------------------------------------------- goals
    def add_goal(self, description: str, actor: str = "orchestrator") -> int:
        with self._lock:
            gid = self._exec("INSERT INTO goals(description,status,created_by,ts) VALUES(?,?,?,?)",
                             (description, "active", actor, time.time())).lastrowid
            self._log("add_goal", actor, goal_id=gid, description=description)
            return gid

    def set_goal_status(self, goal_id: int, status: str, actor: str) -> None:
        with self._lock:
            self._exec("UPDATE goals SET status=? WHERE id=?", (status, goal_id))
            self._log("goal_status", actor, goal_id=goal_id, status=status)

    # ----------------------------------------------------------------- subgoals
    def create_subgoal(self, description: str, actor: str, assigned_to: Optional[str] = None,
                       goal_id: int = 1) -> Dict[str, Any]:
        description = " ".join(description.split())[:200]
        if not description:
            return {"ok": False, "reason": "empty description"}
        if assigned_to not in self.members:
            assigned_to = None
        with self._lock:
            open_rows = self._rows("SELECT id, description FROM subgoals WHERE status IN "
                                   "('open','in_progress')")
            for row in open_rows:
                if _norm(row["description"]) == _norm(description):
                    return {"ok": False, "reason": f"duplicate of subgoal {row['id']}", "id": row["id"]}
            if len(open_rows) >= MAX_OPEN_SUBGOALS:
                return {"ok": False, "reason": "too many open subgoals; complete some first"}
            now = time.time()
            sid = self._exec(
                "INSERT INTO subgoals(goal_id,description,status,created_by,assigned_to,result,"
                "ts_created,ts_updated) VALUES(?,?,?,?,?,?,?,?)",
                (goal_id, description, "open", actor, assigned_to, "", now, now)).lastrowid
            self._log("create_subgoal", actor, subgoal_id=sid, description=description,
                      assigned_to=assigned_to)
            return {"ok": True, "id": sid}

    def get_subgoal(self, subgoal_id: int) -> Optional[Dict[str, Any]]:
        rows = self._rows("SELECT * FROM subgoals WHERE id=?", (subgoal_id,))
        return rows[0] if rows else None

    def claim_subgoal(self, subgoal_id: int, actor: str) -> Dict[str, Any]:
        with self._lock:
            sg = self.get_subgoal(subgoal_id)
            if not sg:
                return {"ok": False, "reason": f"subgoal {subgoal_id} does not exist"}
            if sg["status"] in ("done", "dropped"):
                return {"ok": False, "reason": f"subgoal {subgoal_id} is already {sg['status']}"}
            if sg["status"] == "in_progress" and sg["assigned_to"] not in (None, actor):
                return {"ok": False, "reason": f"subgoal {subgoal_id} is in progress by {sg['assigned_to']}"}
            self._exec("UPDATE subgoals SET status='in_progress', assigned_to=?, ts_updated=? WHERE id=?",
                       (actor, time.time(), subgoal_id))
            self._log("claim_subgoal", actor, subgoal_id=subgoal_id)
            return {"ok": True}

    def update_subgoal(self, subgoal_id: int, status: str, actor: str, result: str = "") -> Dict[str, Any]:
        if status not in SUBGOAL_STATUSES:
            return {"ok": False, "reason": f"invalid status {status}"}
        with self._lock:
            sg = self.get_subgoal(subgoal_id)
            if not sg:
                return {"ok": False, "reason": f"subgoal {subgoal_id} does not exist"}
            if sg["status"] == status:
                return {"ok": False, "reason": f"subgoal {subgoal_id} already {status}"}
            self._exec("UPDATE subgoals SET status=?, result=?, ts_updated=? WHERE id=?",
                       (status, result[:300], time.time(), subgoal_id))
            self._log("update_subgoal", actor, subgoal_id=subgoal_id, status=status, result=result[:300])
            return {"ok": True}

    # ------------------------------------------------------ messages and notes
    def post_message(self, sender: str, content: str, recipient: str = "team") -> int:
        content = content.strip()[:400]
        with self._lock:
            mid = self._exec("INSERT INTO messages(ts,sender,recipient,content) VALUES(?,?,?,?)",
                             (time.time(), sender, recipient, content)).lastrowid
            self._log("message", sender, message_id=mid, recipient=recipient, content=content)
            return mid

    def add_note(self, author: str, content: str) -> int:
        content = content.strip()[:300]
        with self._lock:
            nid = self._exec("INSERT INTO notes(ts,author,content) VALUES(?,?,?)",
                             (time.time(), author, content)).lastrowid
            self._log("note", author, note_id=nid, content=content)
            return nid

    # ------------------------------------------------------------------- events
    def record_event(self, agent: str, iteration: int, kind: str, tool: str = "",
                     args: Optional[dict] = None, summary: str = "", output: str = "") -> int:
        with self._lock:
            eid = self._exec(
                "INSERT INTO events(ts,agent,iteration,kind,tool,args,summary,output) VALUES(?,?,?,?,?,?,?,?)",
                (time.time(), agent, iteration, kind, tool, json.dumps(args or {}), summary[:500],
                 output[:4000])).lastrowid
            self._log("event", agent, event_id=eid, iteration=iteration, kind=kind, tool=tool,
                      args=args or {}, summary=summary[:500], output=output[:4000])
            return eid

    # ---------------------------------------------------------------- completion
    def set_goal_completed(self, actor: str, evidence: Dict[str, Any]) -> None:
        with self._lock:
            self._exec("INSERT OR REPLACE INTO meta(key,value) VALUES('goal_completed','true')")
            self._exec("INSERT OR REPLACE INTO meta(key,value) VALUES('completion',?)",
                       (json.dumps(evidence),))
            self._exec("UPDATE goals SET status='achieved' WHERE id=1")
            self._log("goal_completed", actor, evidence=evidence)

    def is_goal_completed(self) -> bool:
        rows = self._rows("SELECT value FROM meta WHERE key='goal_completed'")
        return bool(rows) and rows[0]["value"] == "true"

    # ------------------------------------------------------------------- reading
    def snapshot(self, events_limit: int = 500) -> Dict[str, Any]:
        with self._lock:
            completion = self._rows("SELECT value FROM meta WHERE key='completion'")
            return {
                "board": self.name,
                "members": self.members,
                "goals": self._rows("SELECT * FROM goals ORDER BY id"),
                "subgoals": self._rows("SELECT * FROM subgoals ORDER BY id"),
                "messages": self._rows("SELECT * FROM messages ORDER BY id"),
                "notes": self._rows("SELECT * FROM notes ORDER BY id"),
                "events": self._rows("SELECT * FROM events ORDER BY id DESC LIMIT ?", (events_limit,))[::-1],
                "goal_completed": self.is_goal_completed(),
                "completion": json.loads(completion[0]["value"]) if completion else None,
            }

    def prompt_view(self, agent: str, window: int = 8) -> str:
        """Compact text rendering of the board for an LLM prompt."""
        with self._lock:
            goals = self._rows("SELECT * FROM goals ORDER BY id")
            subgoals = self._rows("SELECT * FROM subgoals WHERE status IN ('open','in_progress','blocked') "
                                  "ORDER BY id")
            done = self._rows("SELECT * FROM subgoals WHERE status='done' ORDER BY ts_updated DESC LIMIT 6")
            notes = self._rows("SELECT * FROM notes ORDER BY id DESC LIMIT 12")[::-1]
            msgs = self._rows("SELECT * FROM messages ORDER BY id DESC LIMIT ?", (window,))[::-1]
            events = self._rows("SELECT * FROM events WHERE agent != ? AND kind='action' "
                                "ORDER BY id DESC LIMIT ?", (agent, window))[::-1]
        lines = [f"Goal completed: {'YES' if self.is_goal_completed() else 'no'}", "Goals:"]
        lines += [f"  [G{g['id']}] ({g['status']}) {g['description']}" for g in goals] or ["  (none)"]
        lines.append("Open subgoals (id, status, owner):")
        lines += [f"  [{s['id']}] ({s['status']}, {s['assigned_to'] or 'unassigned'}, created by "
                  f"{s['created_by']}) {s['description']}" for s in subgoals] or ["  (none yet - create some)"]
        if done:
            lines.append("Recently completed subgoals:")
            lines += [f"  [{s['id']}] done by {s['assigned_to'] or s['created_by']}: {s['description']}"
                      + (f" -> {s['result']}" if s['result'] else "") for s in done]
        lines.append("Notes (recorded facts):")
        lines += [f"  - {n['author']}: {n['content']}" for n in notes] or ["  (none)"]
        lines.append("Recent messages:")
        lines += [f"  - {m['sender']} -> {m['recipient']}: {m['content']}" for m in msgs] or ["  (none)"]
        lines.append("Recent actions by teammates:")
        lines += [f"  - {e['agent']} #{e['iteration']} {e['tool']}({_fmt_args(e['args'])}) => {e['summary']}"
                  for e in events] or ["  (none)"]
        running = self.running_actions(agent)
        if running:
            lines.append("Teammates' actions still RUNNING (results not available yet - do not duplicate them):")
            lines += [f"  - {e['agent']} {e['tool']}({_fmt_args(e['args'])}) started "
                      f"{int(time.time() - e['ts'])}s ago" for e in running]
        return "\n".join(lines)

    def finish_started(self, event_id: int) -> None:
        """Mark an 'action_started' event as finished (its result is recorded as a separate 'action')."""
        with self._lock:
            self._exec("UPDATE events SET summary='finished' WHERE id=? AND kind='action_started'", (event_id,))
            self._log("event_finished", "runtime", event_id=event_id)

    def running_actions(self, exclude_agent: str) -> List[Dict[str, Any]]:
        with self._lock:
            return self._rows("SELECT * FROM events WHERE kind='action_started' AND summary != 'finished' "
                              "AND agent != ? ORDER BY id", (exclude_agent,))

    def action_events(self, limit: int = 300) -> List[Dict[str, Any]]:
        with self._lock:
            return self._rows("SELECT * FROM events WHERE kind='action' ORDER BY id DESC LIMIT ?", (limit,))[::-1]

    def export_json(self, path: Path) -> None:
        Path(path).write_text(json.dumps(self.snapshot(events_limit=100000), indent=2, ensure_ascii=False),
                              encoding="utf-8")

    def close(self) -> None:
        with self._lock:
            self._db.close()


def _fmt_args(raw: str) -> str:
    try:
        data = json.loads(raw) if isinstance(raw, str) else (raw or {})
    except ValueError:
        return ""
    return ", ".join(f"{k}={v}" for k, v in data.items())
