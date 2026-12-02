import json
import threading

from cyberswarm.blackboard import MAX_OPEN_SUBGOALS, Blackboard


def make(tmp_path):
    b = Blackboard("team", tmp_path, ["attacker1", "attacker2"])
    b.add_goal("Find the flag")
    return b


def test_professor_structure_and_goal_flag(tmp_path):
    b = make(tmp_path)
    snap = b.snapshot()
    for key in ("goals", "subgoals", "messages", "goal_completed"):
        assert key in snap
    assert snap["goal_completed"] is False
    b.set_goal_completed("attacker1", {"verified": True})
    snap = b.snapshot()
    assert snap["goal_completed"] is True and snap["completion"]["verified"] is True
    assert snap["goals"][0]["status"] == "achieved"


def test_subgoal_lifecycle(tmp_path):
    b = make(tmp_path)
    r = b.create_subgoal("Scan ports 1-5000", "attacker1", assigned_to="attacker2")
    assert r["ok"]
    sg = b.get_subgoal(r["id"])
    assert sg["status"] == "open" and sg["assigned_to"] == "attacker2" and sg["created_by"] == "attacker1"
    assert b.claim_subgoal(r["id"], "attacker2")["ok"]
    assert not b.claim_subgoal(r["id"], "attacker1")["ok"]  # in progress by someone else
    assert b.update_subgoal(r["id"], "done", "attacker2", "open: 22, 3030")["ok"]
    assert not b.claim_subgoal(r["id"], "attacker1")["ok"]  # already done
    assert b.get_subgoal(r["id"])["result"] == "open: 22, 3030"


def test_subgoal_dedupe_unknown_assignee_and_limit(tmp_path):
    b = make(tmp_path)
    assert b.create_subgoal("Read robots.txt", "attacker1")["ok"]
    dup = b.create_subgoal("  read ROBOTS.txt ", "attacker2")
    assert not dup["ok"] and "duplicate" in dup["reason"]
    r = b.create_subgoal("x task", "attacker1", assigned_to="mallory")
    assert b.get_subgoal(r["id"])["assigned_to"] is None
    for i in range(MAX_OPEN_SUBGOALS):
        b.create_subgoal(f"task number {i}", "attacker1")
    assert not b.create_subgoal("one too many", "attacker1")["ok"]


def test_invalid_updates(tmp_path):
    b = make(tmp_path)
    assert not b.claim_subgoal(99, "attacker1")["ok"]
    assert not b.update_subgoal(99, "done", "attacker1")["ok"]
    r = b.create_subgoal("a", "attacker1")
    assert not b.update_subgoal(r["id"], "weird", "attacker1")["ok"]


def test_messages_notes_events_and_jsonl_log(tmp_path):
    b = make(tmp_path)
    b.post_message("attacker1", "I will scan low ports")
    b.add_note("attacker2", "port 8080 is a web portal")
    b.record_event("attacker2", 1, "action", "scan_ports", {"start_port": 1, "end_port": 10}, "open: 22", "out")
    view = b.prompt_view("attacker1")
    assert "I will scan low ports" in view and "port 8080 is a web portal" in view
    assert "attacker2 #1 scan_ports(start_port=1, end_port=10) => open: 22" in view
    assert "attacker2 #1" not in b.prompt_view("attacker2")  # own actions shown separately
    ops = [json.loads(l)["op"] for l in b.log_path.read_text().splitlines()]
    assert ops == ["add_goal", "message", "note", "event"]


def test_concurrent_writers(tmp_path):
    b = make(tmp_path)

    def worker(name):
        for i in range(50):
            b.post_message(name, f"msg {i}")
            b.record_event(name, i, "action", "wait", {}, "waited", "")

    threads = [threading.Thread(target=worker, args=(n,)) for n in ("attacker1", "attacker2")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    snap = b.snapshot()
    assert len(snap["messages"]) == 100 and len(snap["events"]) == 100


def test_export_json(tmp_path):
    b = make(tmp_path)
    b.post_message("attacker1", "hello")
    b.export_json(tmp_path / "out.json")
    data = json.loads((tmp_path / "out.json").read_text())
    assert data["messages"][0]["content"] == "hello"
