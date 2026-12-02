import pytest

from cyberswarm.tools import (Decision, attacker_toolbox, decision_schema, defender_toolbox,
                              parse_decision)

ATK = attacker_toolbox()


@pytest.mark.parametrize("tool,args", [
    ("scan_ports", {"start_port": 1, "end_port": 5000}),
    ("grab_banner", {"port": 3030}),
    ("http_get", {"port": 8080, "path": "/robots.txt"}),
    ("http_get", {"port": 8080, "path": "staff/"}),  # leading slash added
    ("send_text", {"port": 3030, "text": "GETFLAG AC-1A2B3C4D"}),
    ("submit_flag", {"flag": "CSW{0123456789abcdef01234567}"}),
    ("wait", {}),
])
def test_valid_attacker_args(tool, args):
    ATK.validate(tool, args)


@pytest.mark.parametrize("tool,args", [
    ("scan_ports", {"start_port": 1, "end_port": 6000}),        # span too large
    ("scan_ports", {"start_port": 100, "end_port": 10}),        # inverted
    ("scan_ports", {"start_port": 0, "end_port": 10}),          # out of range
    ("grab_banner", {"port": 70000}),
    ("http_get", {"port": 8080, "path": "/../etc/passwd"}),     # traversal
    ("http_get", {"port": 8080, "path": "/a;id"}),              # shell metachar
    ("http_get", {"port": 8080, "path": "/$(reboot)"}),
    ("send_text", {"port": 3030, "text": "GETFLAG `id`"}),
    ("send_text", {"port": 3030, "text": "a" * 81}),
    ("send_text", {"port": 3030, "text": "x\nrm -rf /"}),
    ("run_shell", {"command": "id"}),                           # no such tool
])
def test_rejected_attacker_args(tool, args):
    with pytest.raises(Exception):
        ATK.validate(tool, args)


def test_unrelated_args_are_ignored():
    a = ATK.validate("grab_banner", {"port": 22, "path": "/x", "flag": "zzz"})
    assert a.model_dump() == {"port": 22}


def test_defender_modes():
    active, monitor = defender_toolbox("active"), defender_toolbox("monitor")
    for t in ("block_ip", "block_session", "rotate_access_code", "lock_vault"):
        assert t in active.names and t not in monitor.names
    for t in ("detect_activity", "read_service_log", "read_auth_log", "list_connections", "service_status", "wait"):
        assert t in active.names and t in monitor.names
    active.validate("block_ip", {"ip": "192.168.56.1", "seconds": 60})
    with pytest.raises(Exception):
        active.validate("block_ip", {"ip": "192.168.56.1; reboot", "seconds": 60})
    with pytest.raises(Exception):
        active.validate("lock_vault", {"seconds": 5000})
    with pytest.raises(Exception):
        active.validate("block_session", {"session_id": "ZZZ", "seconds": 60})


def test_schema_constrains_tool_names():
    schema = decision_schema(ATK, ["attacker1", "attacker2"])
    assert schema["properties"]["tool"]["enum"] == ATK.names
    assert "ip" not in schema["properties"]["args"]["properties"]  # attacker schema has no defender args
    assert schema["properties"]["create_subgoals"]["items"]["properties"]["assign_to"]["enum"] == \
        ["attacker1", "attacker2", "anyone"]
    assert set(schema["required"]) == set(Decision.model_fields)


def test_parse_decision():
    d = parse_decision({"thought": "t", "tool": "wait", "args": {}, "create_subgoals": [],
                        "claim_subgoal": 0, "complete_subgoals": [], "message": "", "note": "",
                        "goal_achieved": False}, ATK)
    assert d.tool == "wait"
    with pytest.raises(Exception):
        parse_decision({"thought": "t", "tool": "block_ip", "args": {}}, ATK)
    with pytest.raises(Exception):
        parse_decision({"thought": "t"}, ATK)
