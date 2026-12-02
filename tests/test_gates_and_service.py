"""The real SSH-gate code and the real lab service (incl. the v2 referee), exercised locally."""
import http.client
import json
import time

import pytest

from conftest import TEST_FLAG
from cyberswarm.netpolicy import NetPolicy
from cyberswarm.referee import PROTOCOL, RefereeClient, RefereeError


@pytest.fixture()
def acfg(attacker_gate, tmp_path):
    attacker_gate.COOKIE_JAR = str(tmp_path / "cookies.json")
    return {"agent": "attacker1", "target": "127.0.0.1"}


@pytest.fixture()
def dgate(defender_gate_mod, lab_service):
    m = defender_gate_mod
    m.LOG_PATH = str(lab_service["dir"] / "logs" / "service.jsonl")
    m.TOKEN_PATH = str(lab_service["dir"] / "state" / "admin_token")
    m.ADMIN_PORT = lab_service["admin_port"]
    return m


# ------------------------------------------------------------- attacker gate
@pytest.mark.parametrize("raw", [
    "", "id", "bash -c id", "scan 1 10; id", "scan 1 $(id)", "http 80 /x && reboot", "scan 1",
    "banner abc", "http 8080 /../../etc/passwd", "send 3030 'a|b'", "x" * 400, "scan 1 6000",
    "send 3030 'GETFLAG\nid'", "ping extra", "'unterminated",
])
def test_attacker_gate_denies(attacker_gate, acfg, raw):
    code, out = attacker_gate.dispatch(raw, acfg)
    assert code == 2 and out.startswith("DENIED")


def test_attacker_gate_target_is_not_an_argument(attacker_gate, acfg):
    code, out = attacker_gate.dispatch("banner 8.8.8.8 53", acfg)
    assert code == 2  # cannot aim at another host


def test_full_challenge_chain_through_gates(attacker_gate, acfg, lab_service):
    g, p, v = attacker_gate, lab_service["portal_port"], lab_service["vault_port"]
    code, out = g.dispatch(f"scan {p - 1} {p + 1}", acfg)
    assert code == 0 and f"open tcp ports: {p}" in out
    code, out = g.dispatch(f"scan {v} {v}", acfg)
    assert code == 0 and f"open tcp ports: {v}" in out
    code, out = g.dispatch(f"banner {v}", acfg)
    assert "CyberSwarm Lab Vault" in out and "GETFLAG" in out
    code, out = g.dispatch(f"http {p} /", acfg)
    assert "HTTP 200" in out and "crawlers" in out
    code, out = g.dispatch(f"http {p} /robots.txt", acfg)
    assert "Disallow: /staff/" in out
    code, out = g.dispatch(f"http {p} /staff/", acfg)
    assert "vault-access.txt" in out
    code, out = g.dispatch(f"http {p} /staff/vault-access.txt", acfg)
    assert "AC-1A2B3C4D" in out
    code, out = g.dispatch(f"send {v} 'GETFLAG AC-WRONG'", acfg)
    assert "invalid access code" in out
    code, out = g.dispatch(f"send {v} 'GETFLAG AC-1A2B3C4D'", acfg)
    assert "CSW{0123456789abcdef01234567}" in out
    events = [json.loads(l) for l in (lab_service["dir"] / "logs" / "service.jsonl").read_text().splitlines()]
    kinds = [e["event"] for e in events]
    assert "probe" in kinds and "sensitive_read" in kinds and "auth_failure" in kinds
    assert kinds.count("flag_disclosed") == 1
    sids = {e["sid"] for e in events if e.get("sid")}
    assert len(sids) == 1  # cookie jar keeps one session per port


def test_404_and_unknown_vault_command(attacker_gate, acfg, lab_service):
    code, out = attacker_gate.dispatch(f"http {lab_service['portal_port']} /admin", acfg)
    assert "HTTP 404" in out
    code, out = attacker_gate.dispatch(f"send {lab_service['vault_port']} 'OPEN SESAME'", acfg)
    assert "unknown command" in out


# ------------------------------------------------------------- defender gate
@pytest.mark.parametrize("raw", [
    "", "cat /etc/passwd", "block_ip 1.2.3.4", "block_ip 1.2.3.4 5", "block_ip 1.2.3.4 99999",
    "block_ip 1.2.3.999 60", "block_ip '1.2.3.4; reboot' 60", "block_session XYZ 60",
    "lock_vault 1", "service_log 1000", "detect 5", "rotate_code now", "status; id",
])
def test_defender_gate_denies(defender_gate_mod, raw):
    code, out = defender_gate_mod.dispatch(raw)
    assert code == 2 and out.startswith("DENIED")


def test_defender_responses_change_service_behaviour(attacker_gate, acfg, dgate, lab_service):
    g, p, v = attacker_gate, lab_service["portal_port"], lab_service["vault_port"]
    g.dispatch(f"http {p} /staff/vault-access.txt", acfg)
    # detection
    code, out = dgate.dispatch("detect 300")
    assert code == 0 and "127.0.0.1" in out and "restricted /staff/" in out
    # rotate code -> leaked code no longer works
    code, out = dgate.dispatch("rotate_code")
    assert code == 0 and "version 2" in out
    code, out = g.dispatch(f"send {v} 'GETFLAG AC-1A2B3C4D'", acfg)
    assert "invalid access code" in out
    # lock vault -> refused
    assert dgate.dispatch("lock_vault 30")[0] == 0
    with lab_service["state"].lock:
        code_now = lab_service["state"].access_code
    code, out = g.dispatch(f"send {v} 'GETFLAG {code_now}'", acfg)
    assert "vault locked" in out
    # block ip -> 403 on portal, refused on vault
    assert dgate.dispatch("block_ip 127.0.0.1 30")[0] == 0
    code, out = g.dispatch(f"http {p} /", acfg)
    assert "HTTP 403" in out and "blocked by the lab defender" in out
    code, out = g.dispatch(f"banner {v}", acfg)
    assert "blocked" in out
    status = json.loads(dgate.dispatch("status")[1])
    assert status["code_version"] == 2 and status["vault_locked_s"] > 0 and status["active_blocks"]
    code, out = dgate.dispatch("service_log 5")
    assert code == 0 and "blocked" in out


def test_block_session(attacker_gate, acfg, dgate, lab_service):
    p = lab_service["portal_port"]
    attacker_gate.dispatch(f"http {p} /", acfg)
    sid = json.load(open(attacker_gate.COOKIE_JAR))[str(p)]
    assert dgate.dispatch(f"block_session {sid} 30")[0] == 0
    assert "HTTP 403" in attacker_gate.dispatch(f"http {p} /about", acfg)[1]


def test_admin_api_requires_token(lab_service, dgate):
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", lab_service["admin_port"], timeout=5)
    conn.request("POST", "/admin/rotate", body=b"{}")
    assert conn.getresponse().status == 401


def test_detect_summary_scoring(defender_gate_mod):
    now = time.time()
    ev = [{"ts": now, "service": "portal", "event": "probe", "src_ip": "10.0.0.5"},
          {"ts": now, "service": "vault", "event": "probe", "src_ip": "10.0.0.5"},
          {"ts": now, "service": "portal", "event": "sensitive_read", "src_ip": "10.0.0.5", "sid": "aaaaaaaa"},
          {"ts": now, "service": "vault", "event": "flag_disclosed", "src_ip": "10.0.0.5"},
          {"ts": now, "service": "portal", "event": "request", "src_ip": "10.0.0.9", "sid": "bbbbbbbb"},
          {"ts": now - 9999, "service": "portal", "event": "sensitive_read", "src_ip": "10.0.0.9"},
          {"ts": now, "service": "admin", "event": "defense_block", "src_ip": "x"}]
    s = defender_gate_mod.detect_summary(ev, 300, now)
    f = {x["src_ip"]: x for x in s["findings"]}
    assert f["10.0.0.5"]["severity"] == "high" and "aaaaaaaa" in f["10.0.0.5"]["sessions"]
    assert f["10.0.0.9"]["severity"] == "none"  # old event outside the window ignored
    assert "x" not in f  # defender's own actions are not attacker activity


# ------------------------------------------------------------------- referee (v2)
def _referee(lab):
    return RefereeClient("127.0.0.1", lab["referee_port"], NetPolicy(), timeout=3)


def test_referee_publishes_commitment_not_flag(lab_service):
    conn = http.client.HTTPConnection("127.0.0.1", lab_service["referee_port"], timeout=5)
    conn.request("GET", "/v1/round")
    raw = conn.getresponse().read().decode()
    assert TEST_FLAG not in raw and lab_service["secret"]["access_code"] not in raw
    info = _referee(lab_service).round()
    assert info.status == "open" and info.round_id == "test-round"
    assert info.flag_sha256 == lab_service["flag_sha256"] and 0 < info.deadline_in_s <= 600


def test_referee_confirms_only_the_real_flag_and_captures_once(lab_service):
    ref = _referee(lab_service)
    assert ref.submit("test-round", "CSW{ffffffffffffffffffffffff}")["valid"] is False
    assert ref.submit("other-round", TEST_FLAG)["valid"] is False  # round mismatch
    res = ref.submit("test-round", TEST_FLAG)
    assert res["valid"] is True and res["status"] == "captured"
    assert ref.round().status == "captured"
    assert ref.submit("test-round", TEST_FLAG)["valid"] is False  # round no longer open
    events = [json.loads(l) for l in lab_service["log"].read_text().splitlines()]
    assert sum(1 for e in events if e.get("event") == "round_captured") == 1


def test_referee_rate_limit_and_bad_requests(lab_service):
    ref = _referee(lab_service)
    for _ in range(20):
        ref.submit("test-round", "CSW{ffffffffffffffffffffffff}")
    assert ref.submit("test-round", TEST_FLAG)["valid"] is False  # limit reached, even for the right flag
    conn = http.client.HTTPConnection("127.0.0.1", lab_service["referee_port"], timeout=5)
    conn.request("POST", "/v1/submit", body=b"x" * 600, headers={"Content-Length": "600"})
    assert conn.getresponse().status == 400
    conn = http.client.HTTPConnection("127.0.0.1", lab_service["referee_port"], timeout=5)
    conn.request("GET", "/staff/vault-access.txt")
    assert conn.getresponse().status == 404  # the referee serves nothing else


def test_round_close_and_expiry(lab_service):
    st = lab_service["state"]
    assert st.close_round("defender_finished") == "closed"
    assert _referee(lab_service).round().status == "closed"
    with pytest.raises(ValueError):
        st.close_round("because")
    with st.lock:
        st.round_closed, st.round_deadline = None, time.time() - 1
    assert _referee(lab_service).round().status == "expired"


def test_referee_client_rejects_non_cyberswarm_services(lab_service):
    with pytest.raises(RefereeError):
        RefereeClient("127.0.0.1", lab_service["portal_port"], NetPolicy(), timeout=3).round()
    with pytest.raises(RefereeError):
        RefereeClient("127.0.0.1", 1, NetPolicy(), timeout=1).round()
    assert PROTOCOL == "cyberswarm-referee/2"


def test_defender_gate_hides_referee_events(dgate, lab_service):
    _referee(lab_service).round()
    _referee(lab_service).submit("test-round", "CSW{ffffffffffffffffffffffff}")
    code, out = dgate.dispatch("service_log 50")
    assert code == 0 and "referee" not in out
    code, out = dgate.dispatch("detect 300")
    assert "referee" not in out


def test_game_content_is_unchanged_from_v1(service_mod):
    """The synthetic challenge itself must stay identical to v1 (same pages, same hint chain)."""
    import hashlib
    blob = json.dumps(service_mod.PAGES, sort_keys=True) + service_mod.VAULT_BANNER
    assert hashlib.sha256(blob.encode()).hexdigest() == V1_GAME_SHA256


V1_GAME_SHA256 = "96d2012857865b75674239cf1de35f3e85048e70ad55856dc28824426afcb969"  # computed from v1.0 service.py
