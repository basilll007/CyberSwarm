import hashlib
import json
import sys

import pytest

from conftest import TEST_FLAG as FLAG
from cyberswarm.config import LLMSection
from cyberswarm.keystore import KeyringAesGcmProtector, Keystore, KeystoreError
from cyberswarm.llm import JsonlWriter, OllamaDecider
from cyberswarm.netpolicy import EgressViolation, NetPolicy
from cyberswarm.sshgate import GateClient
from cyberswarm.tools import attacker_toolbox, decision_schema, parse_decision
from cyberswarm.verifier import FlagVerifier

H = hashlib.sha256(FLAG.encode()).hexdigest()


# ------------------------------------------------------------------ verifier
def test_verifier_needs_commitment_match_and_vm_confirmation():
    sent = []
    v = FlagVerifier(H, confirm=lambda f: sent.append(f) or True)
    assert v.verify(FLAG).valid and v.verify(FLAG).confirmed_by_vm
    assert not v.verify("CSW{ffffffffffffffffffffffff}").valid
    assert "format" in v.verify("FLAG{0123}").reason
    assert not v.verify("").valid
    assert sent == [FLAG, FLAG]  # wrong guesses never reach the VM
    assert not FlagVerifier(H, confirm=lambda f: False).verify(FLAG).valid


def test_verifier_fails_closed():
    def broken(_flag):
        raise OSError("lab link down")
    assert not FlagVerifier(H, confirm=broken).verify(FLAG).valid
    assert not FlagVerifier(H).verify(FLAG).valid  # no confirmation channel -> never valid
    assert not FlagVerifier(H, refresh=lambda: "0" * 64).verify(FLAG).valid  # v1 single-host re-check
    with pytest.raises(ValueError):
        FlagVerifier("not-a-hash")


# ----------------------------------------------------------------- netpolicy
def test_egress_policy():
    p = NetPolicy("10.56.0.0/24")
    assert p.check_host("127.0.0.1") and p.check_host("10.56.0.10") and p.check_host("::1")
    p.check_url("http://127.0.0.1:11434")
    for bad in ("8.8.8.8", "10.9.8.7", "10.56.1.1", "192.168.56.101", "example.com", "localhost.evil.com"):
        with pytest.raises(EgressViolation):
            p.check_host(bad)
    with pytest.raises(EgressViolation):
        p.check_url("https://ollama.com/api")
    for public in ("8.8.8.0/24", "100.64.0.0/10", "169.254.0.0/16"):
        with pytest.raises(EgressViolation):
            NetPolicy(public)


# ------------------------------------------------------------- gate requests
def test_gate_requests_are_quoted():
    assert GateClient.build_request("http", [8080, "/robots.txt"]) == "http 8080 /robots.txt"
    assert GateClient.build_request("send", [3030, "GETFLAG AC-1"]) == "send 3030 'GETFLAG AC-1'"
    assert GateClient.build_request("send", [1, "a'; id; '"]) == "send 1 'a'\"'\"'; id; '\"'\"''"
    for bad in ("id; ls", "SCAN", "x", "a b"):
        with pytest.raises(ValueError):
            GateClient.build_request(bad, [])


# ------------------------------------------------------------------ keystore
class MemoryKeyring:
    """Stand-in for the macOS Keychain / Secret Service in tests."""

    def __init__(self):
        self.items = {}

    def get_password(self, service, account):
        return self.items.get((service, account))

    def set_password(self, service, account, value):
        self.items[(service, account)] = value


def test_aesgcm_keystore_roundtrip_any_os(tmp_path):
    kr = MemoryKeyring()
    ks = Keystore(tmp_path, KeyringAesGcmProtector("acct", kr))
    pub = ks.generate("vm_admin")
    assert pub.startswith("ssh-ed25519 ") and pub.endswith("cyberswarm-vm-admin")
    raw = (tmp_path / "vm_admin.key.aesgcm").read_bytes()
    assert b"OPENSSH PRIVATE KEY" not in raw and raw.startswith(b"CSW2GCM1")
    assert ks.load_pkey("vm_admin").get_base64() == pub.split()[1]
    assert ks.generate("vm_admin") == pub  # idempotent, no silent rotation
    other = Keystore(tmp_path, KeyringAesGcmProtector("acct", MemoryKeyring()))  # different wrapping key
    with pytest.raises(Exception):
        other.load_pkey("vm_admin")
    tampered = bytearray(raw)
    tampered[-1] ^= 1
    (tmp_path / "vm_admin.key.aesgcm").write_bytes(bytes(tampered))
    with pytest.raises(Exception):
        ks.load_pkey("vm_admin")
    with pytest.raises(KeystoreError):
        Keystore(tmp_path / "empty", KeyringAesGcmProtector("acct", kr)).load_pkey("attacker1")


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI is Windows-only")
def test_dpapi_keystore_roundtrip(tmp_path):
    from cyberswarm.keystore import DpapiProtector, dpapi_protect, dpapi_unprotect
    blob = dpapi_protect(b"secret material")
    assert b"secret material" not in blob and dpapi_unprotect(blob) == b"secret material"
    ks = Keystore(tmp_path, DpapiProtector())
    pub = ks.generate("attacker1")
    assert b"OPENSSH PRIVATE KEY" not in (tmp_path / "attacker1.key.dpapi").read_bytes()
    assert ks.load_pkey("attacker1").get_base64() == pub.split()[1]


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS Keychain backend")
def test_default_protector_on_macos_is_keychain():
    from cyberswarm.keystore import default_protector
    p = default_protector("cyberswarm-test")
    assert p.scheme == "aesgcm" and type(p.backend).__module__ == "keyring.backends.macOS"


# ------------------------------------------------------------- LLM retries
class StubDecider(OllamaDecider):
    def __init__(self, replies, tmp_path, retries=2):
        super().__init__(LLMSection(max_retries=retries), JsonlWriter(tmp_path / "llm.jsonl"), NetPolicy())
        self.replies = list(replies)
        self.seen = []

    def _chat(self, messages, schema):
        self.seen.append(messages)
        return {"content": self.replies.pop(0), "eval_count": 5, "prompt_eval_count": 50}


VALID = json.dumps({"thought": "t", "tool": "wait", "args": {}, "create_subgoals": [], "claim_subgoal": 0,
                    "complete_subgoals": [], "message": "", "note": "", "goal_achieved": False})


def _validator(data):
    tb = attacker_toolbox()
    d = parse_decision(data, tb)
    tb.validate(d.tool, d.args)
    return d


def test_llm_retry_with_feedback_then_success(tmp_path):
    d = StubDecider(["not json", json.dumps({"tool": "rm_rf"}), VALID], tmp_path)
    out = d.decide("attacker1", 1, "sys", "user", decision_schema(attacker_toolbox(), ["attacker1"]), _validator)
    assert out.decision is not None and out.decision.tool == "wait" and out.attempts == 3
    assert "rejected" in d.seen[-1][-1]["content"]
    log = [json.loads(l) for l in (tmp_path / "llm.jsonl").read_text().splitlines()]
    assert [r["valid"] for r in log] == [False, False, True]


def test_llm_gives_up_without_fallback_action(tmp_path):
    d = StubDecider(["x", "y", "z"], tmp_path)
    out = d.decide("attacker1", 1, "sys", "user", {}, _validator)
    assert out.decision is None and len(out.errors) == 3


def test_llm_endpoint_must_be_local(tmp_path):
    with pytest.raises(EgressViolation):
        OllamaDecider(LLMSection.model_construct(host="http://203.0.113.5:11434", model="m", temperature=0.4,
                                                 num_ctx=8192, timeout_s=10, max_retries=0),
                      JsonlWriter(tmp_path / "x"), NetPolicy("10.56.0.0/24"))
    with pytest.raises(ValueError):
        LLMSection(host="http://10.56.0.1:11434")  # even a lab address is refused: the LLM must be local
