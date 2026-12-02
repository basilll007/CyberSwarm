"""The publication audit finds planted secrets, and the repository itself has no blocking findings.
Planted values are assembled at runtime so this test file is not itself a finding."""
import importlib.util
from pathlib import Path

from conftest import ROOT

spec = importlib.util.spec_from_file_location("audit_publication", ROOT / "scripts" / "audit_publication.py")
audit_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit_mod)


def test_audit_catches_planted_material(tmp_path):
    hexflag = "".join("abcdef0123456789"[i % 16] for i in range(24))
    planted = {
        "notes/key.txt": "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n",
        "notes/pub.txt": "ssh-ed25519 " + "AAAAC3NzaC1lZDI1NTE5" + "Q" * 44 + " someone@host\n",
        "notes/token.txt": "token = " + "ghp" + "_" + "x" * 36 + "\n",
        "notes/flag.md": "the flag was CSW{" + hexflag + "}\n",
        "notes/code.md": "vault code AC-" + "9F8E7D6C" + "\n",
        "notes/personal.md": "written on the laptop of Jane Q. Example\n",
        "notes/ip.md": "reach me at 100.64.12.34 or mail jane" + "@" + "corp-internal.io\n",
        "config/defender.yaml": "role: defender\n",
        "runs/llm_decisions.jsonl": "{}\n",
        "images/vm.vdi": "x",
        "ok/test_values.md": "test constant CSW{0123456789abcdef01234567} and AC-1A2B3C4D are fine\n",
    }
    for rel, text in planted.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    blocking, review, n = audit_mod.audit(tmp_path, ["Jane Q. Example"])
    text = "\n".join(blocking)
    for needle in ("notes/key.txt", "notes/pub.txt", "notes/token.txt", "notes/flag.md", "notes/code.md",
                   "notes/personal.md", "config/defender.yaml", "runs/llm_decisions.jsonl", "images/vm.vdi"):
        assert needle in text, needle
    assert "ok/test_values.md" not in text
    assert any("100.64.12.34" in r for r in review) and any("corp-internal.io" in r for r in review)
    assert "Jane" not in text  # the report never repeats the deny-listed term itself


def test_repository_has_no_blocking_findings():
    blocking, review, n = audit_mod.audit(ROOT, audit_mod.load_denylist(ROOT))
    assert n > 30
    assert blocking == [], blocking
