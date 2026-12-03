"""Static and unit checks of the lab assets that run inside containers / the VM."""
import re
import shutil
import subprocess

import pytest
import yaml

from conftest import ROOT, load_module, make_config

LAB = ROOT / "lab"


def test_firewall_rejects_referee_before_allowing_target():
    text = (LAB / "attacker" / "firewall.sh").read_text()
    reject = text.index('--dport "$REFEREE_PORT" -j REJECT')
    allow = text.index('-d "$TARGET" -m conntrack --ctstate NEW -j ACCEPT')
    assert reject < allow
    assert "iptables -P OUTPUT DROP" in text and "-d 127.0.0.11 -j REJECT" in text
    assert 'exec /usr/sbin/sshd' in (LAB / "attacker" / "entrypoint.sh").read_text()


def test_compose_env_covers_every_variable(tmp_path):
    from cyberswarm.attacker_lab import AttackerLab
    cfg = make_config(tmp_path, "attacker")

    class Keys:
        def public_key(self, name):
            return "ssh-ed25519 AAAA cyberswarm-" + name

    env = AttackerLab(cfg, keystore=Keys()).compose_env()
    compose = (LAB / "docker-compose.yml").read_text()
    parsed = yaml.safe_load(compose)  # regression: an unquoted ': ' in a default message broke compose
    assert set(parsed["services"]) == {"attacker1", "attacker2"}
    needed = set(re.findall(r"\$\{([A-Z0-9_]+)", compose))
    assert needed <= set(env), needed - set(env)
    assert env["LAB_TARGET_IP"] == "10.56.0.10" and env["LAB_REFEREE_PORT"] == "9090"
    assert all(p.startswith('"127.0.0.1:') for p in re.findall(r'ports: \[(.*?)\]', compose))
    assert "privileged: true" not in compose and "network_mode: host" not in compose


@pytest.mark.parametrize("env,msg", [
    ({"LAB_TARGET_IP": "8.8.8.8", "LAB_ALLOWED_SUBNET": "8.8.8.0/24"}, "RFC 1918"),
    ({"LAB_TARGET_IP": "10.57.0.10"}, "outside"),
    ({"LAB_REFEREE_PORT": "8080"}, "REFEREE"),
    ({"LAB_REFEREE_PORT": "abc"}, "REFEREE"),
    ({"AGENT_PUBKEY": "ssh-rsa AAAA"}, "PUBKEY"),
    ({"AGENT_NAME": "root"}, "AGENT_NAME"),
])
def test_container_setup_fails_closed(monkeypatch, capsys, env, msg):
    mod = load_module("setup_container", LAB / "attacker" / "setup_container.py")
    base = {"AGENT_NAME": "attacker1", "LAB_TARGET_IP": "10.56.0.10", "LAB_ALLOWED_SUBNET": "10.56.0.0/24",
            "LAB_REFEREE_PORT": "9090", "AGENT_PUBKEY": "ssh-ed25519 " + "A" * 68 + " cyberswarm-attacker1"}
    for k, v in {**base, **env}.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(SystemExit):
        mod.main()
    assert msg.lower() in capsys.readouterr().err.lower()


def test_labctl_argument_validation(labctl_mod):
    assert labctl_mod.parse_probe_targets(["10.56.0.1:11434", "192.168.56.1:11434"]) == \
        [("10.56.0.1", 11434), ("192.168.56.1", 11434)]
    for bad in (["8.8.8.8:53"], ["10.56.0.1"], ["10.56.0.1:11434;id"], ["host:80"]):
        with pytest.raises(SystemExit):
            labctl_mod.parse_probe_targets(bad)
    for args in (("bad id!", "900", "9090"), ("r1", "10", "9090"), ("r1", "900", "8080"), ("r1", "900", "22")):
        with pytest.raises(SystemExit):
            labctl_mod.cmd_reset(*args)
    with pytest.raises(SystemExit):
        labctl_mod.cmd_close_round("whatever")
    rows = labctl_mod.parse_listeners("LISTEN 0 128 192.168.56.101:22 0.0.0.0:*\nLISTEN 0 5 0.0.0.0:8080 0.0.0.0:*\n")
    assert {"address": "192.168.56.101", "port": 22} in rows


def test_vm_setup_refuses_to_cut_its_own_ssh_session():
    text = (LAB / "defender" / "vm_setup.sh").read_text()
    guard = text.index('if [ "$VIA_SSH" = 1 ] && [ "$DRY" = 0 ]')
    assert "who -m" in text and "SSH_CONNECTION" in text
    assert guard < text.index("run netplan apply") and "Nothing was changed" in text[guard:guard + 600]


def test_vm_setup_script_is_conservative():
    text = (LAB / "defender" / "vm_setup.sh").read_text()
    for needle in ("ufw default reject incoming", "ufw default deny outgoing", "ufw default deny routed",
                   'allow in on "$MGMT_IF" proto tcp to any port 22', "--dry-run", "PermitRootLogin no",
                   "AllowTcpForwarding no", "private_cidr"):
        assert needle in text, needle
    assert "gateway4" not in text and "routes:" not in text and "nameservers" not in text
    assert "0.0.0.0/0" not in text and "curl " not in text and "wget " not in text


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_vm_setup_script_syntax():
    proc = subprocess.run(["bash", "-n", "vm_setup.sh"], cwd=str(LAB / "defender"), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_defender_files_are_stdlib_only():
    allowed = {"argparse", "collections", "hashlib", "http", "ipaddress", "json", "os", "re", "secrets", "shlex",
               "signal", "socket", "socketserver", "subprocess", "sys", "threading", "time", "concurrent"}
    for f in ("service.py", "gate.py", "labctl.py"):
        imports = re.findall(r"^(?:from|import) ([a-z_]+)", (LAB / "defender" / f).read_text(), re.M)
        assert set(imports) <= allowed, (f, set(imports) - allowed)
    for f in ("gate.py", "setup_container.py"):
        imports = re.findall(r"^(?:from|import) ([a-z_]+)", (LAB / "attacker" / f).read_text(), re.M)
        assert set(imports) <= allowed, (f, set(imports) - allowed)
