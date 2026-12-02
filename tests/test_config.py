"""Configuration safety rules (fail at load time, before anything runs)."""
import pytest
from pydantic import ValidationError

from conftest import ROOT, make_config
from cyberswarm.config import load_config


def test_examples_load_and_are_two_node():
    a = load_config(ROOT / "config" / "attacker.example.yaml", role="attacker")
    d = load_config(ROOT / "config" / "defender.example.yaml", role="defender")
    assert a.two_node and d.two_node
    assert a.lab_network.target_ip == d.lab_network.target_ip
    assert a.lab_network.subnet == d.lab_network.subnet and a.lab_network.referee_port == d.lab_network.referee_port
    assert a.llm.host.startswith("http://127.0.0.1") and d.llm.host.startswith("http://127.0.0.1")


def test_role_mismatch_is_refused():
    with pytest.raises(ValueError):
        load_config(ROOT / "config" / "attacker.example.yaml", role="defender")


@pytest.mark.parametrize("section,values", [
    ("lab_network", {"subnet": "8.8.8.0/24", "target_ip": "8.8.8.8"}),          # public network
    ("lab_network", {"subnet": "100.64.0.0/24", "target_ip": "100.64.0.10"}),   # CGNAT / Tailscale range
    ("lab_network", {"target_ip": "10.57.0.10"}),                               # target outside the lab subnet
    ("lab_network", {"target_ip": "10.56.0.0"}),                                # network address
    ("lab_network", {"subnet": "10.0.0.0/8", "target_ip": "10.56.0.10"}),        # too broad
    ("lab_network", {"referee_port": 8080}),                                     # collides with the game
    ("lab_network", {"mode": "internet"}),
    ("llm", {"host": "http://10.56.0.1:11434"}),                                 # LLM must be on this laptop
    ("llm", {"host": "http://ollama.example.com:11434"}),
    ("simulation", {"max_iterations": 0}),
])
def test_attacker_config_rejects_unsafe_values(tmp_path, section, values):
    with pytest.raises(ValidationError):
        make_config(tmp_path, "attacker", **{section: values})


def test_containers_publish_ssh_on_loopback_only(tmp_path):
    nodes = [{"name": "attacker1", "container": "c1", "ssh_port": 2211, "ssh_host": "0.0.0.0"},
             {"name": "attacker2", "container": "c2", "ssh_port": 2212}]
    with pytest.raises(ValidationError):
        make_config(tmp_path, "attacker", attacker={"nodes": nodes})
    with pytest.raises(ValidationError):
        make_config(tmp_path, "attacker", attacker={"container_subnet": "10.56.0.0/24"})  # overlaps the lab link


def test_defender_protected_vm_can_never_be_used(tmp_path):
    with pytest.raises(ValidationError, match="protected"):
        make_config(tmp_path, "defender", defender={"protected_vms": ["cyberswarm-defender"],
                                                    "vm": {"name": "CyberSwarm-Defender", "mgmt_ip": "192.168.56.101",
                                                           "host_mgmt_ip": "192.168.56.1", "user": "labadmin",
                                                           "lab_dir": "/home/labadmin/lab", "bridge_interface": "en5"}})


@pytest.mark.parametrize("vm", [
    {"mgmt_subnet": "10.56.0.0/24", "mgmt_ip": "10.56.0.101", "host_mgmt_ip": "10.56.0.1"},  # mgmt == lab link
    {"bridge_interface": ""},                                                                 # no lab NIC in two-node
    {"user": "root; rm"},
    {"lab_dir": "/home/x/../etc"},
    {"bridge_interface": "bridge0"},                                                          # Thunderbolt Bridge
    {"bridge_interface": "bridge100"},                                                        # VirtualBox/vmnet bridge
    {"bridge_interface": "utun3"}, {"bridge_interface": "awdl0"}, {"bridge_interface": "anpi0"},
    {"bridge_interface": "vmenet0"}, {"bridge_interface": "ap1"}, {"bridge_interface": "lo0"},
])
def test_defender_vm_rules(tmp_path, vm):
    base = {"name": "CyberSwarm-Defender", "mgmt_subnet": "192.168.56.0/24", "mgmt_ip": "192.168.56.101",
            "host_mgmt_ip": "192.168.56.1", "user": "labadmin", "lab_dir": "/home/labadmin/lab",
            "bridge_interface": "en5"}
    with pytest.raises(ValidationError):
        make_config(tmp_path, "defender", defender={"vm": {**base, **vm}})


def test_single_host_mode_is_the_v1_layout(tmp_path):
    cfg = make_config(tmp_path, "defender",
                      lab_network={"mode": "single-host", "subnet": "192.168.56.0/24", "target_ip": "192.168.56.101",
                                   "attacker_host_ip": "192.168.56.1"},
                      defender={"vm": {"name": "CyberSwarm-Defender", "mgmt_ip": "192.168.56.101",
                                       "host_mgmt_ip": "192.168.56.1", "user": "labadmin",
                                       "lab_dir": "/home/labadmin/cyberswarm-lab-v2"}})
    assert not cfg.two_node


def test_state_dir_is_outside_the_repository():
    a = load_config(ROOT / "config" / "attacker.example.yaml", role="attacker")
    assert ROOT not in a.state_dir.parents and a.secrets_dir.parent == a.state_dir
