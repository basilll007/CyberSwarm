"""Attacker laptop lab plane: keys, Docker containers, pinned container host keys, attacker gates.

Docker commands are fixed argument vectors built here; nothing is ever derived from LLM output.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Dict, List, Optional

from .config import PROJECT_ROOT, Config
from .keystore import ROLE_KEYS, Keystore, keystore_for
from .netpolicy import NetPolicy
from .platform_support import find_docker, harden_dir, run
from .referee import RefereeClient
from .sshgate import GateClient, SSHEndpoint

LAB_ASSETS = PROJECT_ROOT / "lab"
AGENT_HOME = "/home/agent"


class LabError(RuntimeError):
    pass


class AttackerLab:
    def __init__(self, cfg: Config, keystore: Optional[Keystore] = None):
        if cfg.role != "attacker" or cfg.attacker is None:
            raise ValueError("AttackerLab needs an attacker configuration")
        self.cfg, self.acfg, self.net = cfg, cfg.attacker, cfg.lab_network
        self.policy = NetPolicy(self.net.subnet)
        self.keys = keystore or keystore_for(cfg)
        self._docker_exe: Optional[str] = None

    # ---------------------------------------------------------------- keys
    def ensure_keys(self) -> Dict[str, str]:
        harden_dir(self.cfg.state_dir)
        return {name: self.keys.generate(name) for name in ROLE_KEYS["attacker"]}

    # -------------------------------------------------------------- docker
    @property
    def docker_exe(self) -> str:
        if self._docker_exe is None:
            self._docker_exe = find_docker(self.acfg.docker_exe)
        return self._docker_exe

    def docker(self, *args: str, input: Optional[str] = None, timeout: int = 600, check: bool = True):
        env = dict(os.environ)
        env["PATH"] = str(Path(self.docker_exe).parent) + os.pathsep + env.get("PATH", "")
        proc = run([self.docker_exe, *args], input=input, timeout=timeout, env=env)
        if check and proc.returncode != 0:
            raise LabError(f"docker {' '.join(args[:3])} failed: {proc.stderr.strip()[-800:]}")
        return proc

    @property
    def compose_env_path(self) -> Path:
        return self.cfg.state_dir / "compose.env"

    def compose_env(self) -> Dict[str, str]:
        env = {"CYBERSWARM_IMAGE": self.acfg.image, "LAB_TARGET_IP": self.net.target_ip,
               "LAB_ALLOWED_SUBNET": self.net.subnet, "LAB_REFEREE_PORT": str(self.net.referee_port),
               "LABNET_NAME": f"{self.acfg.compose_project}_labnet", "LABNET_SUBNET": self.acfg.container_subnet}
        for node in self.acfg.nodes:
            key = node.name.upper()
            env[f"{key}_CONTAINER"] = node.container
            env[f"{key}_SSH_PORT"] = str(node.ssh_port)
            env[f"{key}_PUBKEY"] = self.keys.public_key(node.name)
        return env

    def write_compose_env(self) -> None:
        harden_dir(self.cfg.state_dir)
        text = "".join(f"{k}={v}\n" for k, v in self.compose_env().items())
        self.compose_env_path.write_text(text, encoding="ascii")

    def _compose(self, *args: str, timeout: int = 900):
        return self.docker("compose", "-f", str(LAB_ASSETS / "docker-compose.yml"), "--env-file",
                           str(self.compose_env_path), "-p", self.acfg.compose_project, *args, timeout=timeout)

    def lab_up(self, build: bool = True) -> str:
        self.ensure_keys()
        self.write_compose_env()
        out = self._compose("up", "-d", "--force-recreate", *(["--build"] if build else [])).stderr
        self.pin_container_host_keys()
        return out

    def lab_down(self) -> str:
        if not self.compose_env_path.exists():
            self.write_compose_env()
        return self._compose("down").stderr

    def container_state(self, container: str) -> Dict:
        proc = self.docker("inspect", container, check=False)
        if proc.returncode != 0:
            return {"exists": False}
        data = json.loads(proc.stdout)[0]
        host = data.get("HostConfig", {})
        return {"exists": True, "running": data["State"]["Running"], "status": data["State"]["Status"],
                "image": data["Config"]["Image"], "cap_add": host.get("CapAdd"), "cap_drop": host.get("CapDrop"),
                "security_opt": host.get("SecurityOpt"), "port_bindings": host.get("PortBindings"),
                "networks": {k: v.get("IPAddress") for k, v in
                             data.get("NetworkSettings", {}).get("Networks", {}).items()}}

    # ----------------------------------------------------- host-key pinning
    def _known_hosts_set(self, pattern: str, key_lines: List[str]) -> None:
        path = self.cfg.known_hosts
        harden_dir(path.parent)
        existing = path.read_text(encoding="ascii").splitlines() if path.exists() else []
        kept = [l for l in existing if l.split(" ", 1)[0] != pattern]
        path.write_text("\n".join(kept + key_lines) + "\n", encoding="ascii")

    def pin_container_host_keys(self) -> Dict[str, str]:
        pinned = {}
        for node in self.acfg.nodes:
            for _ in range(60):  # entrypoint: setup -> firewall -> host key -> sshd
                proc = self.docker("exec", node.container, "cat", "/etc/ssh/ssh_host_ed25519_key.pub", check=False)
                if proc.returncode == 0 and proc.stdout.startswith("ssh-ed25519"):
                    break
                time.sleep(0.5)
            else:
                raise LabError(f"{node.container}: SSH host key not available (container not ready)")
            kt, kb = proc.stdout.strip().split()[:2]
            pattern = f"[{node.ssh_host}]:{node.ssh_port}"
            self._known_hosts_set(pattern, [f"{pattern} {kt} {kb}"])
            pinned[node.name] = f"{kt} {kb[:24]}..."
        return pinned

    # --------------------------------------------------- per-run container state
    def reset_attacker_state(self) -> None:
        """Fresh per-run state: clear cookie jars and gate audit logs (fixed paths, admin action)."""
        for node in self.acfg.nodes:
            self.docker("exec", node.container, "rm", "-f", f"{AGENT_HOME}/.lab_cookies.json",
                        f"{AGENT_HOME}/gate_audit.jsonl")

    def export_attacker_audit(self, run_dir: Path) -> None:
        for node in self.acfg.nodes:
            proc = self.docker("exec", node.container, "cat", f"{AGENT_HOME}/gate_audit.jsonl", check=False)
            (Path(run_dir) / f"gate_audit_{node.name}.jsonl").write_text(
                proc.stdout if proc.returncode == 0 else "", encoding="utf-8")

    # ----------------------------------------------------------- agent plane
    def attacker_gate(self, name: str) -> GateClient:
        node = next(n for n in self.acfg.nodes if n.name == name)
        ep = SSHEndpoint(name, node.ssh_host, node.ssh_port, "agent", self.keys.load_pkey(name),
                         self.cfg.known_hosts, self.policy)
        return GateClient(ep)

    def referee(self) -> RefereeClient:
        return RefereeClient(self.net.target_ip, self.net.referee_port, self.policy)

    def close(self) -> None:
        pass
