"""Defender laptop lab plane: keys, the VM admin channel, deployment, round control, VirtualBox queries.

* Admin-plane commands are fixed strings with validated arguments; they are issued by the
  orchestrator and never derived from LLM output.
* VirtualBox is only ever *queried* (`showvminfo`); CyberSwarm never changes VM settings, and it
  refuses to touch any VM listed in `protected_vms`.
* `vm_setup.sh` is uploaded for the operator's convenience but never executed by CyberSwarm.
"""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

from .config import PROJECT_ROOT, Config
from .keystore import ROLE_KEYS, Keystore, keystore_for
from .netpolicy import NetPolicy
from .platform_support import find_vboxmanage, harden_dir, run
from .sshgate import GateClient, GateResult, SSHEndpoint

LAB_ASSETS = PROJECT_ROOT / "lab" / "defender"
VM_FILES = ("service.py", "gate.py", "labctl.py", "vm_setup.sh")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
CLOSE_REASONS = ("deadline", "defender_finished", "operator", "aborted")
AGENT_KEY_COMMENT = "cyberswarm-defender-agent"


class LabError(RuntimeError):
    pass


class DefenderLab:
    def __init__(self, cfg: Config, keystore: Optional[Keystore] = None):
        if cfg.role != "defender" or cfg.defender is None:
            raise ValueError("DefenderLab needs a defender configuration")
        self.cfg, self.dcfg, self.vm, self.net = cfg, cfg.defender, cfg.defender.vm, cfg.lab_network
        self.policy = NetPolicy(self.vm.mgmt_subnet)
        self.keys = keystore or keystore_for(cfg)
        self._admin: Optional[SSHEndpoint] = None

    # ================================================================= keys
    def ensure_keys(self) -> Dict[str, str]:
        harden_dir(self.cfg.state_dir)
        pubs = {name: self.keys.generate(name) for name in ROLE_KEYS["defender"]}
        line = (f'from="{self.vm.host_mgmt_ip}",no-agent-forwarding,no-port-forwarding,'
                f'no-X11-forwarding {pubs["vm_admin"]}')
        (self.cfg.secrets_dir / "vm_admin.authorized_line").write_text(line + "\n", encoding="ascii")
        return pubs

    # ======================================================== VirtualBox (read-only)
    def _guard_vm_name(self, name: str) -> None:
        if name.strip().lower() in {p.strip().lower() for p in self.dcfg.protected_vms}:
            raise LabError(f"refusing to touch protected VM {name!r}")

    def vm_info(self) -> Dict[str, str]:
        """`VBoxManage showvminfo --machinereadable` for the configured VM only (read-only)."""
        self._guard_vm_name(self.vm.name)
        out = run([find_vboxmanage(self.dcfg.vboxmanage_exe), "showvminfo", self.vm.name, "--machinereadable"],
                  timeout=60)
        if out.returncode != 0:
            raise LabError(f"VBoxManage showvminfo failed: {out.stderr.strip()[-300:]}")
        return parse_machinereadable(out.stdout)

    def hostonly_networks(self) -> Dict[str, Dict[str, str]]:
        """`VBoxManage list hostonlynets` (read-only): VirtualBox 7 host-only networks by name."""
        out = run([find_vboxmanage(self.dcfg.vboxmanage_exe), "list", "hostonlynets"], timeout=60)
        if out.returncode != 0:
            raise LabError(f"VBoxManage list hostonlynets failed: {out.stderr.strip()[-300:]}")
        return parse_hostonlynets(out.stdout)

    # ===================================================== host-key pinning
    def _known_hosts_set(self, pattern: str, key_lines: List[str]) -> None:
        path = self.cfg.known_hosts
        harden_dir(path.parent)
        existing = path.read_text(encoding="ascii").splitlines() if path.exists() else []
        kept = [l for l in existing if l.split(" ", 1)[0] != pattern]
        path.write_text("\n".join(kept + key_lines) + "\n", encoding="ascii")

    def pin_vm_host_key(self) -> List[str]:
        """Copy the VM's host keys from the operator's ~/.ssh/known_hosts (verified on first manual
        login). Hashed known_hosts files are supported through `ssh-keygen -F`."""
        user_kh = Path.home() / ".ssh" / "known_hosts"
        if not user_kh.exists():
            raise LabError("~/.ssh/known_hosts not found; log in to the VM once with ssh to verify its host key")
        host = self.vm.mgmt_ip if self.vm.ssh_port == 22 else f"[{self.vm.mgmt_ip}]:{self.vm.ssh_port}"
        keys = []
        for line in user_kh.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 3 and host in parts[0].split(","):
                keys.append(f"{host} {parts[1]} {parts[2]}")
        if not keys:
            try:
                out = subprocess.run(["ssh-keygen", "-F", host, "-f", str(user_kh)], capture_output=True,
                                     text=True, timeout=20)
                for line in out.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and not line.startswith("#"):
                        keys.append(f"{host} {parts[1]} {parts[2]}")
            except (OSError, subprocess.SubprocessError):
                pass
        if not keys:
            raise LabError(f"no known_hosts entry for {host}; log in once with ssh to verify the VM host key")
        self._known_hosts_set(host, keys)
        return [k.split()[1] for k in keys]

    # ===================================================== VM admin plane
    def vm_admin(self) -> SSHEndpoint:
        if self._admin is None:
            self._admin = SSHEndpoint("vm-admin", self.vm.mgmt_ip, self.vm.ssh_port, self.vm.user,
                                      self.keys.load_pkey("vm_admin"), self.cfg.known_hosts, self.policy)
        return self._admin

    def _labctl(self, *args: str, timeout: float = 120) -> GateResult:
        cmd = " ".join(["python3", f"{self.vm.lab_dir}/labctl.py", *args])
        return self.vm_admin().exec(cmd, timeout=timeout)

    def _labctl_json(self, *args: str, timeout: float = 120) -> Dict:
        res = self._labctl(*args, timeout=timeout)
        if not res.ok:
            raise LabError(f"labctl {args[0]} failed ({res.exit_code}): {res.output[-500:]}")
        return json.loads(res.output.strip().splitlines()[-1])

    def vm_facts(self) -> Dict[str, str]:
        res = self.vm_admin().exec("uname -srm; . /etc/os-release && echo $PRETTY_NAME; command -v python3; "
                                   "python3 --version; id -un; ip -4 -brief addr; ip -4 route", timeout=30)
        return {"ok": res.ok, "output": res.output}

    def deploy_vm(self) -> Dict[str, str]:
        ep = self.vm_admin()
        sftp = ep.sftp()
        try:
            try:
                sftp.mkdir(self.vm.lab_dir, mode=0o700)
            except OSError:
                pass
            for name in VM_FILES:
                data = (LAB_ASSETS / name).read_bytes().replace(b"\r\n", b"\n")
                with sftp.open(f"{self.vm.lab_dir}/{name}", "wb") as fh:
                    fh.write(data)
                sftp.chmod(f"{self.vm.lab_dir}/{name}", 0o700)
            sftp.chmod(self.vm.lab_dir, 0o700)
            self._install_agent_key(sftp)
        finally:
            sftp.close()
        py = ep.exec("command -v python3", timeout=20).output.strip()
        return {"deployed": ", ".join(VM_FILES), "python3": py, "lab_dir": self.vm.lab_dir}

    def _install_agent_key(self, sftp) -> None:
        home = sftp.normalize(".")
        path = f"{home}/.ssh/authorized_keys"
        with sftp.open(path, "r") as fh:
            lines = fh.read().decode("utf-8", "replace").splitlines()
        kept = [l for l in lines if not l.rstrip().endswith(" " + AGENT_KEY_COMMENT)]
        agent_line = (f'restrict,from="{self.vm.host_mgmt_ip}",'
                      f'command="/usr/bin/python3 {self.vm.lab_dir}/gate.py" '
                      f'{self.keys.public_key("defender_agent")}')
        tmp = path + ".cyberswarm.tmp"
        with sftp.open(tmp, "w") as fh:
            fh.write(("\n".join(kept + [agent_line]) + "\n").encode("utf-8"))
        sftp.chmod(tmp, 0o600)
        sftp.posix_rename(tmp, path)

    # ------------------------------------------------------------ round control
    def vm_reset(self, round_id: str, round_seconds: int) -> Dict:
        if not RUN_ID_RE.fullmatch(round_id):
            raise LabError("invalid round id")
        return self._labctl_json("reset", round_id, str(int(round_seconds)), str(int(self.net.referee_port)))

    def vm_round(self) -> Dict:
        return self._labctl_json("round", timeout=30)

    def vm_close_round(self, reason: str) -> Dict:
        if reason not in CLOSE_REASONS:
            raise LabError("invalid close reason")
        return self._labctl_json("close_round", reason, timeout=30)

    def vm_status(self) -> Dict:
        return self._labctl_json("status")

    def vm_stop_service(self) -> Dict:
        return self._labctl_json("stop")

    def vm_flag_hash(self) -> str:
        return self._labctl_json("flag_hash")["flag_sha256"]

    def vm_isolation_probe(self) -> Dict:
        extra = [f"{self.vm.host_mgmt_ip}:11434"]
        if self.net.attacker_host_ip:
            extra.append(f"{self.net.attacker_host_ip}:11434")
        for t in extra:
            ipaddress.IPv4Address(t.split(":")[0])
        return self._labctl_json("isolation_probe", *extra, timeout=180)

    def vm_net_facts(self) -> Dict:
        return self._labctl_json("net_facts", timeout=60)

    def vm_audit(self) -> Dict:
        return self._labctl_json("audit")

    def vm_export_log(self) -> str:
        return self._labctl("export_log", timeout=120).output

    def vm_export_gate_audit(self) -> str:
        return self._labctl("export_gate_audit", timeout=120).output

    # ======================================================== agent plane
    def defender_gate(self) -> GateClient:
        ep = SSHEndpoint("defender", self.vm.mgmt_ip, self.vm.ssh_port, self.vm.user,
                         self.keys.load_pkey("defender_agent"), self.cfg.known_hosts, self.policy)
        return GateClient(ep)

    def close(self) -> None:
        if self._admin is not None:
            self._admin.close()
            self._admin = None


def parse_machinereadable(text: str) -> Dict[str, str]:
    out = {}
    for line in (text or "").splitlines():
        key, sep, val = line.partition("=")
        if sep:
            out[key.strip('"')] = val.strip().strip('"')
    return out


def parse_hostonlynets(text: str) -> Dict[str, Dict[str, str]]:
    """`VBoxManage list hostonlynets` -> {name: {"NetworkMask": ..., "LowerIP": ..., "UpperIP": ..., "State": ...}}."""
    nets: Dict[str, Dict[str, str]] = {}
    cur: Optional[Dict[str, str]] = None
    for line in (text or "").splitlines():
        key, sep, val = line.partition(":")
        if not sep:
            continue
        key, val = key.strip(), val.strip()
        if key == "Name":
            cur = nets.setdefault(val, {})
        elif cur is not None:
            cur[key] = val
    return nets


def mgmt_network_problems(nets: Optional[Dict[str, Dict[str, str]]], name: str, mgmt_subnet: str,
                          mgmt_ip: str, host_mgmt_ip: str) -> List[str]:
    """Fail closed: the host-only network must be the configured one, enabled, and exactly the configured
    management subnet (mask and address range); the VM's and the Mac's management addresses lie inside it,
    and no other host-only network overlaps it."""
    if nets is None:
        return ["host-only networks could not be listed"]
    net = nets.get(name)
    if net is None:
        return [f"host-only network '{name}' does not exist"]
    problems = []
    if net.get("State", "").lower() != "enabled":
        problems.append(f"host-only network '{name}' is not enabled")
    want = ipaddress.IPv4Network(mgmt_subnet)
    try:
        lower, upper = ipaddress.IPv4Address(net.get("LowerIP", "")), ipaddress.IPv4Address(net.get("UpperIP", ""))
        actual = ipaddress.IPv4Network(f"{lower}/{net.get('NetworkMask', '')}", strict=False)
    except ValueError:
        return problems + [f"host-only network '{name}' has no valid mask/address range"]
    if actual != want:
        problems.append(f"host-only network '{name}' is {actual}, expected the management subnet {want}")
    if lower not in want or upper not in want:
        problems.append(f"host-only network '{name}' range {lower}-{upper} is outside {want}")
    for label, ip in (("mgmt_ip", mgmt_ip), ("host_mgmt_ip", host_mgmt_ip)):
        if ipaddress.IPv4Address(ip) not in actual:
            problems.append(f"{label} {ip} is not on host-only network '{name}' ({actual})")
    for other, o in nets.items():
        if other == name:
            continue
        try:
            onet = ipaddress.IPv4Network(f"{o.get('LowerIP', '')}/{o.get('NetworkMask', '')}", strict=False)
        except ValueError:
            continue
        if onet.overlaps(want):
            problems.append(f"another host-only network '{other}' ({onet}) overlaps the management subnet")
    return problems


def vm_nic_policy(info: Dict[str, str], mode: str, bridge_interface: str, wifi_devices: List[str],
                  mgmt_network: str = "", mgmt_problems: Optional[List[str]] = None):
    """Return (ok, summary, nics). Allowed: none/hostonly/intnet; in two-node mode also a
    bridged adapter, but only onto the configured dedicated lab NIC (never Wi-Fi); in two-node-wireless mode
    only onto the configured Wi-Fi device (pinned to the lab hotspot by the host checks). NAT is never allowed.
    A VirtualBox 7 host-only *network* adapter ("hostonlynetwork", or its modifyvm spelling "hostonlynet")
    is allowed only on the configured
    management network, only when `mgmt_problems` (see mgmt_network_problems) is an empty list, only
    once, and only with its cable connected."""
    allowed = {"none", "hostonly", "intnet", "null"}
    nics = {k: v for k, v in info.items() if re.fullmatch(r"nic\d+", k)}
    problems = []
    for key, kind in nics.items():
        idx = key[3:]
        if kind in allowed:
            continue
        # VirtualBox 7 on macOS reports a host-only *network* (vmnet) adapter as "hostonlynetwork".
        if kind in ("hostonlynetwork", "hostonlynet"):
            net = info.get(f"hostonly-network{idx}", "")
            if not mgmt_network or net != mgmt_network:
                problems.append(f"{key} on host-only network '{net}' (only '{mgmt_network}' is allowed)")
            elif mgmt_problems is None:
                problems.append(f"{key}: host-only network '{net}' was not verified")
            elif mgmt_problems:
                problems.extend(f"{key}: {p}" for p in mgmt_problems)
            elif info.get(f"cableconnected{idx}") != "on":
                problems.append(f"{key}: management cable is not connected")
            continue
        if kind == "bridged" and mode in ("two-node", "two-node-wireless"):
            adapter = info.get(f"bridgeadapter{idx}", "")
            dev = adapter.split(":", 1)[0].strip()
            if not bridge_interface or dev != bridge_interface:
                problems.append(f"{key} bridged to '{adapter}' (only '{bridge_interface}' is allowed)")
            elif mode == "two-node" and dev in wifi_devices:
                problems.append(f"{key} bridged to the Wi-Fi device {dev}")
            elif mode == "two-node-wireless" and dev not in wifi_devices:
                problems.append(f"{key} bridged to '{dev}', which is not the lab Wi-Fi device")
            continue
        problems.append(f"{key}={kind} is not allowed")
    active = {k: v for k, v in nics.items() if v not in ("none", "null")}
    mgmt = [k for k, v in active.items() if v in ("hostonlynetwork", "hostonlynet")]
    if len(mgmt) > 1:
        problems.append(f"more than one host-only network adapter: {mgmt}")
    if mode in ("two-node", "two-node-wireless") and len([v for v in active.values() if v == "bridged"]) > 1:
        problems.append("more than one bridged adapter")
    ok = bool(active) and not problems
    summary = "VM NICs: " + ", ".join(f"{k}={v}" + (f"({info.get('bridgeadapter' + k[3:], '')})" if v == "bridged" else "")
                                      for k, v in active.items())
    if problems:
        summary += "; NOT ISOLATED: " + "; ".join(problems)
    return ok, summary, nics
