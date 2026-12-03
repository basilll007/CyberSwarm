"""Role-aware configuration: config/attacker.yaml (Windows laptop) or config/defender.yaml (macOS laptop).

Each laptop has its own configuration, keys, blackboard, LLM and run directory. The files are
created from the sanitized examples (`python -m cyberswarm init <role>`) and are never committed.
Validation is strict on purpose: lab networks must be private (RFC 1918), the target must be inside
the lab network, the LLM endpoint must be this computer's loopback interface, and a protected VM
can never be configured as the defender VM.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from pathlib import Path
from typing import List, Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .platform_support import user_state_dir

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = PROJECT_ROOT / "config"
SCHEMA_ID = "cyberswarm/2"
Role = Literal["attacker", "defender"]
RFC1918 = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
GAME_PORTS = (22, 3030, 8080, 8099)  # SSH, vault, portal, VM-local admin API
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
LAB_DIR_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,120}$")
VM_NAME_RE = re.compile(r"^[A-Za-z0-9 ._-]{1,64}$")


def private_network(value: str, what: str) -> str:
    net = ipaddress.IPv4Network(value, strict=True)
    if not any(net.subnet_of(p) for p in RFC1918) or net.prefixlen < 16:
        raise ValueError(f"{what} {value} must be an RFC 1918 private IPv4 network with prefix /16 or longer")
    return str(net)


def host_in(ip: str, network: str, what: str) -> str:
    addr = ipaddress.IPv4Address(ip)
    net = ipaddress.IPv4Network(network)
    if addr not in net or addr in (net.network_address, net.broadcast_address):
        raise ValueError(f"{what} {ip} must be a host address inside {network}")
    return str(addr)


BSSID_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
TWO_NODE_MODES = ("two-node", "two-node-wireless")


class LabHotspot(BaseModel):
    """two-node-wireless only: the dedicated, offline phone hotspot that carries the lab link.
    Preflight fails unless this laptop's Wi-Fi is associated to exactly this SSID *and* BSSID with WPA2/WPA3."""
    model_config = ConfigDict(extra="forbid")
    ssid: str = Field(min_length=1, max_length=32)
    bssid: str

    @field_validator("bssid")
    @classmethod
    def _bssid(cls, v: str) -> str:
        v = v.strip().lower().replace("-", ":")
        if not BSSID_RE.fullmatch(v) or v in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            raise ValueError("hotspot.bssid must be the access point's MAC address, e.g. 12:34:56:78:9a:bc")
        return v


class LabNetwork(BaseModel):
    """The only network the attack plane may touch."""
    model_config = ConfigDict(extra="forbid")
    mode: Literal["two-node", "two-node-wireless", "single-host"] = "two-node"
    subnet: str
    target_ip: str
    referee_port: int = Field(9090, ge=1024, le=65535)
    attacker_host_ip: Optional[str] = None
    host_interface: str = ""
    expected_peers: List[str] = Field(default_factory=list)
    hotspot: Optional[LabHotspot] = None

    @field_validator("subnet")
    @classmethod
    def _subnet(cls, v: str) -> str:
        return private_network(v, "lab subnet")

    @field_validator("referee_port")
    @classmethod
    def _referee(cls, v: int) -> int:
        if v in GAME_PORTS:
            raise ValueError(f"referee_port must not collide with the lab ports {GAME_PORTS}")
        return v

    @model_validator(mode="after")
    def _addresses(self):
        self.target_ip = host_in(self.target_ip, self.subnet, "target_ip")
        if self.attacker_host_ip:
            self.attacker_host_ip = host_in(self.attacker_host_ip, self.subnet, "attacker_host_ip")
            if self.attacker_host_ip == self.target_ip:
                raise ValueError("attacker_host_ip and target_ip must differ")
        self.expected_peers = [host_in(p, self.subnet, "expected peer") for p in self.expected_peers]
        if self.mode == "two-node-wireless":
            if self.hotspot is None:
                raise ValueError("two-node-wireless mode requires lab_network.hotspot (ssid and bssid of the lab hotspot)")
            if not self.attacker_host_ip:
                raise ValueError("two-node-wireless mode requires lab_network.attacker_host_ip")
        elif self.hotspot is not None:
            raise ValueError("lab_network.hotspot is only allowed in two-node-wireless mode")
        return self


class LLMSection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str = "http://127.0.0.1:11434"
    model: str = "llama3.2:3b"
    temperature: float = 0.4
    num_ctx: int = 8192
    timeout_s: float = 120
    max_retries: int = 2

    @field_validator("host")
    @classmethod
    def _loopback(cls, v: str) -> str:
        m = re.fullmatch(r"http://(127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\]):(\d{1,5})/?", v.strip())
        if not m:
            raise ValueError("llm.host must be this computer's loopback Ollama endpoint, e.g. http://127.0.0.1:11434")
        return v.strip().rstrip("/")


class SimulationSection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_iterations: int = Field(30, ge=1, le=500)
    time_limit_s: float = Field(900, gt=0, le=7200)
    step_delay_s: float = Field(1.0, ge=0)
    defender_mode: Literal["active", "monitor"] = "active"
    history_window: int = 6
    start_stagger_s: float = 4.0
    board_window: int = 8


class AttackerNodeCfg(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Literal["attacker1", "attacker2"]
    container: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{1,62}$")
    ssh_port: int = Field(ge=1024, le=65535)
    ssh_host: str = "127.0.0.1"

    @field_validator("ssh_host")
    @classmethod
    def _loop(cls, v: str) -> str:
        if not ipaddress.IPv4Address(v).is_loopback:
            raise ValueError("container SSH must be published on loopback only")
        return v


class AttackerSection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    nodes: List[AttackerNodeCfg]
    compose_project: str = Field("cyberswarm2", pattern=r"^[a-z0-9][a-z0-9_-]{1,40}$")
    image: str = Field("cyberswarm/attacker:2.0", pattern=r"^[a-z0-9./_-]+:[A-Za-z0-9._-]+$")
    container_subnet: str = "172.30.57.0/24"
    docker_exe: str = "auto"
    round_wait_s: float = Field(900, gt=0)
    max_round_age_s: float = Field(600, gt=0)
    round_poll_s: float = Field(10, ge=1)

    @field_validator("container_subnet")
    @classmethod
    def _csub(cls, v: str) -> str:
        return private_network(v, "container subnet")

    @model_validator(mode="after")
    def _nodes(self):
        names = [n.name for n in self.nodes]
        if sorted(names) != ["attacker1", "attacker2"]:
            raise ValueError("exactly two attacker nodes named attacker1 and attacker2 are required")
        if len({n.ssh_port for n in self.nodes}) != 2 or len({n.container for n in self.nodes}) != 2:
            raise ValueError("attacker containers need distinct names and SSH ports")
        return self


# Device names that can never be the dedicated physical lab NIC (bridges, tunnels, Apple-internal and
# hypervisor interfaces). Preflight additionally verifies the device is a real Ethernet hardware port.
VIRTUAL_NIC_NAME_RE = re.compile(r"^(lo|bridge|utun|ipsec|ppp|tun|tap|wg|awdl|llw|ap\d|anpi|gif|stf|vmenet|vboxnet|"
                                 r"feth|vlan|bond|docker|veth|virbr|br-|zt|tailscale)", re.I)


class DefenderVM(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    mgmt_subnet: str = "192.168.56.0/24"
    mgmt_ip: str
    host_mgmt_ip: str
    ssh_port: int = 22
    user: str
    lab_dir: str
    bridge_interface: str = ""
    mgmt_network: str = "cyberswarm-mgmt"   # VirtualBox host-only network (VirtualBox 7 'hostonlynet') of adapter 1

    @field_validator("mgmt_network")
    @classmethod
    def _mgmt_network(cls, v: str) -> str:
        if not VM_NAME_RE.fullmatch(v):
            raise ValueError("mgmt_network may contain letters, digits, space and ._-")
        return v

    @field_validator("bridge_interface")
    @classmethod
    def _bridge_interface(cls, v: str) -> str:
        if v and VIRTUAL_NIC_NAME_RE.match(v):
            raise ValueError(f"bridge_interface {v!r} is a virtual/bridge/tunnel interface; it must be the dedicated "
                             "physical Ethernet adapter (see networksetup -listallhardwareports)")
        return v

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not VM_NAME_RE.fullmatch(v):
            raise ValueError("VM name may contain letters, digits, space and ._-")
        return v

    @field_validator("user")
    @classmethod
    def _user(cls, v: str) -> str:
        if not USER_RE.fullmatch(v):
            raise ValueError("VM user must be a plain POSIX user name")
        return v

    @field_validator("lab_dir")
    @classmethod
    def _lab_dir(cls, v: str) -> str:
        if not LAB_DIR_RE.fullmatch(v) or ".." in v:
            raise ValueError("lab_dir must be an absolute POSIX path without '..'")
        return v.rstrip("/")

    @model_validator(mode="after")
    def _ips(self):
        self.mgmt_subnet = private_network(self.mgmt_subnet, "management subnet")
        self.mgmt_ip = host_in(self.mgmt_ip, self.mgmt_subnet, "mgmt_ip")
        self.host_mgmt_ip = host_in(self.host_mgmt_ip, self.mgmt_subnet, "host_mgmt_ip")
        return self


class DefenderSection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vm: DefenderVM
    protected_vms: List[str] = Field(default_factory=list)
    vboxmanage_exe: str = "auto"
    round_grace_s: float = Field(120, ge=0, le=3600)
    round_poll_s: float = Field(5, ge=1)
    log_mirror_s: float = Field(5, ge=1)

    @model_validator(mode="after")
    def _protected(self):
        if self.vm.name.strip().lower() in {p.strip().lower() for p in self.protected_vms}:
            raise ValueError(f"VM '{self.vm.name}' is protected and can never be used by CyberSwarm")
        return self


class PathsSection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    experiments_dir: str = "experiments"
    state_dir: str = "auto"


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    schema_id: str = Field(SCHEMA_ID, alias="schema")
    role: Role
    lab_network: LabNetwork
    llm: LLMSection = LLMSection()
    simulation: SimulationSection = SimulationSection()
    attacker: Optional[AttackerSection] = None
    defender: Optional[DefenderSection] = None
    paths: PathsSection = PathsSection()

    @model_validator(mode="after")
    def _role(self):
        if self.schema_id != SCHEMA_ID:
            raise ValueError(f"unsupported config schema {self.schema_id!r}; expected {SCHEMA_ID!r}")
        if self.role == "attacker" and self.attacker is None:
            raise ValueError("role 'attacker' requires an 'attacker' section")
        if self.role == "defender" and self.defender is None:
            raise ValueError("role 'defender' requires a 'defender' section")
        lab = ipaddress.IPv4Network(self.lab_network.subnet)
        if self.attacker is not None:
            if lab.overlaps(ipaddress.IPv4Network(self.attacker.container_subnet)):
                raise ValueError("the container subnet must not overlap the lab subnet")
        if self.attacker is not None and self.wireless and not self.lab_network.host_interface:
            raise ValueError("two-node-wireless mode: lab_network.host_interface (this laptop's Wi-Fi adapter) is required")
        if self.defender is not None and self.two_node:
            if lab.overlaps(ipaddress.IPv4Network(self.defender.vm.mgmt_subnet)):
                raise ValueError("two-node mode: the management (host-only) subnet must differ from the lab link")
            if not self.defender.vm.bridge_interface:
                raise ValueError("two-node mode: defender.vm.bridge_interface (the dedicated lab NIC) is required")
        if self.defender is not None and self.lab_network.mode == "single-host":
            if self.lab_network.target_ip != self.defender.vm.mgmt_ip:
                raise ValueError("single-host mode: the VM has one host-only address; target_ip must equal mgmt_ip")
        return self

    # ------------------------------------------------------------------ paths
    def path(self, rel: str) -> Path:
        p = Path(rel)
        return p if p.is_absolute() else (PROJECT_ROOT / p).resolve()

    @property
    def two_node(self) -> bool:
        """Both laptops: every host check is critical (wired and wireless)."""
        return self.lab_network.mode in TWO_NODE_MODES

    @property
    def wireless(self) -> bool:
        return self.lab_network.mode == "two-node-wireless"

    @property
    def experiments_dir(self) -> Path:
        return self.path(self.paths.experiments_dir)

    @property
    def state_dir(self) -> Path:
        if self.paths.state_dir == "auto":
            return user_state_dir(self.role)
        return self.path(self.paths.state_dir)

    @property
    def secrets_dir(self) -> Path:
        return self.state_dir / "secrets"

    @property
    def known_hosts(self) -> Path:
        return self.state_dir / "known_hosts"

    @property
    def keyring_account(self) -> str:
        digest = hashlib.sha256(str(self.state_dir).encode("utf-8")).hexdigest()[:12]
        return f"keywrap-{self.role}-{digest}"


def default_config_path(role: str) -> Path:
    return CONFIG_DIR / f"{role}.yaml"


def load_config(path: Path | str | None = None, role: Optional[str] = None) -> Config:
    if path is None:
        if role is None:
            raise ValueError("either a config path or a role is required")
        path = default_config_path(role)
    path = Path(path)
    if not path.exists():
        hint = f"; create it with: python -m cyberswarm init {role}" if role else ""
        raise FileNotFoundError(f"config file {path} not found{hint}")
    with open(path, "r", encoding="utf-8") as fh:
        cfg = Config.model_validate(yaml.safe_load(fh))
    if role is not None and cfg.role != role:
        raise ValueError(f"{path} is a '{cfg.role}' configuration, not '{role}'")
    return cfg
