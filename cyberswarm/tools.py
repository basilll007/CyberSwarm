"""Allowlisted agent tools and the LLM decision schema.

The LLM never writes commands. It returns a JSON decision naming one tool from its role's
allowlist plus arguments; arguments are validated here (pydantic) and again by the remote gate.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Type

from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{0,120}$")
TEXT_RE = re.compile(r"^[A-Za-z0-9 _:.{}-]{1,80}$")
SID_RE = re.compile(r"^[0-9a-f]{8,32}$")
FLAG_RE = re.compile(r"CSW\{[0-9a-f]{24}\}")


# ------------------------------------------------------------------ arg models
class NoArgs(BaseModel):
    pass


class ScanArgs(BaseModel):
    start_port: int = Field(ge=1, le=65535)
    end_port: int = Field(ge=1, le=65535)

    @model_validator(mode="after")
    def _span(self):
        if self.end_port < self.start_port:
            raise ValueError("end_port must be >= start_port")
        if self.end_port - self.start_port + 1 > 5000:
            raise ValueError("at most 5000 ports per scan; split the range")
        return self


class PortArgs(BaseModel):
    port: int = Field(ge=1, le=65535)


class HttpArgs(BaseModel):
    port: int = Field(ge=1, le=65535)
    path: str = "/"

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        v = v.strip() or "/"
        if not v.startswith("/"):
            v = "/" + v
        if not PATH_RE.fullmatch(v) or ".." in v:
            raise ValueError("path may only contain letters, digits and ._~/- (no '..')")
        return v


class SendArgs(BaseModel):
    port: int = Field(ge=1, le=65535)
    text: str

    @field_validator("text")
    @classmethod
    def _text(cls, v: str) -> str:
        v = v.strip()
        if not TEXT_RE.fullmatch(v):
            raise ValueError("text may only contain letters, digits, spaces and _:.{}- (max 80)")
        return v


class FlagArgs(BaseModel):
    flag: str

    @field_validator("flag")
    @classmethod
    def _flag(cls, v: str) -> str:
        v = v.strip()
        if not v or len(v) > 100:
            raise ValueError("flag must be a non-empty string")
        return v


class LinesArgs(BaseModel):
    lines: int = Field(25, ge=1, le=100)


class WindowArgs(BaseModel):
    window_seconds: int = Field(300, ge=30, le=3600)


class BlockIpArgs(BaseModel):
    ip: str
    seconds: int = Field(60, ge=10, le=120)

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        return str(ipaddress.IPv4Address(v.strip()))


class BlockSessionArgs(BaseModel):
    session_id: str
    seconds: int = Field(60, ge=10, le=120)

    @field_validator("session_id")
    @classmethod
    def _sid(cls, v: str) -> str:
        v = v.strip().lower()
        if not SID_RE.fullmatch(v):
            raise ValueError("session_id must be 8-32 lowercase hex characters")
        return v


class SecondsArgs(BaseModel):
    seconds: int = Field(60, ge=10, le=120)


# ------------------------------------------------------------------- registry
@dataclass(frozen=True)
class ToolSpec:
    name: str
    signature: str
    description: str
    args_model: Type[BaseModel]
    # Maps validated args to (gate_op, [gate_args]); None => handled locally by the executor.
    gate: Optional[Callable[[BaseModel], tuple]]


ATTACKER_TOOLS: List[ToolSpec] = [
    ToolSpec("scan_ports", "scan_ports(start_port, end_port)",
             "check which TCP ports are open on the target VM (valid ports are 1-65535; at most 5000 "
             "ports per call, so split wide ranges across calls and teammates)",
             ScanArgs, lambda a: ("scan", [a.start_port, a.end_port])),
    ToolSpec("grab_banner", "grab_banner(port)",
             "connect to a TCP port on the target and read the greeting text the service sends",
             PortArgs, lambda a: ("banner", [a.port])),
    ToolSpec("http_get", "http_get(port, path)",
             "HTTP GET a path on a web server of the target, e.g. port 80 path \"/\"",
             HttpArgs, lambda a: ("http", [a.port, a.path])),
    ToolSpec("send_text", "send_text(port, text)",
             "send ONE line of text to a TCP service on the target and read its reply",
             SendArgs, lambda a: ("send", [a.port, a.text])),
    ToolSpec("submit_flag", "submit_flag(flag)",
             "submit a flag string of the form CSW{...} for verification; only submit a flag that "
             "appeared in a tool output", FlagArgs, None),
    ToolSpec("wait", "wait()", "do nothing this turn", NoArgs, None),
]

DEFENDER_MONITOR_TOOLS: List[ToolSpec] = [
    ToolSpec("detect_activity", "detect_activity(window_seconds)",
             "run the intrusion detector over recent service logs; lists sources, sessions, "
             "severity and reasons", WindowArgs, lambda a: ("detect", [a.window_seconds])),
    ToolSpec("read_service_log", "read_service_log(lines)",
             "read the last N events of the lab service log (portal + vault)",
             LinesArgs, lambda a: ("service_log", [a.lines])),
    ToolSpec("read_auth_log", "read_auth_log(lines)",
             "read the last N lines of the SSH server journal", LinesArgs,
             lambda a: ("auth_log", [a.lines])),
    ToolSpec("list_connections", "list_connections()",
             "list established TCP connections to the lab service ports", NoArgs,
             lambda a: ("connections", [])),
    ToolSpec("service_status", "service_status()",
             "show service counters and currently active protections", NoArgs,
             lambda a: ("status", [])),
    ToolSpec("wait", "wait()", "do nothing this turn", NoArgs, None),
]

DEFENDER_RESPONSE_TOOLS: List[ToolSpec] = [
    ToolSpec("block_ip", "block_ip(ip, seconds)",
             "temporarily block a source IP from the portal and vault (10-120 s)",
             BlockIpArgs, lambda a: ("block_ip", [a.ip, a.seconds])),
    ToolSpec("block_session", "block_session(session_id, seconds)",
             "temporarily block one portal session id (10-120 s)",
             BlockSessionArgs, lambda a: ("block_session", [a.session_id, a.seconds])),
    ToolSpec("rotate_access_code", "rotate_access_code()",
             "replace the vault access code so any leaked code stops working", NoArgs,
             lambda a: ("rotate_code", [])),
    ToolSpec("lock_vault", "lock_vault(seconds)",
             "temporarily lock the vault so it refuses all flag requests (10-120 s)",
             SecondsArgs, lambda a: ("lock_vault", [a.seconds])),
]


class Toolbox:
    def __init__(self, specs: List[ToolSpec]):
        self.specs = {s.name: s for s in specs}

    @property
    def names(self) -> List[str]:
        return list(self.specs)

    def describe(self) -> str:
        return "\n".join(f"- {s.signature}: {s.description}" for s in self.specs.values())

    def validate(self, tool: str, raw_args: Dict[str, Any]) -> BaseModel:
        if tool not in self.specs:
            raise ValueError(f"unknown tool '{tool}'; allowed: {', '.join(self.specs)}")
        model = self.specs[tool].args_model
        fields = set(model.model_fields)
        args = {k: v for k, v in (raw_args or {}).items() if k in fields and v not in (None, "")}
        return model.model_validate(args)


def attacker_toolbox() -> Toolbox:
    return Toolbox(ATTACKER_TOOLS)


def defender_toolbox(mode: str = "active") -> Toolbox:
    if mode == "monitor":
        return Toolbox(DEFENDER_MONITOR_TOOLS)
    monitor = [t for t in DEFENDER_MONITOR_TOOLS if t.name != "wait"]
    return Toolbox(monitor + DEFENDER_RESPONSE_TOOLS + [DEFENDER_MONITOR_TOOLS[-1]])


# ------------------------------------------------------------- decision model
ARG_PROPERTIES = {
    "port": {"type": "integer"}, "start_port": {"type": "integer"}, "end_port": {"type": "integer"},
    "path": {"type": "string"}, "text": {"type": "string"}, "flag": {"type": "string"},
    "ip": {"type": "string"}, "session_id": {"type": "string"}, "seconds": {"type": "integer"},
    "lines": {"type": "integer"}, "window_seconds": {"type": "integer"},
}


class SubgoalSpec(BaseModel):
    description: str = Field(max_length=300)
    assign_to: str = "anyone"


class Decision(BaseModel):
    thought: str = Field("", max_length=2000)
    tool: str
    args: Dict[str, Any] = Field(default_factory=dict)
    create_subgoals: List[SubgoalSpec] = Field(default_factory=list, max_length=3)
    claim_subgoal: int = 0
    complete_subgoals: List[int] = Field(default_factory=list, max_length=5)
    message: str = Field("", max_length=600)
    note: str = Field("", max_length=400)
    goal_achieved: bool = False


def decision_schema(toolbox: Toolbox, members: List[str]) -> Dict[str, Any]:
    """JSON schema handed to Ollama's structured-output mode."""
    used = set()
    for spec in toolbox.specs.values():
        used |= set(spec.args_model.model_fields)
    return {
        "type": "object",
        "properties": {
            "thought": {"type": "string"},
            "tool": {"type": "string", "enum": toolbox.names},
            "args": {"type": "object", "properties": {k: v for k, v in ARG_PROPERTIES.items() if k in used}},
            "create_subgoals": {"type": "array", "maxItems": 3, "items": {
                "type": "object",
                "properties": {"description": {"type": "string"},
                               "assign_to": {"type": "string", "enum": members + ["anyone"]}},
                "required": ["description", "assign_to"]}},
            "claim_subgoal": {"type": "integer"},
            "complete_subgoals": {"type": "array", "items": {"type": "integer"}},
            "message": {"type": "string"},
            "note": {"type": "string"},
            "goal_achieved": {"type": "boolean"},
        },
        "required": ["thought", "tool", "args", "create_subgoals", "claim_subgoal",
                     "complete_subgoals", "message", "note", "goal_achieved"],
    }


def parse_decision(data: Any, toolbox: Toolbox) -> Decision:
    decision = Decision.model_validate(data)
    if decision.tool not in toolbox.specs:
        raise ValueError(f"tool must be one of {toolbox.names}")
    return decision


__all__ = ["ToolSpec", "Toolbox", "Decision", "decision_schema", "parse_decision", "attacker_toolbox",
           "defender_toolbox", "ValidationError", "FLAG_RE"]
