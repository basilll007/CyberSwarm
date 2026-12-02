"""Client for the lab referee that runs on the defender VM (attacker *orchestrator* only).

The referee is the only cross-laptop control channel. It is deliberately minimal:

    GET  /v1/round   -> {"protocol", "lab", "round_id", "status", "flag_sha256", "age_s", "deadline_in_s", "vm_time"}
    POST /v1/submit  {"round_id", "flag"} -> {"protocol", "round_id", "valid", "status", "reason"}

* status is one of: open | captured | closed | expired | idle
* only the SHA-256 *commitment* of the round's flag is published, never the flag
* the attacker containers are firewalled from the referee port, so no LLM tool can reach it
* the orchestrator only submits a flag after it already matched the commitment locally
"""
from __future__ import annotations

import http.client
import json
import re
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, Optional

from .netpolicy import NetPolicy

PROTOCOL = "cyberswarm-referee/2"
LAB_ID = "CyberSwarm synthetic training lab"
ROUND_STATUSES = ("open", "captured", "closed", "expired", "idle")
MAX_RESPONSE = 16 * 1024


class RefereeError(RuntimeError):
    pass


@dataclass
class RoundInfo:
    round_id: str
    status: str
    flag_sha256: str
    age_s: float
    deadline_in_s: float
    vm_time: float
    local_time: float

    @property
    def clock_offset_s(self) -> float:
        """local clock minus VM clock (approximate; used to align the two laptops' logs)."""
        return round(self.local_time - self.vm_time, 3)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["clock_offset_s"] = self.clock_offset_s
        return d


class RefereeClient:
    def __init__(self, host: str, port: int, policy: NetPolicy, timeout: float = 5.0):
        self.host, self.port, self.timeout = policy.check_host(host), int(port), timeout

    def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            body = json.dumps(payload).encode("utf-8") if payload is not None else None
            headers = {"Content-Type": "application/json", "User-Agent": "cyberswarm-orchestrator/2"}
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_RESPONSE + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise RefereeError(f"referee {self.host}:{self.port} unreachable ({exc.__class__.__name__})") from exc
        finally:
            conn.close()
        if len(raw) > MAX_RESPONSE:
            raise RefereeError("referee response too large")
        try:
            data = json.loads(raw or b"{}")
        except ValueError as exc:
            raise RefereeError("referee returned invalid JSON") from exc
        if not isinstance(data, dict) or data.get("protocol") != PROTOCOL:
            raise RefereeError(f"not a CyberSwarm referee (protocol {data.get('protocol') if isinstance(data, dict) else '?'})")
        if resp.status not in (200, 409, 429):
            raise RefereeError(f"referee error {resp.status}: {data.get('error')}")
        return data

    def round(self) -> RoundInfo:
        t0 = time.time()
        d = self._request("GET", "/v1/round")
        t1 = time.time()
        status = d.get("status")
        if status not in ROUND_STATUSES:
            raise RefereeError(f"unknown round status {status!r}")
        sha = d.get("flag_sha256") or ""
        if status != "idle" and not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise RefereeError("referee did not publish a valid flag commitment")
        if d.get("lab") != LAB_ID:
            raise RefereeError("referee does not identify the CyberSwarm synthetic lab")
        return RoundInfo(str(d.get("round_id") or ""), status, sha, float(d.get("age_s") or 0),
                         float(d.get("deadline_in_s") or 0), float(d.get("vm_time") or 0), round((t0 + t1) / 2, 3))

    def submit(self, round_id: str, flag: str) -> Dict[str, Any]:
        return self._request("POST", "/v1/submit", {"round_id": round_id, "flag": flag})

    def wait_for_open_round(self, max_wait_s: float, max_age_s: float, poll_s: float,
                            log: Callable[[Dict[str, Any]], None] = lambda r: None,
                            sleep: Callable[[float], None] = time.sleep) -> Optional[RoundInfo]:
        """Poll until the defender laptop opens a fresh round. Returns None on timeout."""
        deadline = time.time() + max_wait_s
        while True:
            try:
                info = self.round()
                log({"ts": time.time(), "kind": "round_poll", **info.to_dict()})
                if info.status == "open" and info.age_s <= max_age_s and info.deadline_in_s > 0:
                    return info
            except RefereeError as exc:
                log({"ts": time.time(), "kind": "round_poll_error", "error": str(exc)})
            if time.time() + poll_s > deadline:
                return None
            sleep(poll_s)
