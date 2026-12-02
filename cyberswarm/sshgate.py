"""Paramiko transport to the SSH forced-command gates (agent plane) and the VM admin plane.

* Host keys are pinned (project known_hosts + RejectPolicy); unknown hosts are refused.
* Keys come from the DPAPI keystore; no passwords, no agent forwarding, no key discovery.
* Gate requests are built from an operation name plus shell-quoted arguments; the remote gate
  re-validates everything, so even a client bug cannot produce arbitrary shell execution.
"""
from __future__ import annotations

import re
import shlex
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

import paramiko

from .netpolicy import NetPolicy

OP_RE = re.compile(r"^[a-z_]{2,32}$")


@dataclass
class GateResult:
    exit_code: int
    output: str
    elapsed_s: float
    request: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


class SSHEndpoint:
    """A pinned-host-key Paramiko connection with automatic reconnect."""

    def __init__(self, label: str, host: str, port: int, user: str, pkey: paramiko.PKey,
                 known_hosts: Path, policy: NetPolicy, connect_timeout: float = 10.0):
        self.label, self.host, self.port, self.user = label, policy.check_host(host), port, user
        self._pkey, self._known_hosts, self._timeout = pkey, Path(known_hosts), connect_timeout
        self._client: Optional[paramiko.SSHClient] = None
        self._lock = threading.Lock()

    def _connect(self) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        if self._known_hosts.exists():
            client.load_host_keys(str(self._known_hosts))
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        client.connect(self.host, port=self.port, username=self.user, pkey=self._pkey,
                       look_for_keys=False, allow_agent=False, timeout=self._timeout,
                       banner_timeout=self._timeout, auth_timeout=self._timeout)
        return client

    def exec(self, command: str, timeout: float = 60.0) -> GateResult:
        """Run one gate request. Reconnects at most once, and only while (re)connecting or opening the
        channel: once the request may have started on the server it is never sent again, so a
        non-idempotent operation (lab reset, code rotation, block) cannot run twice."""
        t0 = time.time()
        with self._lock:
            for attempt in (1, 2):
                try:
                    if self._client is None or not self._client.get_transport() \
                            or not self._client.get_transport().is_active():
                        self._client = self._connect()
                    chan = self._client.get_transport().open_session(timeout=timeout)
                    break
                except (paramiko.SSHException, OSError, EOFError):
                    self.close_unlocked()
                    if attempt == 2:
                        raise
            try:
                chan.settimeout(timeout)
                chan.exec_command(command)
                out = chan.makefile("rb").read().decode("utf-8", "replace")
                err = chan.makefile_stderr("rb").read().decode("utf-8", "replace")
                code = chan.recv_exit_status()
            except (paramiko.SSHException, OSError, EOFError):
                self.close_unlocked()
                raise
            finally:
                chan.close()
            text = out if not err else (out + ("\n" if out else "") + err)
            return GateResult(code, text.strip(), round(time.time() - t0, 3), command)

    def sftp(self) -> paramiko.SFTPClient:
        with self._lock:
            if self._client is None:
                self._client = self._connect()
            return self._client.open_sftp()

    def close_unlocked(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None

    def close(self) -> None:
        with self._lock:
            self.close_unlocked()


class GateClient:
    """Agent-plane client: only gate operations can be expressed."""

    def __init__(self, endpoint: SSHEndpoint):
        self.endpoint = endpoint

    @staticmethod
    def build_request(op: str, args: Iterable[object] = ()) -> str:
        if not OP_RE.fullmatch(op):
            raise ValueError(f"invalid gate operation name: {op!r}")
        parts = [op] + [shlex.quote(str(a)) for a in args]
        return " ".join(parts)

    def call(self, op: str, *args: object, timeout: float = 60.0) -> GateResult:
        return self.endpoint.exec(self.build_request(op, args), timeout=timeout)

    def close(self) -> None:
        self.endpoint.close()
