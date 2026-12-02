"""Small cross-platform helpers (Windows attacker laptop, macOS defender laptop, Linux CI).

Everything that differs between operating systems lives here or in `hostchecks.py`:
tool discovery (docker, VBoxManage), the per-user state directory, permission hardening and
subprocess invocation. Nothing in this module changes system configuration.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Sequence

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")

DOCKER_CANDIDATES = {
    "win32": [r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"],
    "darwin": ["/usr/local/bin/docker", "/Applications/Docker.app/Contents/Resources/bin/docker"],
    "linux": ["/usr/bin/docker"],
}
VBOXMANAGE_CANDIDATES = {
    "win32": [r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe", r"C:\Program Files\VBoxManage.exe"],
    "darwin": ["/usr/local/bin/VBoxManage", "/Applications/VirtualBox.app/Contents/MacOS/VBoxManage"],
    "linux": ["/usr/bin/VBoxManage"],
}


class ToolNotFound(RuntimeError):
    pass


def _platform_key() -> str:
    return "win32" if IS_WINDOWS else "darwin" if IS_MACOS else "linux"


def _find(configured: str, exe: str, candidates: dict) -> str:
    if configured and configured != "auto":
        if not Path(configured).exists():
            raise ToolNotFound(f"configured {exe} not found: {configured}")
        return configured
    found = shutil.which(exe)
    if found:
        return found
    for c in candidates.get(_platform_key(), []):
        if Path(c).exists():
            return c
    raise ToolNotFound(f"{exe} not found on PATH or in the default install locations; set it in the config")


def find_docker(configured: str = "auto") -> str:
    return _find(configured, "docker", DOCKER_CANDIDATES)


def find_vboxmanage(configured: str = "auto") -> str:
    return _find(configured, "VBoxManage", VBOXMANAGE_CANDIDATES)


def user_state_dir(role: str) -> Path:
    """Per-user, per-role directory for keys and pinned host keys (always outside the repository)."""
    if IS_WINDOWS:
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "CyberSwarm" / role
    if IS_MACOS:
        return Path.home() / "Library" / "Application Support" / "CyberSwarm" / role
    base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return base / "cyberswarm" / role


def harden_dir(path: Path) -> None:
    """Owner-only access. Windows: explicit ACL for the user's SID (a bare account name can be
    ambiguous when the computer and the user share a name). POSIX: chmod 700."""
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    if IS_WINDOWS:
        who = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True)
        sid = who.stdout.strip().split(",")[-1].strip('"') if who.returncode == 0 else ""
        if re.fullmatch(r"S-1-5-21-[0-9-]+", sid):
            subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"],
                           capture_output=True, check=False)
    else:
        os.chmod(path, stat.S_IRWXU)


def harden_file(path: Path) -> None:
    if not IS_WINDOWS:  # on Windows the file inherits the owner-only ACL of its directory
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def run(argv: Sequence[str], timeout: float = 60, input: Optional[str] = None,
        env: Optional[dict] = None) -> subprocess.CompletedProcess:
    return subprocess.run(list(argv), input=input, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace", env=env)


def powershell(script: str, timeout: float = 60) -> subprocess.CompletedProcess:
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout=timeout)


def lines(text: str) -> List[str]:
    return [l.strip() for l in (text or "").splitlines() if l.strip()]
