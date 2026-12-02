"""Authoritative flag verification (the LLM can never declare its own success).

The attacker laptop never learns the flag from the defender side. When the defender laptop opens a
round, the VM's referee publishes only the SHA-256 commitment of that round's synthetic flag. A
submission is verified when

1. it has the flag format,
2. its SHA-256 matches the commitment recorded when the attacker team joined the round, and
3. the VM itself confirms it (referee `submit`, constant-time comparison on the VM).

Wrong guesses fail at step 2 and are never sent to the VM. v1's single-host variant (a fresh hash
re-read from the VM) is still supported through `refresh`.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import time
from dataclasses import asdict, dataclass
from typing import Callable, Optional

FLAG_FORMAT = re.compile(r"^CSW\{[0-9a-f]{24}\}$")


@dataclass
class Verification:
    valid: bool
    reason: str
    submitted_sha256: str
    ts: float
    confirmed_by_vm: bool

    def to_dict(self):
        return asdict(self)


class FlagVerifier:
    def __init__(self, expected_sha256: str, refresh: Optional[Callable[[], str]] = None,
                 confirm: Optional[Callable[[str], bool]] = None):
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256 or ""):
            raise ValueError("expected flag hash must be a SHA-256 hex digest")
        self.expected = expected_sha256
        self.refresh = refresh
        self.confirm = confirm
        self.attempts = 0

    def verify(self, submitted: str) -> Verification:
        self.attempts += 1
        submitted = (submitted or "").strip()
        digest = hashlib.sha256(submitted.encode("utf-8")).hexdigest()
        now = time.time()
        if not FLAG_FORMAT.match(submitted):
            return Verification(False, "wrong format (expected CSW{24 hex chars})", digest, now, False)
        if not hmac.compare_digest(digest, self.expected):
            return Verification(False, "flag does not match the round commitment", digest, now, False)
        if self.refresh is None and self.confirm is None:
            return Verification(False, "no VM confirmation channel configured (fail closed)", digest, now, False)
        try:
            ok = True
            if self.refresh is not None:
                ok = ok and hmac.compare_digest(self.refresh(), digest)
            if self.confirm is not None:
                ok = ok and bool(self.confirm(submitted))
        except Exception:
            ok = False
        if not ok:
            return Verification(False, "hash matched the commitment but the VM did not confirm it", digest, now, False)
        return Verification(True, "flag verified by the defender VM's referee", digest, now, True)
