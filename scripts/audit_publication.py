"""Pre-publication audit: scan every file that git would publish for secrets and sensitive data.

    uv run python scripts/audit_publication.py [--root .] [--report audit.md]

Blocking findings (exit code 1): private keys, real SSH public keys, API tokens, generated flags or
access codes, credential files, logs/databases, VM images, local configs, personal terms.
Review findings (exit code 0): unexpected IP addresses, e-mail addresses, home-directory paths.

Personal terms (names, user names, machine names, local paths) are read from a git-ignored file
`.publication-denylist` (one term per line) so that the terms themselves are never published.
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

BLOCK_PATTERNS = {
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|PuTTY-User-Key-File-[0-9]"),
    "real SSH public key": re.compile(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{20,}|"
                                      r"ssh-rsa AAAAB3NzaC1yc2E[A-Za-z0-9+/]{20,}|ecdsa-sha2-nistp\d+ AAAA[A-Za-z0-9+/]{40,}"),
    "API token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|\bAKIA[0-9A-Z]{16}\b|"
                            r"\bxox[bpas]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9]{32,}"),
    "generated flag": re.compile(r"CSW\{[0-9a-f]{24}\}"),
    "vault access code": re.compile(r"\bAC-[0-9A-F]{8}\b"),
    "password assignment": re.compile(r"(?i)\b(password|passwd|secret_key|api_key)\s*[:=]\s*['\"][^'\"\s]{4,}['\"]"),
}
# Synthetic constants used by the unit tests (documented in tests/conftest.py).
ALLOWED_VALUES = {"CSW{0123456789abcdef01234567}", "CSW{ffffffffffffffffffffffff}", "AC-1A2B3C4D"}

BLOCK_FILES = re.compile(r"(\.sqlite(-wal|-shm)?|\.db|\.jsonl|\.dpapi|\.aesgcm|\.key|\.pem|\.p12|\.pfx|\.ova|\.ovf|"
                         r"\.vdi|\.vmdk|\.vhdx?|\.vbox|\.iso|\.pptx|\.pdf|\.zip|\.env|known_hosts|compose\.env|"
                         r"authorized_line)$", re.I)
BLOCK_PATHS = {"config/attacker.yaml", "config/defender.yaml", ".publication-denylist"}

REVIEW_PATTERNS = {
    "e-mail address": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]+\b"),
    "home directory path": re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"']+|/Users/[^/\s\"']+|/home/(?!labadmin\b|agent\b)[a-z_][\w-]*"),
}
ALLOWED_EMAIL = re.compile(r"@(example\.(com|org)|users\.noreply\.github\.com|anthropic\.com)$")
ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "10.56.0.0/24", "192.168.56.0/24", "172.30.57.0/24", "127.0.0.0/8", "0.0.0.0/32", "255.255.255.0/24",
    "203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24")]
ALLOWED_IPS = {"1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222", "192.168.65.254", "10.0.0.5", "10.0.0.9",
               "127.0.0.11", "224.0.0.22"}
# Synthetic addresses are expected in unit tests (private, CGNAT, link-local and documentation ranges);
# real personal addresses are caught by the deny-list instead.
TEST_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                               "169.254.0.0/16", "8.8.8.0/24", "1.2.3.4/32")]
RFC1918_BASES = {"10.0.0.0", "172.16.0.0", "192.168.0.0"}
IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
MAX_BYTES = 1_000_000


def publishable_files(root: Path) -> List[Path]:
    try:
        out = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=root,
                             capture_output=True, text=True, check=True).stdout
        return sorted(root / p for p in out.split("\0") if p and (root / p).is_file())
    except (OSError, subprocess.CalledProcessError):
        skip = {".git", ".venv", "experiments", "__pycache__", ".pytest_cache"}
        return sorted(p for p in root.rglob("*") if p.is_file() and not skip & set(p.relative_to(root).parts))


def load_denylist(root: Path) -> List[str]:
    f = root / ".publication-denylist"
    if not f.exists():
        return []
    return [l.strip() for l in f.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]


def audit(root: Path, deny: List[str]) -> Tuple[List[str], List[str], int]:
    blocking, review = [], []
    files = publishable_files(root)
    deny_res = [(t, re.compile(re.escape(t), re.I)) for t in deny]
    for f in files:
        rel = f.relative_to(root).as_posix()
        if rel in BLOCK_PATHS or BLOCK_FILES.search(rel):
            blocking.append(f"{rel}: file type/path must not be published")
            continue
        if f.stat().st_size > MAX_BYTES and rel != "uv.lock":
            blocking.append(f"{rel}: larger than {MAX_BYTES} bytes")
            continue
        data = f.read_bytes()
        if b"\0" in data[:4096]:
            review.append(f"{rel}: binary file")
            continue
        text = data.decode("utf-8", "replace")
        for n, line in enumerate(text.splitlines(), 1):
            for label, rx in BLOCK_PATTERNS.items():
                for m in rx.finditer(line):
                    if m.group(0) not in ALLOWED_VALUES:
                        blocking.append(f"{rel}:{n}: {label}: {m.group(0)[:40]}")
            for term, rx in deny_res:
                if rx.search(line):
                    blocking.append(f"{rel}:{n}: personal/local term from the deny-list")
            if rel == "uv.lock" or rel == "scripts/audit_publication.py":
                continue
            for label, rx in REVIEW_PATTERNS.items():
                for m in rx.finditer(line):
                    if label == "e-mail address" and (ALLOWED_EMAIL.search(m.group(0))
                                                       or IP_RE.fullmatch(m.group(0).split("@", 1)[1])):
                        continue  # allowed domains, and ssh-style user@<ip> in examples
                    if label == "home directory path" and rel.startswith("tests/") and m.group(0) == "/home/x":
                        continue
                    review.append(f"{rel}:{n}: {label}: {m.group(0)[:60]}")
            for m in IP_RE.finditer(line):
                ip = m.group(1)
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if ip in ALLOWED_IPS or ip in RFC1918_BASES or any(addr in net for net in ALLOWED_NETS):
                    continue
                if rel.startswith("tests/") and any(addr in net for net in TEST_NETS):
                    continue
                review.append(f"{rel}:{n}: IP address outside the documented lab ranges: {ip}")
    return blocking, review, len(files)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--report")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    deny = load_denylist(root)
    blocking, review, n = audit(root, deny)
    lines = [f"# Publication audit ({n} files, {len(deny)} deny-list terms)", "",
             f"**Blocking findings: {len(blocking)}**", ""] + [f"- {b}" for b in blocking] + \
            ["", f"**For review: {len(review)}**", ""] + [f"- {r}" for r in review]
    report = "\n".join(lines) + "\n"
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")
    print(report)
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
