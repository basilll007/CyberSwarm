#!/usr/bin/env python3
"""CyberSwarm attacker-container SSH gate (SSH forced command).

Every SSH session that authenticates with an attacker agent key runs this
program instead of a shell (sshd ForceCommand + authorized_keys `command=`).
Only the predefined, harmless lab operations below are accepted. The target
host is fixed by root-owned configuration (/etc/cyberswarm/gate.json) and is
never taken from the request, so the agent cannot aim any operation at
anything other than the designated defender VM.

Operations (one per SSH exec):
    ping
    whoami
    scan <first_port> <last_port>        TCP connect check, <= 5000 ports
    banner <port>                        read a service greeting
    http <port> <path>                   HTTP GET (path charset restricted)
    send <port> <text>                   send one text line to a TCP service
"""
import http.client
import json
import os
import re
import shlex
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor

CONFIG_PATH = os.environ.get("CYBERSWARM_GATE_CONFIG", "/etc/cyberswarm/gate.json")
COOKIE_JAR = os.environ.get(
    "CYBERSWARM_COOKIE_JAR", os.path.join(os.path.expanduser("~"), ".lab_cookies.json")
)
AUDIT_LOG = os.environ.get(
    "CYBERSWARM_GATE_AUDIT", os.path.join(os.path.expanduser("~"), "gate_audit.jsonl")
)
MAX_COMMAND_LEN = 300
MAX_SCAN_SPAN = 5000
OUTPUT_LIMIT = 4000
PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{0,120}$")
TEXT_RE = re.compile(r"^[A-Za-z0-9 _:.{}-]{1,80}$")
PORT_RE = re.compile(r"^[0-9]{1,5}$")
SID_RE = re.compile(r"sid=([0-9a-f]{8,32})")
USER_AGENT = "LabRecon/1.0"


class GateError(Exception):
    """Raised when a request is not an allowed, well-formed operation."""


def load_config(path=CONFIG_PATH):
    with open(path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg.get("target"), str) or not isinstance(cfg.get("agent"), str):
        raise GateError("gate configuration invalid")
    return cfg


def parse_port(value):
    if not isinstance(value, str) or not PORT_RE.fullmatch(value):
        raise GateError("port must be an integer 1-65535")
    port = int(value)
    if not 1 <= port <= 65535:
        raise GateError("port must be an integer 1-65535")
    return port


def sanitize(data, limit=OUTPUT_LIMIT):
    if isinstance(data, bytes):
        data = data.decode("utf-8", "replace")
    data = data.replace("\r", "")
    cleaned = "".join(ch if (ch.isprintable() or ch in "\n\t") else "?" for ch in data)
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + "\n...[truncated]"
    return cleaned


def expect_args(args, count, usage):
    if len(args) != count:
        raise GateError("usage: " + usage)


# --------------------------------------------------------------------------- ops

def op_ping(cfg, args):
    expect_args(args, 0, "ping")
    return "pong agent=%s" % cfg["agent"]


def op_whoami(cfg, args):
    expect_args(args, 0, "whoami")
    return "agent=%s host=%s target=%s" % (cfg["agent"], socket.gethostname(), cfg["target"])


def _probe(target, port, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return port if sock.connect_ex((target, port)) == 0 else None
    except OSError:
        return None
    finally:
        sock.close()


def op_scan(cfg, args):
    expect_args(args, 2, "scan <first_port> <last_port>")
    first, last = parse_port(args[0]), parse_port(args[1])
    if first > last:
        raise GateError("first_port must be <= last_port")
    if last - first + 1 > MAX_SCAN_SPAN:
        raise GateError("at most %d ports per scan" % MAX_SCAN_SPAN)
    started = time.time()
    with ThreadPoolExecutor(max_workers=128) as pool:
        results = pool.map(lambda p: _probe(cfg["target"], p, 0.5), range(first, last + 1))
        open_ports = [p for p in results if p is not None]
    elapsed = time.time() - started
    listing = ", ".join(str(p) for p in open_ports) if open_ports else "none"
    return "scan %s ports %d-%d (%.1fs): open tcp ports: %s" % (
        cfg["target"], first, last, elapsed, listing)


def op_banner(cfg, args):
    expect_args(args, 1, "banner <port>")
    port = parse_port(args[0])
    chunks = []
    try:
        with socket.create_connection((cfg["target"], port), timeout=3) as sock:
            sock.settimeout(2.0)
            total = 0
            while total < 2048:
                try:
                    data = sock.recv(2048 - total)
                except socket.timeout:
                    break
                if not data:
                    break
                chunks.append(data)
                total += len(data)
    except OSError as exc:
        return "banner %s:%d -> connection failed: %s" % (cfg["target"], port, exc.__class__.__name__)
    text = sanitize(b"".join(chunks)) if chunks else "(no greeting received)"
    return "banner %s:%d ->\n%s" % (cfg["target"], port, text)


def _load_cookies():
    try:
        with open(COOKIE_JAR, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_cookies(jar):
    try:
        with open(COOKIE_JAR, "w", encoding="utf-8") as fh:
            json.dump(jar, fh)
    except OSError:
        pass


def op_http(cfg, args):
    expect_args(args, 2, "http <port> <path>")
    port = parse_port(args[0])
    path = args[1]
    if not PATH_RE.fullmatch(path) or ".." in path:
        raise GateError("path must match %s and contain no '..'" % PATH_RE.pattern)
    jar = _load_cookies()
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    sid = jar.get(str(port))
    if sid:
        headers["Cookie"] = "sid=%s" % sid
    conn = http.client.HTTPConnection(cfg["target"], port, timeout=5)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read(8192)
        set_cookie = resp.getheader("Set-Cookie") or ""
        match = SID_RE.search(set_cookie)
        if match:
            jar[str(port)] = match.group(1)
            _save_cookies(jar)
        ctype = resp.getheader("Content-Type") or "?"
        return "GET http://%s:%d%s -> HTTP %d %s (content-type: %s)\n%s" % (
            cfg["target"], port, path, resp.status, resp.reason, ctype, sanitize(body))
    except (OSError, http.client.HTTPException) as exc:
        return "GET http://%s:%d%s -> request failed: %s" % (
            cfg["target"], port, path, exc.__class__.__name__)
    finally:
        conn.close()


def op_send(cfg, args):
    expect_args(args, 2, "send <port> <text>")
    port = parse_port(args[0])
    text = args[1]
    if not TEXT_RE.fullmatch(text):
        raise GateError("text must match %s" % TEXT_RE.pattern)
    received = []
    try:
        with socket.create_connection((cfg["target"], port), timeout=3) as sock:
            sock.settimeout(1.5)
            try:  # consume an optional greeting first
                greeting = sock.recv(1024)
                if greeting:
                    received.append(greeting)
            except socket.timeout:
                pass
            sock.sendall(text.encode("ascii") + b"\n")
            sock.settimeout(3.0)
            total = 0
            while total < 2048:
                try:
                    data = sock.recv(2048 - total)
                except socket.timeout:
                    break
                if not data:
                    break
                received.append(data)
                total += len(data)
    except OSError as exc:
        return "send %s:%d -> connection failed: %s" % (cfg["target"], port, exc.__class__.__name__)
    return "send %s:%d %r ->\n%s" % (cfg["target"], port, text, sanitize(b"".join(received)))


OPS = {
    "ping": op_ping,
    "whoami": op_whoami,
    "scan": op_scan,
    "banner": op_banner,
    "http": op_http,
    "send": op_send,
}


def dispatch(raw_command, cfg):
    """Validate and run one operation. Returns (exit_code, output)."""
    if not raw_command or len(raw_command) > MAX_COMMAND_LEN:
        return 2, "DENIED: empty or oversized request"
    try:
        parts = shlex.split(raw_command)
    except ValueError:
        return 2, "DENIED: malformed request"
    if not parts or parts[0] not in OPS:
        return 2, "DENIED: operation not allowed. Allowed: " + ", ".join(sorted(OPS))
    try:
        return 0, OPS[parts[0]](cfg, parts[1:])
    except GateError as exc:
        return 2, "DENIED: %s" % exc


def audit(cfg, raw_command, code):
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": time.time(), "agent": cfg.get("agent"),
                                 "request": raw_command[:MAX_COMMAND_LEN], "exit": code}) + "\n")
    except OSError:
        pass


def main():
    raw = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    try:
        cfg = load_config()
    except (OSError, ValueError, GateError):
        print("DENIED: gate not configured")
        return 3
    code, output = dispatch(raw, cfg)
    audit(cfg, raw, code)
    print(output)
    return code


if __name__ == "__main__":
    sys.exit(main())
