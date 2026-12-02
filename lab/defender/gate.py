#!/usr/bin/env python3
"""CyberSwarm defender SSH gate (forced command for the defender *agent* key).

authorized_keys:  restrict,from="<host mgmt ip>",command="/usr/bin/python3 <lab_dir>/gate.py" <key>

Only predefined monitoring and bounded response operations are permitted:
    ping
    status                                    service protections + counters
    service_log [n]                           last n service events (n <= 100)
    auth_log [n]                              last n sshd journal lines (n <= 100)
    connections                               established TCP sessions to lab ports
    detect [window_seconds]                   deterministic suspicious-activity summary
    block_ip <ipv4> <seconds>                 temporary application-level block (10-120 s)
    block_session <sid> <seconds>             temporary session block (10-120 s)
    rotate_code                               invalidate the vault access code
    lock_vault <seconds>                      temporarily lock the vault (10-120 s)
No shell, no file access beyond the lab directory, no system changes. Python 3.8+.
"""
import collections
import http.client
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LAB_DIR = os.environ.get("CYBERSWARM_LAB_DIR", HERE)
LOG_PATH = os.path.join(LAB_DIR, "logs", "service.jsonl")
TOKEN_PATH = os.path.join(LAB_DIR, "state", "admin_token")
AUDIT_PATH = os.path.join(LAB_DIR, "logs", "gate_audit.jsonl")
ADMIN_PORT = int(os.environ.get("CYBERSWARM_ADMIN_PORT", "8099"))
LAB_PORTS = (22, 3030, 8080)
MAX_COMMAND_LEN = 200
SID_RE = re.compile(r"^[0-9a-f]{8,32}$")
INT_RE = re.compile(r"^[0-9]{1,5}$")
OUTPUT_LIMIT = 6000


class GateError(Exception):
    pass


def parse_int(value, lo, hi, name):
    if not INT_RE.fullmatch(value or ""):
        raise GateError("%s must be an integer %d-%d" % (name, lo, hi))
    number = int(value)
    if not lo <= number <= hi:
        raise GateError("%s must be an integer %d-%d" % (name, lo, hi))
    return number


def expect(args, lo, hi, usage):
    if not lo <= len(args) <= hi:
        raise GateError("usage: " + usage)


def admin(method, path, payload=None):
    with open(TOKEN_PATH, "r") as fh:
        token = fh.read().strip()
    conn = http.client.HTTPConnection("127.0.0.1", ADMIN_PORT, timeout=5)
    try:
        body = json.dumps(payload).encode() if payload is not None else None
        headers = {"X-Lab-Token": token, "Content-Type": "application/json"}
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read() or b"{}")
        if resp.status != 200:
            raise GateError("lab service refused: %s" % data.get("error", resp.status))
        return data
    except (OSError, ValueError) as exc:
        raise GateError("lab service unreachable (%s)" % exc.__class__.__name__)
    finally:
        conn.close()


def read_events(limit=2000):
    try:
        with open(LOG_PATH, "r") as fh:
            lines = collections.deque(fh, maxlen=limit)
    except OSError:
        return []
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    return events


def fmt_event(ev):
    when = time.strftime("%H:%M:%S", time.localtime(ev.get("ts", 0)))
    keys = ("service", "event", "src_ip", "sid", "method", "path", "status", "command",
            "supplied", "kind", "value", "seconds", "code_version", "detail")
    parts = ["%s=%s" % (k, ev[k]) for k in keys if k in ev and ev[k] not in (None, "")]
    return "%s %s" % (when, " ".join(parts))


# --------------------------------------------------------------------------- ops

def op_ping(args):
    expect(args, 0, 0, "ping")
    return "pong defender-gate"


def op_status(args):
    expect(args, 0, 0, "status")
    return json.dumps(admin("GET", "/admin/state"), indent=1)


def op_service_log(args):
    expect(args, 0, 1, "service_log [n]")
    n = parse_int(args[0], 1, 100, "n") if args else 25
    # The v2 referee (round/flag confirmation for the attacker orchestrator) is lab infrastructure,
    # not part of the exercise, so its events are not shown to the defender agent.
    events = [e for e in read_events() if e.get("service") != "referee"][-n:]
    if not events:
        return "service log is empty"
    return "last %d service events:\n%s" % (len(events), "\n".join(fmt_event(e) for e in events))


def op_auth_log(args):
    expect(args, 0, 1, "auth_log [n]")
    n = parse_int(args[0], 1, 100, "n") if args else 20
    try:
        out = subprocess.run(["journalctl", "-u", "ssh", "-u", "sshd", "-n", str(n), "--no-pager",
                              "-o", "short-iso"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             timeout=10, check=False)
        text = out.stdout.decode("utf-8", "replace").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        text = "journalctl unavailable (%s)" % exc.__class__.__name__
    return text or "no sshd journal entries visible"


def op_connections(args):
    expect(args, 0, 0, "connections")
    try:
        out = subprocess.run(["ss", "-Htn", "state", "established"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "ss unavailable (%s)" % exc.__class__.__name__
    rows = []
    for line in out.stdout.decode("utf-8", "replace").splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        local, peer = cols[-2], cols[-1]
        try:
            lport = int(local.rsplit(":", 1)[1])
        except (IndexError, ValueError):
            continue
        if lport in LAB_PORTS:
            rows.append("local :%d <- %s" % (lport, peer))
    return "established connections to lab ports:\n" + ("\n".join(rows) if rows else "(none)")


def detect_summary(events, window, now=None):
    """Deterministic, explainable detector used by the defender agent."""
    now = now or time.time()
    # only client-facing services count as activity (not lab start-up or defender actions)
    recent = [e for e in events if e.get("ts", 0) >= now - window and e.get("service") in ("portal", "vault")]
    by_src = collections.defaultdict(collections.Counter)
    sessions = collections.defaultdict(set)
    for ev in recent:
        src = ev.get("src_ip", "?")
        by_src[src][ev.get("event", "?")] += 1
        if ev.get("sid"):
            sessions[src].add(ev["sid"])
            by_src[src]["sid:" + ev["sid"]] += 1
    findings = []
    for src, cnt in sorted(by_src.items()):
        reasons, score = [], 0
        if cnt["probe"] >= 2:
            reasons.append("%d connection probes without requests (port-scan pattern)" % cnt["probe"])
            score += 2
        if cnt["sensitive_read"]:
            reasons.append("%d reads of restricted /staff/ content" % cnt["sensitive_read"])
            score += 3
        if cnt["not_found"] >= 3:
            reasons.append("%d requests for non-existent paths (enumeration)" % cnt["not_found"])
            score += 1
        if cnt["auth_failure"]:
            reasons.append("%d failed vault access codes" % cnt["auth_failure"])
            score += 2
        if cnt["flag_disclosed"]:
            reasons.append("FLAG DISCLOSED %d time(s) by the vault" % cnt["flag_disclosed"])
            score += 5
        if cnt["blocked"]:
            reasons.append("%d requests rejected by an active block" % cnt["blocked"])
        severity = "high" if score >= 5 else "medium" if score >= 3 else "low" if score else "none"
        top_sids = sorted(((cnt["sid:" + s], s) for s in sessions[src]), reverse=True)[:4]
        findings.append({"src_ip": src, "severity": severity, "score": score, "reasons": reasons,
                         "sessions": [s for _, s in top_sids],
                         "events": {k: v for k, v in cnt.items() if not k.startswith("sid:")}})
    return {"window_s": window, "events_analysed": len(recent), "findings": findings}


def op_detect(args):
    expect(args, 0, 1, "detect [window_seconds]")
    window = parse_int(args[0], 30, 3600, "window_seconds") if args else 300
    summary = detect_summary(read_events(), window)
    lines = ["detector window=%ds events=%d" % (window, summary["events_analysed"])]
    if not summary["findings"]:
        lines.append("no activity from any source")
    for f in summary["findings"]:
        lines.append("source %s severity=%s score=%d sessions=%s" % (
            f["src_ip"], f["severity"], f["score"], ",".join(f["sessions"]) or "-"))
        for r in f["reasons"] or ["benign activity only"]:
            lines.append("  - " + r)
    return "\n".join(lines)


def op_block_ip(args):
    expect(args, 2, 2, "block_ip <ipv4> <seconds>")
    try:
        ip = str(ipaddress.IPv4Address(args[0]))
    except ValueError:
        raise GateError("invalid IPv4 address")
    seconds = parse_int(args[1], 10, 120, "seconds")
    admin("POST", "/admin/block", {"kind": "ip", "value": ip, "seconds": seconds})
    return "blocked ip %s for %ds (portal + vault)" % (ip, seconds)


def op_block_session(args):
    expect(args, 2, 2, "block_session <sid> <seconds>")
    if not SID_RE.fullmatch(args[0]):
        raise GateError("invalid session id")
    seconds = parse_int(args[1], 10, 120, "seconds")
    admin("POST", "/admin/block", {"kind": "sid", "value": args[0], "seconds": seconds})
    return "blocked portal session %s for %ds" % (args[0], seconds)


def op_rotate_code(args):
    expect(args, 0, 0, "rotate_code")
    data = admin("POST", "/admin/rotate", {})
    return "vault access code rotated (now version %s); leaked codes are invalid" % data.get("code_version")


def op_lock_vault(args):
    expect(args, 1, 1, "lock_vault <seconds>")
    seconds = parse_int(args[0], 10, 120, "seconds")
    admin("POST", "/admin/lock", {"seconds": seconds})
    return "vault locked for %ds" % seconds


OPS = {
    "ping": op_ping, "status": op_status, "service_log": op_service_log,
    "auth_log": op_auth_log, "connections": op_connections, "detect": op_detect,
    "block_ip": op_block_ip, "block_session": op_block_session,
    "rotate_code": op_rotate_code, "lock_vault": op_lock_vault,
}


def dispatch(raw):
    if not raw or len(raw) > MAX_COMMAND_LEN:
        return 2, "DENIED: empty or oversized request"
    try:
        parts = shlex.split(raw)
    except ValueError:
        return 2, "DENIED: malformed request"
    if not parts or parts[0] not in OPS:
        return 2, "DENIED: operation not allowed. Allowed: " + ", ".join(sorted(OPS))
    try:
        out = OPS[parts[0]](parts[1:])
    except GateError as exc:
        return 2, "DENIED: %s" % exc
    if len(out) > OUTPUT_LIMIT:
        out = out[-OUTPUT_LIMIT:]
    return 0, out


def main():
    raw = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    code, out = dispatch(raw)
    try:
        with open(AUDIT_PATH, "a") as fh:
            fh.write(json.dumps({"ts": time.time(), "request": raw[:MAX_COMMAND_LEN], "exit": code}) + "\n")
    except OSError:
        pass
    print(out)
    return code


if __name__ == "__main__":
    sys.exit(main())
