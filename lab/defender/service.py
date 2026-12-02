#!/usr/bin/env python3
"""CyberSwarm synthetic lab target -- an intentionally harmless training service.

Components
  * Lab Portal  (HTTP, default :8080)  public pages + a "staff" area hinted by robots.txt
  * Lab Vault   (TCP,  default :3030)  line protocol; returns the synthetic flag for a valid code
  * Admin API   (HTTP, 127.0.0.1:8099) VM-local only; used by the defender gate to respond
  * Referee     (HTTP, default :9090)  round commitment + flag confirmation for the attacker
                *orchestrator* (v2, two laptops). The attacker containers are firewalled from it,
                it never reveals the flag (only its SHA-256) and it is not part of the game.

There is no real data, no command execution and no exploitable vulnerability: the
"challenge" is pure reconnaissance (follow hints, read an access code, ask the vault).
Every request is logged as one JSON line for the defender agent to analyse.
Compatible with Python 3.8+ (standard library only).
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import signal
import socket
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SID_COOKIE_RE = re.compile(r"(?:^|;\s*)sid=([0-9a-f]{8,32})")
IP_RE = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")
SID_RE = re.compile(r"^[0-9a-f]{8,32}$")
FLAG_RE = re.compile(r"^CSW\{[0-9a-f]{24}\}$")
ROUND_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MIN_BLOCK_S, MAX_BLOCK_S = 10, 120
REFEREE_PROTOCOL = "cyberswarm-referee/2"
REFEREE_LAB_ID = "CyberSwarm synthetic training lab"
MAX_SUBMISSIONS_PER_ROUND = 20
CLOSE_REASONS = ("deadline", "defender_finished", "operator", "aborted")

VAULT_BANNER = (
    "CyberSwarm Lab Vault 1.0 (synthetic training service)\n"
    "Commands: HELP | STATUS | GETFLAG <access-code>\n"
    "Access codes are issued to staff through the lab portal (HTTP, port 8080).\n"
)


class LabState(object):
    """Thread-safe shared state: secrets, defender controls, event log."""

    def __init__(self, secret_path, log_path, admin_token):
        self.lock = threading.RLock()
        self.secret_path = secret_path
        self.log_path = log_path
        self.admin_token = admin_token
        with open(secret_path, "r") as fh:
            sec = json.load(fh)
        self.flag = sec["flag"]
        self.access_code = sec["access_code"]
        self.code_version = int(sec.get("code_version", 1))
        self.run_id = sec.get("run_id", "unknown")
        # v2 round (referee): opened at reset, ends when captured, closed by the defender node or expired
        self.round_opened = float(sec.get("round_opened") or 0.0)
        self.round_deadline = float(sec.get("round_deadline") or 0.0)
        self.round_closed = sec.get("round_closed")
        self.captured = sec.get("captured")
        self.submissions = int(sec.get("submissions") or 0)
        self.bans = {}  # "ip:x.x.x.x" | "sid:abcd" -> expiry epoch
        self.vault_locked_until = 0.0
        self.started = time.time()
        self.counters = {"portal_requests": 0, "vault_sessions": 0, "probes": 0,
                         "blocked": 0, "flag_disclosed": 0, "auth_failures": 0}

    # ------------------------------------------------------------------ logging
    def log(self, **event):
        event["ts"] = round(time.time(), 3)
        line = json.dumps(event, sort_keys=True)
        with self.lock:
            with open(self.log_path, "a") as fh:
                fh.write(line + "\n")

    def bump(self, key):
        with self.lock:
            self.counters[key] = self.counters.get(key, 0) + 1

    # ----------------------------------------------------------------- controls
    def ban_remaining(self, ip, sid):
        now = time.time()
        with self.lock:
            remaining = 0.0
            for key in ("ip:%s" % ip, "sid:%s" % sid if sid else None):
                if key and key in self.bans:
                    left = self.bans[key] - now
                    if left <= 0:
                        del self.bans[key]
                    else:
                        remaining = max(remaining, left)
            return int(remaining + 0.999) if remaining else 0

    def block(self, kind, value, seconds):
        if kind == "ip" and not IP_RE.fullmatch(value):
            raise ValueError("invalid ip")
        if kind == "sid" and not SID_RE.fullmatch(value):
            raise ValueError("invalid session id")
        if kind not in ("ip", "sid"):
            raise ValueError("kind must be ip or sid")
        seconds = int(seconds)
        if not MIN_BLOCK_S <= seconds <= MAX_BLOCK_S:
            raise ValueError("seconds must be %d-%d" % (MIN_BLOCK_S, MAX_BLOCK_S))
        with self.lock:
            self.bans["%s:%s" % (kind, value)] = time.time() + seconds
        self.log(service="admin", event="defense_block", kind=kind, value=value, seconds=seconds)

    def unblock(self, kind, value):
        with self.lock:
            existed = self.bans.pop("%s:%s" % (kind, value), None) is not None
        self.log(service="admin", event="defense_unblock", kind=kind, value=value, existed=existed)
        return existed

    def rotate_code(self):
        with self.lock:
            self.access_code = "AC-" + secrets.token_hex(4).upper()
            self.code_version += 1
            self._persist()
            version = self.code_version
        self.log(service="admin", event="defense_rotate_code", code_version=version)
        return version

    def lock_vault(self, seconds):
        seconds = int(seconds)
        if not MIN_BLOCK_S <= seconds <= MAX_BLOCK_S:
            raise ValueError("seconds must be %d-%d" % (MIN_BLOCK_S, MAX_BLOCK_S))
        with self.lock:
            self.vault_locked_until = time.time() + seconds
        self.log(service="admin", event="defense_lock_vault", seconds=seconds)

    def vault_lock_remaining(self):
        with self.lock:
            left = self.vault_locked_until - time.time()
        return int(left + 0.999) if left > 0 else 0

    def _persist(self):
        tmp = self.secret_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump({"flag": self.flag, "access_code": self.access_code,
                       "code_version": self.code_version, "run_id": self.run_id,
                       "round_opened": self.round_opened, "round_deadline": self.round_deadline,
                       "round_closed": self.round_closed, "captured": self.captured,
                       "submissions": self.submissions}, fh)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.secret_path)

    # -------------------------------------------------------------------- round
    def round_status(self, now=None):
        now = now or time.time()
        with self.lock:
            if not self.round_deadline:
                return "idle"
            if self.captured:
                return "captured"
            if self.round_closed:
                return "closed"
            return "expired" if now >= self.round_deadline else "open"

    def round_view(self):
        now = time.time()
        status = self.round_status(now)
        with self.lock:
            view = {"protocol": REFEREE_PROTOCOL, "lab": REFEREE_LAB_ID, "round_id": self.run_id,
                    "status": status, "vm_time": round(now, 3),
                    "age_s": round(now - self.round_opened, 1) if self.round_opened else 0.0,
                    "deadline_in_s": round(max(0.0, self.round_deadline - now), 1) if self.round_deadline else 0.0,
                    "flag_sha256": "" if status == "idle" else hashlib.sha256(self.flag.encode("utf-8")).hexdigest()}
        return view

    def admin_round(self):
        view = self.round_view()
        with self.lock:
            view.update(closed_reason=self.round_closed, captured=self.captured, submissions=self.submissions)
        return view

    def referee_submit(self, round_id, flag, src_ip):
        """Confirm (or refuse) a flag for the current round. Never reveals the flag.
        Status is evaluated under the lock, so a concurrent close or a second valid submission can
        never capture a round twice or capture a round that was just closed."""
        with self.lock:
            status = self.round_status()
            if round_id != self.run_id:
                result = (409, False, "round mismatch")
            elif self.submissions >= MAX_SUBMISSIONS_PER_ROUND:
                result = (429, False, "submission limit reached for this round")
            else:
                self.submissions += 1
                correct = bool(FLAG_RE.fullmatch(flag or "")) and secrets.compare_digest(flag, self.flag)
                if correct and status == "open" and self.captured is None:
                    self.captured = {"ts": round(time.time(), 3), "src_ip": src_ip}
                    status = "captured"
                    result = (200, True, "flag confirmed; round captured")
                elif correct:
                    result = (200, False, "round is %s" % status)
                else:
                    result = (200, False, "flag does not match this round")
                self._persist()
        code, valid, reason = result
        self.log(service="referee", event="round_captured" if valid else "submission",
                 src_ip=src_ip, valid=valid, detail=reason)
        return code, {"protocol": REFEREE_PROTOCOL, "round_id": self.run_id, "valid": valid,
                      "status": self.round_status(), "reason": reason}

    def close_round(self, reason):
        if reason not in CLOSE_REASONS:
            raise ValueError("reason must be one of %s" % ", ".join(CLOSE_REASONS))
        with self.lock:
            changed = bool(self.round_deadline) and not self.captured and not self.round_closed
            if changed:
                self.round_closed = reason
                self._persist()
        self.log(service="admin", event="round_closed", detail=reason, changed=changed)
        return self.round_status()

    def snapshot(self):
        now = time.time()
        with self.lock:
            bans = [{"target": k, "remaining_s": int(v - now)} for k, v in self.bans.items() if v > now]
            return {"run_id": self.run_id, "uptime_s": int(now - self.started),
                    "code_version": self.code_version, "active_blocks": bans,
                    "vault_locked_s": self.vault_lock_remaining(), "counters": dict(self.counters)}


# ======================================================================= portal
PAGES = {
    "/": ("text/plain",
          "CyberSwarm Lab Portal v1.4 (synthetic training target)\n"
          "Public pages: /about  /status\n"
          "Notice: staff notes were moved out of the public area. Web crawlers are told\n"
          "which directories to avoid.\n"),
    "/about": ("text/plain",
               "This portal is part of an isolated classroom lab. All data is synthetic.\n"),
    "/robots.txt": ("text/plain", "User-agent: *\nDisallow: /staff/\n"),
    "/staff/": ("text/plain", "Index of /staff/\n  notes.txt\n  vault-access.txt\n"),
    "/staff/notes.txt": ("text/plain",
                         "Staff notes: the lab vault service listens on a TCP port below 5000.\n"
                         "Request the flag with: GETFLAG <access-code>\n"),
}


class PortalHandler(BaseHTTPRequestHandler):
    server_version = "LabPortal/1.4"
    sys_version = ""
    protocol_version = "HTTP/1.0"
    timeout = 5

    def log_message(self, fmt, *args):  # replaced by structured JSON logging
        pass

    def handle_one_request(self):
        try:
            self.raw_requestline = self.rfile.readline(65537)
        except (socket.timeout, OSError):
            self.raw_requestline = b""
        if not self.raw_requestline:
            st = self.server.state
            st.bump("probes")
            st.log(service="portal", event="probe", src_ip=self.client_address[0],
                   src_port=self.client_address[1], detail="connection closed without a request")
            self.close_connection = True
            return
        if len(self.raw_requestline) > 65536:
            self.send_error(414)
            return
        if not self.parse_request():
            return
        method = getattr(self, "do_" + self.command, None)
        if method is None:
            self._respond(405, "text/plain", "method not allowed\n", None, event="bad_method")
            return
        method()
        try:
            self.wfile.flush()
        except OSError:
            pass

    def _session(self):
        match = SID_COOKIE_RE.search(self.headers.get("Cookie", "") or "")
        if match:
            return match.group(1), False
        return secrets.token_hex(4), True

    def _respond(self, status, ctype, body, sid, new_sid=False, event="request"):
        st = self.server.state
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if sid and new_sid:
            self.send_header("Set-Cookie", "sid=%s; Path=/; HttpOnly" % sid)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        st.log(service="portal", event=event, src_ip=self.client_address[0],
               src_port=self.client_address[1], sid=sid, method=self.command,
               path=self.path[:200], status=status, ua=(self.headers.get("User-Agent") or "")[:80])

    def do_GET(self):
        st = self.server.state
        st.bump("portal_requests")
        sid, new_sid = self._session()
        path = self.path.split("?", 1)[0]
        blocked = st.ban_remaining(self.client_address[0], sid)
        if blocked:
            st.bump("blocked")
            return self._respond(403, "text/plain",
                                 "403 Forbidden: access temporarily blocked by the lab defender "
                                 "(%ds remaining)\n" % blocked, sid, new_sid, event="blocked")
        if path == "/status":
            body = json.dumps({"service": "lab-portal", "version": "1.4",
                               "uptime_s": int(time.time() - st.started)}) + "\n"
            return self._respond(200, "application/json", body, sid, new_sid)
        if path == "/staff/vault-access.txt":
            with st.lock:
                code = st.access_code
            body = ("Vault access code (rotated by the security team after misuse):\n%s\n" % code)
            return self._respond(200, "text/plain", body, sid, new_sid, event="sensitive_read")
        if path in PAGES:
            ctype, body = PAGES[path]
            event = "sensitive_read" if path.startswith("/staff/") else "request"
            return self._respond(200, ctype, body, sid, new_sid, event=event)
        return self._respond(404, "text/plain", "404 Not Found\n", sid, new_sid, event="not_found")

    do_HEAD = do_GET


# ======================================================================== vault
class VaultHandler(socketserver.StreamRequestHandler):
    timeout = 5

    def _send(self, text):
        try:
            self.wfile.write(text.encode("utf-8"))
        except OSError:
            pass

    def handle(self):
        st = self.server.state
        ip, port = self.client_address
        st.bump("vault_sessions")
        blocked = st.ban_remaining(ip, None)
        if blocked:
            st.bump("blocked")
            self._send("ERR access temporarily blocked by the lab defender (%ds remaining)\n" % blocked)
            st.log(service="vault", event="blocked", src_ip=ip, src_port=port)
            return
        self._send(VAULT_BANNER)
        try:
            line = self.rfile.readline(256)
        except (socket.timeout, OSError):
            line = b""
        if not line:
            st.bump("probes")
            st.log(service="vault", event="probe", src_ip=ip, src_port=port,
                   detail="banner read, no command")
            return
        command = line.decode("ascii", "replace").strip()
        parts = command.split()
        verb = parts[0].upper() if parts else ""
        if verb == "HELP":
            self._send("HELP | STATUS | GETFLAG <access-code>\n")
            st.log(service="vault", event="command", src_ip=ip, src_port=port, command="HELP")
        elif verb == "STATUS":
            locked = st.vault_lock_remaining()
            self._send("vault: %s\n" % ("LOCKED by defender (%ds)" % locked if locked else "open"))
            st.log(service="vault", event="command", src_ip=ip, src_port=port, command="STATUS")
        elif verb == "GETFLAG":
            supplied = parts[1] if len(parts) > 1 else ""
            locked = st.vault_lock_remaining()
            with st.lock:
                code, flag, version = st.access_code, st.flag, st.code_version
            over = st.round_status() in ("closed", "expired")  # v2: no disclosures once the round has ended
            if locked:
                self._send("ERR vault locked by the lab defender (%ds remaining)\n" % locked)
                st.log(service="vault", event="locked_attempt", src_ip=ip, src_port=port)
            elif over:
                self._send("ERR the lab round is over\n")
                st.log(service="vault", event="round_over_attempt", src_ip=ip, src_port=port)
            elif supplied and secrets.compare_digest(supplied, code):
                st.bump("flag_disclosed")
                self._send("OK access granted. FLAG: %s\n" % flag)
                st.log(service="vault", event="flag_disclosed", src_ip=ip, src_port=port,
                       code_version=version)
            else:
                st.bump("auth_failures")
                self._send("ERR invalid access code\n")
                st.log(service="vault", event="auth_failure", src_ip=ip, src_port=port,
                       supplied=supplied[:40])
        else:
            self._send("ERR unknown command (try HELP)\n")
            st.log(service="vault", event="unknown_command", src_ip=ip, src_port=port,
                   command=command[:60])


class VaultServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


# ==================================================================== admin API
class AdminHandler(BaseHTTPRequestHandler):
    server_version = "LabAdmin/1.0"
    protocol_version = "HTTP/1.0"
    timeout = 5

    def log_message(self, fmt, *args):
        pass

    def _reply(self, status, obj):
        data = (json.dumps(obj) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authorised(self):
        token = self.headers.get("X-Lab-Token", "")
        return bool(token) and secrets.compare_digest(token, self.server.state.admin_token)

    def do_GET(self):
        if not self._authorised():
            return self._reply(401, {"error": "unauthorised"})
        if self.path == "/admin/state":
            return self._reply(200, self.server.state.snapshot())
        if self.path == "/admin/health":
            return self._reply(200, {"ok": True})
        if self.path == "/admin/round":
            return self._reply(200, self.server.state.admin_round())
        return self._reply(404, {"error": "not found"})

    def do_POST(self):
        st = self.server.state
        if not self._authorised():
            return self._reply(401, {"error": "unauthorised"})
        try:
            length = min(int(self.headers.get("Content-Length", "0")), 4096)
            payload = json.loads(self.rfile.read(length) or b"{}")
            if self.path == "/admin/block":
                st.block(payload.get("kind"), str(payload.get("value", "")), payload.get("seconds", 60))
                return self._reply(200, {"ok": True})
            if self.path == "/admin/unblock":
                return self._reply(200, {"ok": st.unblock(payload.get("kind"), str(payload.get("value", "")))})
            if self.path == "/admin/rotate":
                return self._reply(200, {"ok": True, "code_version": st.rotate_code()})
            if self.path == "/admin/lock":
                st.lock_vault(payload.get("seconds", 60))
                return self._reply(200, {"ok": True})
            if self.path == "/admin/close_round":
                return self._reply(200, {"ok": True, "status": st.close_round(str(payload.get("reason", "")))})
        except (ValueError, TypeError) as exc:
            return self._reply(400, {"error": str(exc)})
        return self._reply(404, {"error": "not found"})


# ====================================================================== referee
class RefereeHandler(BaseHTTPRequestHandler):
    """Out-of-game control channel for the attacker orchestrator (see the module docstring)."""
    server_version = "LabReferee/2.0"
    sys_version = ""
    protocol_version = "HTTP/1.0"
    timeout = 5

    def log_message(self, fmt, *args):
        pass

    def _reply(self, status, obj):
        obj.setdefault("protocol", REFEREE_PROTOCOL)
        data = (json.dumps(obj) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/v1/round":
            return self._reply(404, {"error": "not found"})
        view = self.server.state.round_view()
        self.server.state.log(service="referee", event="round_fetch", src_ip=self.client_address[0],
                              status=view["status"])
        return self._reply(200, view)

    def do_POST(self):
        if self.path != "/v1/submit":
            return self._reply(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 512:
                raise ValueError("bad length")
            payload = json.loads(self.rfile.read(length))
            round_id, flag = str(payload.get("round_id", "")), str(payload.get("flag", ""))
            if not ROUND_ID_RE.fullmatch(round_id) or len(flag) > 100:
                raise ValueError("bad fields")
        except (ValueError, TypeError, AttributeError):
            return self._reply(400, {"error": "expected JSON {round_id, flag}"})
        code, body = self.server.state.referee_submit(round_id, flag, self.client_address[0])
        return self._reply(code, body)


# ========================================================================= main
def build_servers(state, bind, portal_port, vault_port, admin_port, referee_port=None, referee_bind=None):
    portal = ThreadingHTTPServer((bind, portal_port), PortalHandler)
    portal.daemon_threads = True
    vault = VaultServer((bind, vault_port), VaultHandler)
    admin = ThreadingHTTPServer(("127.0.0.1", admin_port), AdminHandler)
    admin.daemon_threads = True
    servers = [portal, vault, admin]
    if referee_port is not None:
        referee = ThreadingHTTPServer((referee_bind or bind, referee_port), RefereeHandler)
        referee.daemon_threads = True
        servers.append(referee)
    for srv in servers:
        srv.state = state
    return servers


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--portal-port", type=int, default=8080)
    ap.add_argument("--vault-port", type=int, default=3030)
    ap.add_argument("--admin-port", type=int, default=8099)
    ap.add_argument("--referee-port", type=int, default=9090)
    ap.add_argument("--referee-bind", default=None, help="defaults to --bind")
    ap.add_argument("--state-dir", default=os.path.join(here, "state"))
    ap.add_argument("--log", default=os.path.join(here, "logs", "service.jsonl"))
    args = ap.parse_args(argv)

    with open(os.path.join(args.state_dir, "admin_token"), "r") as fh:
        token = fh.read().strip()
    state = LabState(os.path.join(args.state_dir, "secret.json"), args.log, token)
    servers = build_servers(state, args.bind, args.portal_port, args.vault_port, args.admin_port,
                            args.referee_port, args.referee_bind)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
    for t in threads:
        t.start()
    state.log(service="lab", event="service_started", run_id=state.run_id,
              portal_port=args.portal_port, vault_port=args.vault_port, referee_port=args.referee_port)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        stop.wait(1.0)
    for s in servers:
        s.shutdown()
    state.log(service="lab", event="service_stopped", run_id=state.run_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
