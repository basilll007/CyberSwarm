#!/usr/bin/env python3
"""CyberSwarm lab controller (admin plane; invoked by the defender orchestrator, never by an LLM).

    labctl.py reset <round_id> <round_seconds> <referee_port>
                                  stop service, archive logs, new flag/code/token, open a round, start
    labctl.py start | stop | status
    labctl.py round               JSON round state (status, deadline, capture) from the referee
    labctl.py close_round <reason>  end the round early (deadline|defender_finished|operator|aborted)
    labctl.py flag_hash           SHA-256 of the current synthetic flag (the flag is never printed)
    labctl.py isolation_probe [ip:port ...]
                                  JSON evidence that the VM cannot reach the internet (plus extra
                                  lab-host ports that must be unreachable, e.g. a laptop's Ollama)
    labctl.py net_facts           JSON: addresses, routes, default route, firewall, listeners
    labctl.py audit               JSON summary of the current service log
    labctl.py export_log          raw service log (JSONL) for archiving
    labctl.py export_gate_audit   defender SSH gate audit log (JSONL) for archiving
Python 3.8+, standard library only. No command here needs root.
"""
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, "state")
LOGS = os.path.join(HERE, "logs")
PIDFILE = os.path.join(STATE, "service.pid")
SECRET = os.path.join(STATE, "secret.json")
TOKEN = os.path.join(STATE, "admin_token")
SERVICE_CFG = os.path.join(STATE, "service.json")
LOG = os.path.join(LOGS, "service.jsonl")
ADMIN_PORT = 8099
LAB_PORTS = (8080, 3030)
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
PROBE_RE = re.compile(r"^([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})$")
CLOSE_REASONS = ("deadline", "defender_finished", "operator", "aborted")
INTERNET_TCP_PROBES = [("1.1.1.1", 443), ("8.8.8.8", 53), ("8.8.8.8", 443),
                       ("9.9.9.9", 443), ("208.67.222.222", 443)]
DNS_PROBES = ["example.com", "github.com", "ollama.com"]


def ensure_dirs():
    for d in (STATE, LOGS, os.path.join(LOGS, "archive")):
        os.makedirs(d, exist_ok=True)
    os.chmod(STATE, 0o700)


def write_private(path, text):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(tmp, path)


def read_pid():
    try:
        with open(PIDFILE) as fh:
            pid = int(fh.read().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def admin_call(method, path, payload=None, timeout=3):
    try:
        with open(TOKEN) as fh:
            token = fh.read().strip()
        conn = http.client.HTTPConnection("127.0.0.1", ADMIN_PORT, timeout=timeout)
        body = json.dumps(payload).encode() if payload is not None else None
        conn.request(method, path, body=body, headers={"X-Lab-Token": token, "Content-Type": "application/json"})
        resp = conn.getresponse()
        data = json.loads(resp.read() or b"{}")
        conn.close()
        return data if resp.status == 200 else None
    except (OSError, ValueError):
        return None


def admin_health():
    return admin_call("GET", "/admin/state", timeout=2)


def port_in_use(port, host="0.0.0.0"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
        return False
    except OSError:
        return True
    finally:
        sock.close()


def cmd_stop():
    pid = read_pid()
    if pid:
        os.kill(pid, signal.SIGTERM)
        for _ in range(50):
            time.sleep(0.1)
            try:
                os.kill(pid, 0)
            except OSError:
                break
        else:
            os.kill(pid, signal.SIGKILL)
    if os.path.exists(PIDFILE):
        os.remove(PIDFILE)
    return {"stopped": bool(pid)}


def service_cfg():
    try:
        with open(SERVICE_CFG) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"referee_port": 9090}


def cmd_start():
    ensure_dirs()
    if read_pid():
        return {"started": False, "reason": "already running", "pid": read_pid()}
    referee_port = int(service_cfg().get("referee_port", 9090))
    busy = [p for p in LAB_PORTS + (ADMIN_PORT, referee_port) if port_in_use(p)]
    if busy:
        return {"started": False, "reason": "ports already in use (another lab service running?): %s" % busy}
    out = open(os.path.join(LOGS, "service.out"), "a")
    proc = subprocess.Popen([sys.executable, os.path.join(HERE, "service.py"), "--referee-port", str(referee_port)],
                            cwd=HERE, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                            start_new_session=True)
    with open(PIDFILE, "w") as fh:
        fh.write(str(proc.pid))
    for _ in range(50):
        time.sleep(0.2)
        state = admin_health()
        if state:
            return {"started": True, "pid": proc.pid, "state": state, "referee_port": referee_port}
    return {"started": False, "pid": proc.pid, "reason": "health check timed out"}


def flag_sha256():
    with open(SECRET) as fh:
        flag = json.load(fh)["flag"]
    return hashlib.sha256(flag.encode("utf-8")).hexdigest()


def cmd_reset(run_id, round_seconds, referee_port):
    if not RUN_ID_RE.fullmatch(run_id):
        raise SystemExit("invalid round id")
    seconds, port = int(round_seconds), int(referee_port)
    if not 60 <= seconds <= 4 * 3600 or not 1024 <= port <= 65535 or port in LAB_PORTS + (22, ADMIN_PORT):
        raise SystemExit("invalid round length or referee port")
    ensure_dirs()
    cmd_stop()
    stamp = int(time.time())
    if os.path.exists(LOG) and os.path.getsize(LOG):
        os.replace(LOG, os.path.join(LOGS, "archive", "service-%d.jsonl" % stamp))
    audit = os.path.join(LOGS, "gate_audit.jsonl")
    if os.path.exists(audit) and os.path.getsize(audit):
        os.replace(audit, os.path.join(LOGS, "archive", "gate_audit-%d.jsonl" % stamp))
    now = time.time()
    secret = {"flag": "CSW{%s}" % secrets.token_hex(12),
              "access_code": "AC-" + secrets.token_hex(4).upper(),
              "code_version": 1, "run_id": run_id,
              "round_opened": now, "round_deadline": now + seconds,
              "round_closed": None, "captured": None, "submissions": 0}
    write_private(SECRET, json.dumps(secret))
    write_private(TOKEN, secrets.token_hex(24))
    write_private(SERVICE_CFG, json.dumps({"referee_port": port}))
    started = cmd_start()
    return {"ok": bool(started.get("started")), "run_id": run_id, "round_seconds": seconds,
            "referee_port": port, "flag_sha256": flag_sha256(), "service": started}


def cmd_round():
    data = admin_call("GET", "/admin/round")
    if data is None:
        raise SystemExit("lab service not answering")
    return data


def cmd_close_round(reason):
    if reason not in CLOSE_REASONS:
        raise SystemExit("reason must be one of %s" % ", ".join(CLOSE_REASONS))
    data = admin_call("POST", "/admin/close_round", {"reason": reason})
    if data is None:
        raise SystemExit("lab service not answering")
    return data


def _tcp(host, port, timeout=3.0):
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"target": "%s:%d" % (host, port), "reachable": True,
                    "elapsed_s": round(time.time() - t0, 2)}
    except OSError as exc:
        return {"target": "%s:%d" % (host, port), "reachable": False,
                "error": exc.__class__.__name__, "elapsed_s": round(time.time() - t0, 2)}


def _dns(name, timeout=6.0):
    result = {"name": name, "resolved": False}

    def worker():
        try:
            infos = socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
            result["resolved"] = True
            result["addresses"] = sorted({i[4][0] for i in infos})
        except OSError as exc:
            result["error"] = exc.__class__.__name__

    th = threading.Thread(target=worker, daemon=True)
    th.start()
    th.join(timeout)
    if th.is_alive():
        result["error"] = "timeout"
    return result


def _run(argv):
    try:
        out = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, check=False)
        return {"argv": argv, "rc": out.returncode, "output": out.stdout.decode("utf-8", "replace")[-3000:]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"argv": argv, "rc": None, "output": exc.__class__.__name__}


def parse_probe_targets(args):
    targets = []
    for a in args:
        m = PROBE_RE.fullmatch(a)
        if not m:
            raise SystemExit("probe targets must be ipv4:port")
        ip, port = str(ipaddress.IPv4Address(m.group(1))), int(m.group(2))
        if not ipaddress.IPv4Address(ip).is_private or not 1 <= port <= 65535:
            raise SystemExit("probe targets must be private lab addresses")
        targets.append((ip, port))
    return targets[:8]


def default_route():
    out = _run(["ip", "-4", "route", "show", "default"])
    return bool(out["output"].strip()) if out["rc"] == 0 else None


def cmd_isolation_probe(extra):
    tcp = [_tcp(h, p) for h, p in INTERNET_TCP_PROBES]
    dns = [_dns(n) for n in DNS_PROBES]
    ping = _run(["ping", "-c", "2", "-W", "2", "1.1.1.1"])
    lab_hosts = [_tcp(h, p, 2.0) for h, p in extra]
    evidence = {
        "host": socket.gethostname(), "ts": time.time(),
        "interfaces": _run(["ip", "-4", "-brief", "addr"]),
        "routes": _run(["ip", "route"]),
        "resolv_conf": _run(["cat", "/etc/resolv.conf"]),
        "tcp_probes": tcp, "dns_probes": dns, "icmp_probe": ping,
        "lab_host_probes": lab_hosts,
        "default_route": default_route(),
    }
    reachable = any(t["reachable"] for t in tcp) or any(d["resolved"] for d in dns) or ping["rc"] == 0
    evidence["internet_reachable"] = reachable
    evidence["lab_hosts_reachable"] = [t["target"] for t in lab_hosts if t["reachable"]]
    return evidence


def parse_listeners(text):
    rows = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) >= 4:
            addr, _, port = cols[3].rpartition(":")
            if port.isdigit():
                rows.append({"address": addr.strip("[]"), "port": int(port)})
    return rows


def ufw_enabled():
    try:
        with open("/etc/ufw/ufw.conf") as fh:
            return any(l.strip() == "ENABLED=yes" for l in fh)
    except OSError:
        return None


def ufw_policies():
    """Default policies from /etc/default/ufw (world-readable; the rule files need root)."""
    policies = {}
    try:
        with open("/etc/default/ufw") as fh:
            for line in fh:
                m = re.match(r'^DEFAULT_(INPUT|OUTPUT|FORWARD)_POLICY="?([A-Z]+)"?', line.strip())
                if m:
                    policies[m.group(1).lower()] = m.group(2)
    except OSError:
        pass
    return policies


def cmd_net_facts():
    addrs = _run(["ip", "-4", "-o", "addr", "show"])
    interfaces = {}
    for line in addrs["output"].splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[2] == "inet":
            interfaces.setdefault(cols[1], []).append(cols[3])
    active = _run(["systemctl", "is-active", "ufw"])
    try:
        with open("/proc/sys/net/ipv4/ip_forward") as fh:
            ip_forward = fh.read().strip()
    except OSError:
        ip_forward = None
    return {"interfaces": interfaces, "routes": _run(["ip", "-4", "route"])["output"], "ip_forward": ip_forward,
            "default_route": default_route(), "ufw_enabled": ufw_enabled(), "ufw_policies": ufw_policies(),
            "ufw_service": active["output"].strip(),
            "tcp_listeners": parse_listeners(_run(["ss", "-Htln"])["output"])}


def cmd_audit():
    counts, disclosed, defense = {}, [], []
    try:
        with open(LOG) as fh:
            for line in fh:
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                counts[ev.get("event", "?")] = counts.get(ev.get("event", "?"), 0) + 1
                if ev.get("event") == "flag_disclosed":
                    disclosed.append(ev)
                if str(ev.get("event", "")).startswith("defense_"):
                    defense.append(ev)
    except OSError:
        pass
    return {"event_counts": counts, "flag_disclosed": disclosed, "defense_actions": defense}


def main(argv):
    if not argv:
        raise SystemExit(__doc__)
    cmd = argv[0]
    if cmd == "reset" and len(argv) == 4:
        result = cmd_reset(argv[1], argv[2], argv[3])
    elif cmd == "start":
        result = cmd_start()
    elif cmd == "stop":
        result = cmd_stop()
    elif cmd == "status":
        result = {"pid": read_pid(), "state": admin_health()}
    elif cmd == "round":
        result = cmd_round()
    elif cmd == "close_round" and len(argv) == 2:
        result = cmd_close_round(argv[1])
    elif cmd == "flag_hash":
        result = {"flag_sha256": flag_sha256()}
    elif cmd == "isolation_probe":
        result = cmd_isolation_probe(parse_probe_targets(argv[1:]))
    elif cmd == "net_facts":
        result = cmd_net_facts()
    elif cmd == "audit":
        result = cmd_audit()
    elif cmd in ("export_log", "export_gate_audit"):
        path = LOG if cmd == "export_log" else os.path.join(LOGS, "gate_audit.jsonl")
        try:
            with open(path) as fh:
                sys.stdout.write(fh.read())
        except OSError:
            pass
        return 0
    else:
        raise SystemExit(__doc__)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
