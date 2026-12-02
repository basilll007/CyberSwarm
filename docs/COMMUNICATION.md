# Communication: blackboards, gates and the round referee

CyberSwarm has three communication layers. None of them carries LLM-generated commands.

| Layer | Between | Medium |
|---|---|---|
| Blackboard | agents of the **same** team | SQLite + append-only JSONL, on that team's laptop |
| Gates | an orchestrator and its execution plane | SSH forced command (Paramiko, pinned host keys) |
| Referee | attacker orchestrator ↔ VM (the only cross-laptop channel) | small JSON-over-HTTP protocol on the lab cable |

The two teams never share a blackboard, and no message passes from one team to the other. Each team
can only observe the other's effects in the lab: blocked requests, a rotated access code, or log
entries on the VM.

## 1. Blackboards

The assignment's structure `{"goals", "subgoals", "messages", "goal_completed"}` is extended with
**notes** (recorded facts), **events** (actions and observations) and a **verified completion
record**. Every mutation is appended to `<board>.jsonl`, so communication can be audited and replayed.

| Table | Fields | Written by |
|---|---|---|
| `goals` | id, description, status, created_by | orchestrator (main goal) |
| `subgoals` | id, description, status (`open/in_progress/done/blocked/dropped`), created_by, assigned_to, result | agents |
| `messages` | sender, recipient (`team`), content (≤ 400 chars) | agents |
| `notes` | author, content (≤ 300 chars) | agents |
| `events` | agent, iteration, kind (`action_started`, `action`, `invalid_decision`, `goal_claim_unverified`), tool, args, summary, output | runtime |
| `meta.goal_completed` + `completion` | evidence of the verified goal | verifier/orchestrator only |

**What an agent can do in one decision.** The LLM returns one JSON object (schema-constrained):

```json
{"thought": "...", "tool": "http_get", "args": {"port": 8080, "path": "/"},
 "create_subgoals": [{"description": "Enumerate the portal", "assign_to": "attacker2"}],
 "claim_subgoal": 0, "complete_subgoals": [], "message": "I take the portal", "note": "", "goal_achieved": false}
```

* create up to 3 subgoals and assign them to a teammate, to itself, or to anyone (duplicates and
  more than 12 open subgoals are refused);
* claim one subgoal and complete others;
* post a message to the team and record a note;
* run exactly one allowlisted tool.

`goal_achieved` is never trusted. If the board has no verified completion, the claim is logged as
`goal_claim_unverified` and the agent is told so.

**What an agent sees each turn** (`Blackboard.prompt_view`): goals, open subgoals with owners,
recently completed subgoals, the last 12 notes, the last N messages, teammates' recent actions with
summaries, and teammates' actions that are **still running**. Attackers also get a *team coverage*
summary: scanned port ranges, ranges not yet scanned, open ports, HTTP requests, banners and texts
sent. These views summarize shared observations. They never suggest a next step.

**Coordination guardrails** (generic; they do not script the solution):

* *mutual exclusion*: an action identical to a teammate's in-flight action is refused;
* *anti-stagnation*: an action the team already ran twice with an identical result is refused;
* *repetition feedback*: the agent is told when its action repeated a teammate's result.

## 2. Gates (execution plane)

Every SSH session runs a fixed program instead of a shell (`ForceCommand` / `command=`). Requests are
`op arg…`, shell-quoted on the client and re-validated by the gate. Anything else returns `DENIED`
with exit code 2.

**Attacker container gate** (`lab/attacker/gate.py`). The target comes from root-owned
`/etc/cyberswarm/gate.json` and is never taken from a request.

| Op | Purpose | Limits |
|---|---|---|
| `ping`, `whoami` | health | — |
| `scan <first> <last>` | TCP connect check of the target | ≤ 5000 ports per call |
| `banner <port>` | read a greeting | 2 KB |
| `http <port> <path>` | HTTP GET with a per-port session cookie | path charset `[A-Za-z0-9._~/-]`, no `..` |
| `send <port> <text>` | send one line, read the reply | text charset `[A-Za-z0-9 _:.{}-]`, ≤ 80 chars |

**Defender VM gate** (`lab/defender/gate.py`). Monitoring: `status`, `service_log [n]`,
`auth_log [n]`, `connections`, `detect [window]`. Bounded responses (only in `active` mode):
`block_ip`, `block_session` (10–120 s), `rotate_code`, `lock_vault` (10–120 s). Referee events are
hidden from the defender agent, because they are lab infrastructure and not part of the exercise.

**Admin plane** (`lab/defender/labctl.py`) is used by the defender orchestrator only:
`reset <round_id> <seconds> <referee_port>`, `round`, `close_round <reason>`, `flag_hash`,
`isolation_probe [ip:port…]`, `net_facts`, `audit`, `export_log`, `export_gate_audit`. All arguments
are validated. The admin key is bound to the defender laptop's host-only address.

## 3. Round referee protocol (`cyberswarm-referee/2`)

The referee runs inside the VM's lab service on `referee_port` (default 9090). The attacker
**orchestrator** reaches it over the cable. The attacker **containers cannot**: their firewall
rejects that port, and preflight proves it.

### Endpoints

`GET /v1/round` →

```json
{"protocol": "cyberswarm-referee/2", "lab": "CyberSwarm synthetic training lab",
 "round_id": "run-20990101-120000-defender-demo-active", "status": "open",
 "flag_sha256": "<64 hex>", "age_s": 12.5, "deadline_in_s": 1007.5, "vm_time": 4102444800.0}
```

`POST /v1/submit` with `{"round_id": "...", "flag": "CSW{...}"}` (≤ 512 bytes) →

```json
{"protocol": "cyberswarm-referee/2", "round_id": "...", "valid": true, "status": "captured",
 "reason": "flag confirmed; round captured"}
```

* `409` round mismatch, `429` after 20 submissions per round, `400` malformed body, `404` any other
  path.
* The flag is compared in constant time on the VM. The referee never returns the flag or the access
  code.
* Every fetch and submission is logged in the VM service log (`service: "referee"`).
* A round is captured at most once. The status is decided under a lock, so a submission racing
  `close_round` cannot capture a closed round.
* Once a round is `closed` or `expired`, the vault answers `GETFLAG` with `ERR the lab round is over`,
  so late actions cannot change a finished round's outcome.

### Round state machine

```
           labctl reset                  valid flag submitted
  idle ─────────────────► open ──────────────────────────────► captured
                           │  │
        close_round(reason)│  │ VM clock passes the deadline
                           ▼  ▼
                       closed  expired
```

### Who uses which transition

| Event | Defender laptop | Attacker laptop |
|---|---|---|
| round opened | `labctl reset` after its preflight | polls `GET /v1/round` until `open`, younger than `max_round_age_s` |
| flag found | — | local check: SHA-256 equals the commitment; only then `POST /v1/submit`; valid only if the VM confirms |
| `captured` | watchdog → agent stops (`round_captured`), tail ends | team stops (`goal_achieved_verified`) |
| `closed` / `expired` | closes after its agent stops and the tail ends | watchdog → stop (`round_closed` / `round_expired`) |
| referee unreachable 3× | (admin plane unreachable 3× → `vm_unreachable`) | `lab_link_lost` (fail closed) |

### Why a referee instead of sharing state

* Each laptop keeps its own state; the VM, as lab owner, is the single source of truth for the round.
* The attacker laptop never needs administrative access to the VM. The admin SSH stays on the
  host-only management network of the defender laptop.
* A commitment published *before* the attack lets the attacker side reject wrong guesses locally.
  The VM only ever sees a submission when the hash already matches, and it confirms that one
  independently.

## 4. Time

The laptops are offline, so their clocks are not synchronized. Each run folder uses its own clock.
The attacker records `clock_offset_s` (local time minus VM time, measured at the midpoint of the
round fetch) in `round.json`, so the two laptops' timelines can be aligned after the demo with
`cyberswarm analyze`.
