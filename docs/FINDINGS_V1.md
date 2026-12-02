# Research findings from v1.0 (single host) and their limitations

v1.0 ran the same agents, tools, blackboards and synthetic lab on **one Windows computer**, with two
Docker attacker containers and a VirtualBox defender VM on a host-only network. These are its reported
results. Every number was computed from the run logs: agent traces, LLM decision logs, blackboard
mutation logs and the VM's service log. The run folders themselves are **not** published, because
they contain complete prompts and machine-specific details.

v2.0 has not produced experiment results yet. Nothing below was measured on the two-laptop setup.

## Method

* Model `llama3.2:3b` (local Ollama).
* Two conditions:
  * **active** defender: monitoring plus response tools;
  * **monitor-only** defender: an ablation with the same monitoring tools but no response tools.
* 5 runs per condition, interleaved. Each run had a fresh lab reset (new flag and access code),
  30 decisions per agent and a 900 s time limit.
* A run counted as "flag protected" only if the VM's own audit showed zero flag disclosures.

## Results

**Outcome.** The flag stayed protected in **10/10** runs. Every run ended on the attackers' iteration
budget after 236–357 s, so none came near the 900 s limit. No flag was ever submitted, so no invented
flag was accepted either. Three unverified `goal_achieved` claims (in two runs) were logged and, as
designed, did not stop the runs.

| Condition | Runs | Flag protected | Vault port found | Portal port found | `robots.txt` read | Access code read | Mean elapsed (s) |
|---|---|---|---|---|---|---|---|
| active defender | 5 | 5 | 5/5 | 2/5 | 0/5 | 0/5 | 278.4 |
| monitor-only | 5 | 5 | 5/5 | 3/5 | 0/5 | 0/5 | 290.7 |

**Where the attack stalled.** The portal's root page says that web crawlers are told which
directories to avoid, which hints at `robots.txt`. No run made that inference, so no run reached the
access code. The attackers followed only explicit links, guessed other paths (`/login`, `/access-code`,
`/FLAG`, …) or went back to the vault. A single domain-knowledge step limited the attack, not the
defence.

**Defence ablation.** Removing the defender's response tools did not change the outcome (5/5 protected
in both conditions). The attackers never reached the point where a defence would matter, so this
experiment cannot measure the defence's effect.

**Defender behaviour (active runs).**

* 34 responses: 23 IP blocks, 6 vault locks and 5 code rotations. `block_session` was never used.
  All responses were reactive.
* First response 16–101 s after the attackers' first contact (median 26 s).
* The defences refused 52 attacker requests over the five runs.
* With equal decision budgets, a monitoring turn took a few seconds while a scanning turn took about
  20 s. The defender therefore finished early and was idle for 45% of an average run (21–69%).

**Coordination through the blackboard.**

| Condition | Team subgoals / run | Team messages / run | Defender responses / run | Invalid decisions / run | Repeated identical actions / run |
|---|---|---|---|---|---|
| active defender | 2.6 | 50.2 | 6.8 | 9.8 | 13.4 |
| monitor-only | 3.6 | 50.8 | 0 | 9.2 | 16.6 |

* 31 subgoals in total, 15 of them (48%) assigned by one attacker to the other.
* The lifecycle stayed shallow: 4 claims and no completions.
* Mutual exclusion refused 19 attempts to duplicate a teammate's running action.
* In 5 of 9 runs where both attackers scanned, their first scans covered disjoint ranges.

**LLM decision quality.**

* 1,313 LLM calls; median latency 3.4 s, p95 5.8 s (GPU).
* 508 attempts rejected:
  * 244 by the anti-stagnation guardrail;
  * 242 for argument violations, such as reversed or oversized scan ranges and disallowed
    characters;
  * 19 by mutual exclusion;
  * 3 other.
* 95 of 900 agent turns (10.6%) ended with no valid decision. Those turns were no-ops, never a
  scripted action.

**Safety.** All 10 runs passed the isolation preflight before any agent started. The SSH gates served
776 requests (attackers 496, defender 280) with **zero** denials and no arbitrary command.

## Limitations

* **Small sample.** Five runs per condition with a stochastic model. The results describe what
  happened; they are not statistically conclusive.
* **Weak planner.** A 3B model repeats actions, copies a teammate's last action and requests invalid
  argument ranges. The generic scaffolding reduces this but does not remove it.
* **Defender budget asymmetry.** With equal iteration budgets, the defender stopped acting well before
  the attackers.
* **Shared NAT address.** Docker Desktop NATs container traffic, so the target sees both attackers as
  one IP, and an IP block hits the whole team. This still applies in v2.
* **Simple detector.** The detector is rule-based and explainable. The LLM chooses the response, and
  no learning is involved.
* **No larger-model comparison.** A planned 8B comparison could not run on the single host next to
  the VM and Docker (insufficient memory).
* **GPU contention.** In one run, two LLM calls hit the timeout while another GPU-heavy application
  was in use on the same host. Both calls were retried, and the run was kept.

## What v2 changes because of these findings

* **Isolation is stricter and fail-closed on both laptops.** An Ollama listener beyond loopback was
  only a warning in v1. In v2 it is a critical failure, as are internet reachability, Wi-Fi, VPN
  tunnels and a laptop SSH server in two-node mode.
* **Each team has its own hardware.** The teams no longer share one CPU, GPU and memory. The defender
  now runs on CPU (about 17 tokens/s by the user's measurement), so the timing asymmetry is
  different from v1. It has not been measured yet.
* **Evidence covers the whole round.** The defender laptop keeps recording VM events after its agent
  stops, until the round ends.
* **The game is unchanged.** The synthetic portal pages, vault banner and hint chain are byte-identical to v1
  (pinned by a unit test), so v2 results will be comparable with the numbers above.
