# Changelog

## 2.0.0 — two physical laptops, offline

* Independent **attacker** (Windows) and **defender** (Intel macOS) nodes. Each node has its own
  local LLM, blackboard, keys, run folder, dashboard and stopping criteria
  (`python -m cyberswarm attacker|defender …`).
* **Round referee** on the VM, the only cross-laptop channel. It publishes the SHA-256 commitment of
  the round's flag and confirms submissions on the VM. The attacker containers are firewalled from it.
* **Offline, fail-closed preflight for both laptops.** In two-node mode the following are critical:
  internet reachability, Wi-Fi, VPN/overlay tunnels, IP forwarding, laptop SSH servers and Ollama
  exposure beyond loopback. Plus attestation of the target, a check that the VM's admin SSH is
  unreachable over the lab cable, the VM NIC policy (bridged only onto the dedicated lab NIC), VM
  lockdown and VM isolation probes.
* **Cross-platform keystore.** DPAPI on Windows; AES-256-GCM with the wrapping key in the macOS
  Keychain. Keys and pinned host keys live outside the repository.
* **`vm_setup.sh`**: a one-time, operator-run hardening of the Ubuntu VM (static addresses with no
  route or DNS; ufw that rejects inbound, denies outbound and separates SSH from the lab ports; an
  sshd drop-in).
* **Reproducible environment** with `uv` and `uv.lock` for win32, darwin and linux. `cryptography`
  is pinned to 48.0.1, the newest release with an Intel-macOS wheel.
* **Strict configuration.** RFC 1918 lab networks only, loopback-only LLM endpoint, protected VMs,
  non-overlapping networks.
* **Tests.** The two orchestrators run concurrently in-process against the real lab service; preflight
  logic is tested with simulated hosts; OS parsers with recorded output; a lockfile wheel check;
  a publication audit. Live tests sit behind the `attacker_node`, `defender_node` and `two_node`
  markers.
* **Unchanged:** agent loop (except that a decision arriving after a stop is discarded), tools and allowlists, gates' operations, blackboard structure and
  guardrails, and the synthetic game content: portal pages, vault banner and hint chain are
  byte-identical to v1 (pinned by a test). The only game-visible addition is that the vault
  answers `ERR the lab round is over` once a round is closed or has expired.

## 1.0.0 — single Windows host

The original implementation, with 10 reported `llama3.2:3b` runs (see `docs/FINDINGS_V1.md`).
