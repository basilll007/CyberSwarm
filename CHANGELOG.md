# Changelog

## Unreleased — Intel-macOS defender fixes

* **Preflight: the lab NIC must be a physical Ethernet adapter.** On Intel Macs with a T2 chip, `en5`
  is the internal T2 host-controller link (`ac:de:48:00:11:22`). It is always up with "link" and no
  IPv4, so `lab_nic_link` used to PASS on it even with no Ethernet adapter attached. The macOS probe
  now records each interface's MAC address and bridge membership and marks an interface as
  `physical_ethernet` only if it is an `en<N>` device listed by `networksetup -listallhardwareports`,
  is not a Wi-Fi/Bluetooth/Thunderbolt-IP/bridge/iPhone port, is not a bridge member, is not the T2
  link and has a globally administered MAC. `lab_nic_link` fails closed on anything else, and on a
  missing or unknown classification. `vm_virtual_nics_isolated` also fails when a VM NIC is bridged
  onto such an interface. Windows and Linux probes set the same field conservatively.
* **Config:** `defender.vm.bridge_interface` rejects bridge, tunnel, Apple-internal and hypervisor
  device names (`bridge*`, `utun*`, `awdl*`, `anpi*`, `vmenet*`, `vboxnet*`, …).
* **VM NIC policy:** VirtualBox 7 on macOS reports host-only *network* adapters as
  `hostonlynetwork`. The documented setup was therefore refused by preflight. The value is accepted
  only together with a named `hostonly-network<N>`. NAT and other types are still refused.
* `scripts/defender_demo.sh` is executable (the runbook calls it directly).
* Regression tests in `test_hostchecks.py`, `test_preflight.py` and `test_config.py` use output
  recorded on an Intel T2 MacBook.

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
