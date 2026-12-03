# Defender laptop setup (Intel macOS) and safe Ubuntu VM deployment

Target: an Intel (x86_64) MacBook with VirtualBox 7.2, Ollama and uv. The VM is Ubuntu Server 24.04 LTS
**amd64**. Do everything marked **(online)** beforehand. The demonstration runs offline.

The VM gets two virtual NICs:

| Adapter | VirtualBox type | Purpose | Address (example) |
|---|---|---|---|
| 1 | Host-only network `cyberswarm-mgmt` | management: admin SSH + defender gate from this Mac only | `192.168.56.101/24` |
| 2 | Bridged → the **dedicated USB-C/Thunderbolt Ethernet adapter** | lab link: portal, vault, referee for the attacker laptop | `10.56.0.10/24` |

No NAT adapter, ever. The VM gets no gateway and no DNS, and its firewall forbids outbound
connections.

## 1. Software and downloads (online)

```bash
ollama pull llama3.2:3b
cd ~/CyberSwarm                               # clone or copy the repository here
uv sync --locked                              # the only step that downloads Python packages
uv run --offline --locked python -m cyberswarm version
```

Download the **Ubuntu Server 24.04.x LTS amd64** ISO and its `SHA256SUMS` from ubuntu.com, then
verify the ISO:

```bash
shasum -a 256 ubuntu-24.04.*-live-server-amd64.iso      # must equal the line in SHA256SUMS
```

## 2. Ollama on loopback only, and no SSH server on the Mac

* The Ollama app listens on `127.0.0.1` by default. Keep "Expose Ollama to the network" **off**, and do
  not set `OLLAMA_HOST=0.0.0.0`. Check that `launchctl getenv OLLAMA_HOST` prints nothing (or
  `127.0.0.1:11434`).
* System Settings → General → Sharing → **Remote Login: off**.

Verify:

```bash
netstat -an -p tcp | grep LISTEN | grep -E '\.11434|\.22 '   # expect only 127.0.0.1.11434
```

## 3. The lab link

**Classroom link: the Android hotspot** (WIRELESS_PROPOSAL.md). The hotspot checks
(`mode: two-node-wireless`) exist, but VM adapter 2 stays *not attached* until the validation in
WIRELESS_PROPOSAL.md §5 has passed. Also create the "CyberSwarm Wi-Fi" shortcut (WIRELESS_PROPOSAL.md §4). For now:

* find the Wi-Fi device: `networksetup -listallhardwareports` (usually `Wi-Fi` → `en0`);
* put that device name into `defender.vm.bridge_interface`;
* follow the validation in WIRELESS_PROPOSAL.md §5. Do **not** bridge the VM onto Wi-Fi before it
  passes.

**Fallback: a dedicated Ethernet adapter.** Plug in the adapter, then find its device name:

```bash
networksetup -listallhardwareports        # e.g.  Hardware Port: USB 10/100/1000 LAN  /  Device: en7  (on T2 Macs en5 is the internal link: never use it)
VBoxManage list bridgedifs | grep -E '^Name'
```

Give the Mac **no address** on the lab link. Only the VM is reachable there:

```bash
networksetup -setv4off "USB 10/100/1000 LAN"      # use the Hardware Port name from above
networksetup -setv6off "USB 10/100/1000 LAN"
```

Put the device name (e.g. `en7`) into `defender.vm.bridge_interface` in your config. Preflight
refuses a bridged adapter on any other device, and on Wi-Fi.

**Do not guess the device name.** Use the `Device:` line under the adapter's own `Hardware Port`,
and read it with the adapter plugged in. Device numbers vary between Macs. On Intel Macs with a T2
chip, `en5` usually exists *without* any adapter: it is the internal T2 host-controller link (MAC
`ac:de:48:00:11:22`, MTU 16000, not listed by `networksetup`). `Thunderbolt 1…4` (`en1`–`en4`) and
`Thunderbolt Bridge` (`bridge0`) are IP-over-Thunderbolt ports, not Ethernet adapters. Preflight's
`lab_nic_link` accepts only an `en<N>` device that is a hardware port, not Wi-Fi, Bluetooth,
Thunderbolt IP or a bridge member, and that has a real (globally administered) MAC address. It fails
closed when the adapter is missing. To see how preflight classifies every interface:

```bash
uv run --offline --locked python -c "from cyberswarm.hostchecks import HostProbes
for i in HostProbes().interfaces(): print(i['name'], i['physical_ethernet'], i['not_physical_reason'])"
```

## 4. Host-only management network

VirtualBox → File → Tools → **Network Manager** → Host-only Networks → Create:

* name `cyberswarm-mgmt`, mask `255.255.255.0`, lower bound `192.168.56.100`, upper bound `192.168.56.199`.

While a VM on that network is running, the Mac gets an address on it. With VirtualBox 7 on macOS
this is the network's **lower bound**, `192.168.56.100`, not `192.168.56.1`. Check it, and put it into
`defender.vm.host_mgmt_ip` **before** running `defender keys`: the admin key only accepts logins
from that address (`from=`). If you change it later, re-run `defender keys` and re-append
`vm_admin.authorized_line` to the VM's `authorized_keys`.

```bash
ifconfig | grep -B4 'inet 192.168.56.'
```

### Already have the VM?

If Ubuntu Server is installed and you can reach it over SSH on the host-only network, skip sections
5–6 and do only the following:

* **Second adapter, disconnected.** With the VM **powered off**, add the lab adapter as *not attached*,
  with its virtual cable unplugged. The VM then has `enp0s8` for `vm_setup.sh`, but no path to any
  network:
  `VBoxManage modifyvm CyberSwarm-Defender --nic2 null --cableconnected2 off`.
  Make sure no adapter is NAT: `VBoxManage showvminfo CyberSwarm-Defender --machinereadable | grep -E '^(nic|cableconnected)'`.
  Attach it to the lab link only after WIRELESS_PROPOSAL.md §5 passes (Ethernet fallback: bridge it to
  the USB adapter).
* **Management address.** Keeping the address the VM has now is simplest. Put it in `mgmt_ip` and
  `vm_setup.sh` makes it static. To confirm it is stable, reboot the VM once afterwards
  (`VBoxManage controlvm CyberSwarm-Defender acpipowerbutton`, start it again) and check that
  `ssh <user>@<mgmt_ip>` still works. Do not attach other VMs to the same host-only network: its DHCP
  server could hand them the same address. To move to another address (e.g. `.101`), run `vm_setup.sh` with
  `--mgmt-ip` **in the VirtualBox console window**: over SSH the script refuses, because the session
  would drop half-way. Afterwards `ssh` to the new address once (to record its host key) and run
  `defender deploy` again.
* **User name.** Set `defender.vm.user` and `defender.vm.lab_dir` (`/home/<user>/cyberswarm-lab-v2`)
  to your VM user.

## 5. Create the VM (once)

With the GUI: New → name `CyberSwarm-Defender`, type Linux / Ubuntu (64-bit), 2 CPUs, 2048 MB RAM,
20 GB disk, the verified ISO. Then go to Settings → Network:

* Adapter 1 → Host-only Network `cyberswarm-mgmt`;
* Adapter 2 → Bridged Adapter → your lab NIC (e.g. `en7`; never `en5` on a T2 Mac unless `networksetup` lists it as the adapter), Promiscuous Mode **Deny**, Cable Connected;
* Adapters 3 and 4 → disabled.

Also set shared clipboard and drag-and-drop to Disabled.

The same thing with `VBoxManage` (replace the ISO path and the bridged adapter name):

```bash
VM=CyberSwarm-Defender
VBoxManage createvm --name "$VM" --ostype Ubuntu_64 --register
VBoxManage modifyvm "$VM" --memory 2048 --cpus 2 \
  --nic1 hostonlynet --host-only-net1 cyberswarm-mgmt \
  --nic2 bridged --bridgeadapter2 "en7: USB 10/100/1000 LAN" --nicpromisc2 deny --cableconnected2 on \
  --nic3 none --nic4 none --clipboard-mode disabled --drag-and-drop disabled
VBoxManage createmedium disk --filename "$HOME/VirtualBox VMs/$VM/$VM.vdi" --size 20480
VBoxManage storagectl "$VM" --name SATA --add sata --controller IntelAhci
VBoxManage storageattach "$VM" --storagectl SATA --port 0 --device 0 --type hdd --medium "$HOME/VirtualBox VMs/$VM/$VM.vdi"
VBoxManage storageattach "$VM" --storagectl SATA --port 1 --device 0 --type dvddrive --medium ~/Downloads/ubuntu-24.04.3-live-server-amd64.iso
VBoxManage startvm "$VM"
```

If you keep other VMs (for example a course VM), add their names to `defender.protected_vms`.
CyberSwarm then refuses to use them, and it only ever *reads* VM information.

## 6. Install Ubuntu Server (offline install from the ISO)

In the installer:

* **Network:** set adapter 1 (`enp0s3`) to *Manual*: subnet `192.168.56.0/24`, address
  `192.168.56.101`, **gateway empty, name servers empty**. Leave adapter 2 (`enp0s8`) *disabled*.
* **Proxy / mirror:** leave empty. The installer reports that no network is available; continue
  without updates.
* **Profile:** server name `cyberswarm-defender`, user `labadmin`, and a strong password that you
  type yourself and do not store in any file.
* **SSH:** tick *Install OpenSSH server*. Do not import keys. No snaps.

Reboot, remove the ISO (Devices → Optical Drives → remove disk) and log in on the console once.

## 7. CyberSwarm on the Mac: config, keys, deployment

```bash
cd ~/CyberSwarm
uv run python -m cyberswarm init defender          # config/defender.yaml (git-ignored)
open -e config/defender.yaml                       # bridge_interface, host_mgmt_ip, user, lab_dir
ssh labadmin@192.168.56.101                        # FIRST login: compare the fingerprint with the VM console:
                                                   #   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
exit
uv run python -m cyberswarm defender keys          # keys encrypted; the wrapping key goes into the login Keychain
```

`defender keys` prints a one-time command that appends the admin public key to the VM's
`authorized_keys`. Run it, and type the VM password yourself. The key is bound to the Mac's host-only
address (`from=`). Then deploy:

```bash
uv run python -m cyberswarm defender deploy        # pins the VM host key, uploads service/gate/labctl/vm_setup.sh,
                                                   # installs the restricted defender-agent key (forced command)
```

macOS may ask once whether Python may use the "CyberSwarm" Keychain item. Choose **Always Allow**,
so that no prompt interrupts a demonstration.

## 8. Harden the VM (once, inside the VM, with sudo)

Open the VM's console window and check the interface names with `ip -br link`. Do a dry run first,
then apply:

```bash
sudo bash ~/cyberswarm-lab-v2/vm_setup.sh --mgmt-if enp0s3 --lab-if enp0s8 --lab-ip 10.56.0.10/24 --dry-run
sudo bash ~/cyberswarm-lab-v2/vm_setup.sh --mgmt-if enp0s3 --lab-if enp0s8 --lab-ip 10.56.0.10/24 --disable-password-ssh
```

The script:

* writes static addresses with no gateway and no DNS, and moves the old netplan files to a backup
  folder;
* sets ufw to `reject incoming`, `deny outgoing` and `deny routed`, and allows SSH only on the
  management NIC and ports 8080/3030/9090 only on the lab NIC;
* adds an sshd drop-in (no root login, no forwarding, and no passwords once the admin key is
  installed).

It refuses non-private addresses.

Optional: take a snapshot so the VM can be reset before each class:
`VBoxManage snapshot CyberSwarm-Defender take clean-v2`.

## 9. Verify

Without the other laptop, check the defender's software stack and the VM:

```bash
uv run --locked python -m pytest -q                      # unit tests
uv run --locked python -m pytest -m local_llm -q -s      # real local LLM → defender agent → blackboard → logs → dashboard (no VM)
uv run --locked python -m pytest -m defender_node -q     # this Mac's Ollama, the VM gate over SSH, VM isolation
```

With the cable connected to the powered-on attacker laptop (the lab NIC needs a link), run:

```bash
uv run --offline --locked python -m cyberswarm defender preflight
```

Expected result: every critical check `PASS`. `lab_nic_unaddressed` should also pass (the Mac has no
lab address).

## Expected performance

The user-measured inference speed of `llama3.2:3b` on this Mac's CPU is about 17 tokens/s, so a
defender decision takes far longer than an attacker decision on the GPU laptop. The defender's LLM
timeout is set to 300 s in the example configuration. The round stays open for
`time_limit_s + round_grace_s`, and both teams stop on their own budgets.

## Troubleshooting

| Preflight check | Typical cause | Fix |
|---|---|---|
| `lab_nic_link` FAIL | cable unplugged / other laptop off / wrong `bridge_interface` | check the cable and `networksetup -listallhardwareports` |
| `lab_nic_link` FAIL: *internal T2 link*, *Thunderbolt N port*, *not a hardware network port*, *not found* | `bridge_interface` is not the Ethernet adapter, or the adapter is unplugged | plug in the adapter, read its `Device:` from `networksetup -listallhardwareports`, update the config |
| `vm_virtual_nics_isolated` FAIL: *bridged lab NIC refused* | the VM is bridged onto a non-Ethernet device (e.g. `en5` on a T2 Mac) | power the VM off and bridge adapter 2 onto the real Ethernet adapter (section 5) |
| `vm_virtual_nics_isolated` FAIL | NAT adapter present, or bridged onto Wi-Fi or the wrong NIC | fix the adapters (section 5) |
| `vm_network_locked_down` FAIL | default route present, lab address missing, ufw disabled | rerun `vm_setup.sh` (section 8) |
| `vm_isolation_probe` FAIL | VM reaches the internet or a laptop's Ollama | remove the NAT adapter; check both Ollama bindings |
| `vm_admin_plane` FAIL | admin key missing, wrong `host_mgmt_ip`, or host key not pinned | section 7 |
| `vm_virtual_nics_isolated` FAIL on `nic1` | adapter 1 is not on `defender.vm.mgmt_network`, or that host-only network is disabled, has a different mask/range than `mgmt_subnet`, overlaps another host-only network, or its cable is disconnected | fix the network in the Network Manager (section 4) or the adapter (section 5) |
| `vm_network_locked_down` FAIL: *route*/*forwarding* | the VM has a gateway route, a route outside the management/lab subnets, or IPv4 forwarding on | rerun `vm_setup.sh` (section 8); check `ip -4 route` and `sysctl net.ipv4.ip_forward` in the VM |
| `host_ssh_server_off` FAIL | Remote Login on | System Settings → Sharing |
| Keychain prompt during a run | Python not yet allowed to read the item | run `defender preflight` once and choose *Always Allow* |
| Cable has link but the attacker laptop cannot reach `10.56.0.10` | some macOS/VirtualBox combinations only bridge on an enabled NIC | set the lab NIC to *Manually* `10.56.0.2/24`, no router (`lab_nic_unaddressed` then warns); keep Remote Login off and the macOS firewall on |
