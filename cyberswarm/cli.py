"""Command line interface.

    python -m cyberswarm init attacker|defender            create config/<role>.yaml from the example
    python -m cyberswarm attacker <command> [options]       Windows attacker laptop
    python -m cyberswarm defender <command> [options]       macOS defender laptop
    python -m cyberswarm analyze --attacker-run A --defender-run D
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import __version__
from .config import CONFIG_DIR, PROJECT_ROOT, Config, load_config


def _cfg(args):
    """Load the role's config and apply CLI overrides, then re-validate everything (an override can
    never bypass a validator, e.g. a negative time limit or an excessive iteration budget)."""
    cfg = load_config(args.config, role=args.role)
    data = cfg.model_dump(by_alias=True)
    for key in ("max_iterations", "time_limit_s", "defender_mode", "step_delay_s"):
        val = getattr(args, key, None)
        if val is not None:
            data["simulation"][key] = val
    if getattr(args, "model", None):
        data["llm"]["model"] = args.model
    return Config.model_validate(data)


def _config_path(args) -> Path:
    return Path(args.config) if args.config else CONFIG_DIR / f"{args.role}.yaml"


# ================================================================== shared
def cmd_init(args):
    src, dst = CONFIG_DIR / f"{args.init_role}.example.yaml", CONFIG_DIR / f"{args.init_role}.yaml"
    if dst.exists() and not args.force:
        print(f"{dst} already exists (use --force to overwrite)")
        return 1
    shutil.copyfile(src, dst)
    load_config(dst, role=args.init_role)
    print(f"created {dst} - review the addresses before the first run")
    return 0


def cmd_preflight(args):
    from .preflight import print_report, write_evidence
    cfg = _cfg(args)
    if args.role == "attacker":
        from .attacker_lab import AttackerLab
        from .preflight import AttackerPreflight
        lab = AttackerLab(cfg)
        report = AttackerPreflight(cfg, lab).run()
    else:
        from .defender_lab import DefenderLab
        from .preflight import DefenderPreflight
        lab = DefenderLab(cfg)
        report = DefenderPreflight(cfg, lab).run()
    out = cfg.experiments_dir / "preflight" / f"{args.role}-{time.strftime('%Y%m%d-%H%M%S')}"
    write_evidence(report, [out])
    print_report(report)
    print("evidence:", out)
    lab.close()
    return 0 if report["passed"] else 2


def cmd_dashboard(args):
    cfg = _cfg(args)
    env = dict(os.environ, CYBERSWARM_ROLE=args.role, CYBERSWARM_EXPERIMENTS_DIR=str(cfg.experiments_dir))
    app = PROJECT_ROOT / "dashboard" / "app.py"
    return subprocess.call([sys.executable, "-m", "streamlit", "run", str(app), "--server.address", "127.0.0.1",
                            "--server.port", str(args.port), "--browser.gatherUsageStats", "false",
                            "--server.headless", "true"], env=env, cwd=str(PROJECT_ROOT))


# ================================================================ attacker
def cmd_a_keys(args):
    from .attacker_lab import AttackerLab
    cfg = _cfg(args)
    for name, pub in AttackerLab(cfg).ensure_keys().items():
        parts = pub.split()
        print(f"{name:10s} {parts[0]} {parts[1][:20]}... {parts[-1]}")
    print("private keys are stored OS-protected in", cfg.secrets_dir)
    return 0


def cmd_a_lab_up(args):
    from .attacker_lab import AttackerLab
    lab = AttackerLab(_cfg(args))
    print(lab.lab_up(build=not args.no_build)[-2000:])
    for n in lab.acfg.nodes:
        print(n.container, json.dumps(lab.container_state(n.container)))
    return 0


def cmd_a_lab_down(args):
    from .attacker_lab import AttackerLab
    print(AttackerLab(_cfg(args)).lab_down())
    return 0


def cmd_a_status(args):
    from .attacker_lab import AttackerLab
    from .preflight import AttackerPreflight
    cfg = _cfg(args)
    lab = AttackerLab(cfg)
    for n in lab.acfg.nodes:
        st = lab.container_state(n.container)
        print(f"{n.container}: {st.get('status', 'missing')}")
    blockers = AttackerPreflight(cfg, lab).isolation_blockers()
    if blockers:  # same rule as preflight: no packet toward the target before the laptop is isolated
        print(f"referee not contacted: {', '.join(blockers)} must pass first (see 'attacker preflight')")
        return 0
    try:
        r = lab.referee().round()
        print(f"referee {lab.net.target_ip}:{lab.net.referee_port}: round {r.round_id or '-'} status {r.status} "
              f"(age {r.age_s:.0f}s, {r.deadline_in_s:.0f}s left)")
    except Exception as exc:
        print(f"referee unreachable: {exc}")
    return 0


def cmd_a_run(args):
    from .attacker_node import AttackerNode, NoRound, PreflightFailed
    cfg = _cfg(args)
    try:
        s = AttackerNode(cfg, config_path=_config_path(args)).run(tag=args.tag, subdir="dev_runs" if args.dev else "runs")
    except (PreflightFailed, NoRound) as exc:
        print("ABORTED:", exc)
        return 2
    print(json.dumps({k: s[k] for k in ("run_id", "round_id", "outcome", "stop_reason", "elapsed_s",
                                        "time_to_verified_flag_s", "flag_submissions")}, indent=1))
    return 0


# ================================================================ defender
def cmd_d_keys(args):
    from .defender_lab import DefenderLab
    cfg = _cfg(args)
    lab = DefenderLab(cfg)
    for name, pub in lab.ensure_keys().items():
        parts = pub.split()
        print(f"{name:15s} {parts[0]} {parts[1][:20]}... {parts[-1]}")
    line_file = cfg.secrets_dir / "vm_admin.authorized_line"
    vm = cfg.defender.vm
    print("\nprivate keys are stored encrypted in", cfg.secrets_dir)
    print("\nOne-time step (you type the VM password yourself):")
    print(f'  cat "{line_file}" | ssh {vm.user}@{vm.mgmt_ip} "umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys"')
    return 0


def cmd_d_deploy(args):
    from .defender_lab import DefenderLab
    lab = DefenderLab(_cfg(args))
    print("pinned VM host keys:", lab.pin_vm_host_key())
    print(json.dumps(lab.vm_facts(), indent=1))
    print(json.dumps(lab.deploy_vm(), indent=1))
    print("\nIf not done yet, harden the VM once (inside the VM, with sudo):")
    print(f"  sudo bash {lab.vm.lab_dir}/vm_setup.sh --mgmt-if <mgmt NIC> --lab-if <lab NIC> "
          f"--lab-ip {lab.net.target_ip}/{lab.net.subnet.split('/')[1]} --referee-port {lab.net.referee_port}")
    lab.close()
    return 0


def cmd_d_status(args):
    from .defender_lab import DefenderLab
    lab = DefenderLab(_cfg(args))
    try:
        print("VM state:", lab.vm_info().get("VMState"))
    except Exception as exc:
        print("VBoxManage:", exc)
    try:
        print("lab service:", json.dumps(lab.vm_status().get("state") or {}, indent=1)[:600])
        r = lab.vm_round()
        print(f"round {r.get('round_id')} status {r.get('status')} ({r.get('deadline_in_s')}s left)")
    except Exception as exc:
        print("admin plane:", exc)
    lab.close()
    return 0


def cmd_d_close(args):
    from .defender_lab import DefenderLab
    lab = DefenderLab(_cfg(args))
    print(json.dumps(lab.vm_close_round("operator")))
    lab.close()
    return 0


def cmd_d_run(args):
    from .defender_node import DefenderNode, PreflightFailed
    cfg = _cfg(args)
    try:
        s = DefenderNode(cfg, config_path=_config_path(args)).run(
            tag=args.tag, subdir="dev_runs" if args.dev else "runs", tail=not args.no_tail)
    except PreflightFailed as exc:
        print("ABORTED:", exc)
        return 2
    print(json.dumps({k: s[k] for k in ("run_id", "outcome", "round_status", "stop_reason", "elapsed_s")}, indent=1))
    return 0


# ================================================================= analyze
def cmd_analyze(args):
    from .analysis import merge_round
    res = merge_round(Path(args.attacker_run), Path(args.defender_run))
    text = json.dumps(res, indent=2)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print("written to", args.out)
    else:
        print(text)
    return 0 if res["consistent"] else 1


def _run_opts(p, defender: bool):
    p.add_argument("--max-iterations", dest="max_iterations", type=int)
    p.add_argument("--time-limit", dest="time_limit_s", type=float)
    p.add_argument("--step-delay", dest="step_delay_s", type=float)
    p.add_argument("--model")
    p.add_argument("--tag", default="")
    p.add_argument("--dev", action="store_true", help="store under experiments/dev_runs (never reported)")
    if defender:
        p.add_argument("--defender-mode", dest="defender_mode", choices=["active", "monitor"])
        p.add_argument("--no-tail", action="store_true",
                       help="close the round as soon as the defender agent stops (testing only)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cyberswarm", description=f"CyberSwarm {__version__} - two-laptop lab swarm")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("version").set_defaults(fn=lambda a: print(__version__) or 0)
    p = sub.add_parser("init", help="create config/<role>.yaml from the sanitized example")
    p.add_argument("init_role", choices=["attacker", "defender"])
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_init)

    for role, commands in (
        ("attacker", [("keys", cmd_a_keys, "generate OS-protected SSH keys for the attacker containers"),
                      ("lab-up", cmd_a_lab_up, "build/start the firewalled attacker containers"),
                      ("lab-down", cmd_a_lab_down, "stop the attacker containers"),
                      ("preflight", cmd_preflight, "offline isolation & readiness checks"),
                      ("status", cmd_a_status, "containers + referee round"),
                      ("run", cmd_a_run, "wait for a round, then run the attacker team"),
                      ("dashboard", cmd_dashboard, "local attacker dashboard (127.0.0.1)")]),
        ("defender", [("keys", cmd_d_keys, "generate encrypted SSH keys for the VM"),
                      ("deploy", cmd_d_deploy, "pin the VM host key; deploy service, gates, labctl, vm_setup.sh"),
                      ("preflight", cmd_preflight, "offline isolation & readiness checks"),
                      ("status", cmd_d_status, "VM, lab service and round state"),
                      ("close-round", cmd_d_close, "end the current round early"),
                      ("run", cmd_d_run, "open a round and run the defender agent"),
                      ("dashboard", cmd_dashboard, "local defender dashboard (127.0.0.1)")])):
        rp = sub.add_parser(role, help=f"{role} laptop commands")
        rp.add_argument("--config", default=None, help=f"path to the {role} config (default config/{role}.yaml)")
        rp.set_defaults(role=role)
        rsub = rp.add_subparsers(dest="action", required=True)
        for name, fn, helptext in commands:
            p = rsub.add_parser(name, help=helptext)
            if name == "run":
                _run_opts(p, role == "defender")
            if name == "lab-up":
                p.add_argument("--no-build", action="store_true")
            if name == "dashboard":
                p.add_argument("--port", type=int, default=8501)
            p.set_defaults(fn=fn)

    p = sub.add_parser("analyze", help="merge one round's attacker and defender run folders")
    p.add_argument("--attacker-run", required=True)
    p.add_argument("--defender-run", required=True)
    p.add_argument("--out")
    p.set_defaults(fn=cmd_analyze)
    args = ap.parse_args(argv)
    return args.fn(args) or 0


if __name__ == "__main__":
    sys.exit(main())
