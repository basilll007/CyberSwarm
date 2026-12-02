#!/usr/bin/env bash
# CyberSwarm v2 - DEFENDER laptop classroom launcher (macOS; also works on Linux).
#
#   1. checks that the defender VM is running (or starts it headless with --start-vm)
#   2. opens the defender dashboard on http://127.0.0.1:8501
#   3. runs the defender: offline preflight -> lab reset + new round -> defender agent -> evidence
#      (aborts automatically, with no agent started, if any critical isolation check fails)
#
# Usage: scripts/defender_demo.sh [--start-vm] [--mode active|monitor] [--max-iterations N]
#                                 [--time-limit S] [--dashboard-only] [--dev]
# Start this laptop FIRST: it opens the round that the attacker laptop waits for.
set -euo pipefail
cd "$(dirname "$0")/.."

MODE=active ITER=30 LIMIT=900 START_VM=0 DASH_ONLY=0 DEV_FLAG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --start-vm) START_VM=1; shift ;;
    --mode) MODE="$2"; shift 2 ;;
    --max-iterations) ITER="$2"; shift 2 ;;
    --time-limit) LIMIT="$2"; shift 2 ;;
    --dashboard-only) DASH_ONLY=1; shift ;;
    --dev) DEV_FLAG="--dev"; shift ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
done
case "$MODE" in active|monitor) ;; *) echo "--mode must be active or monitor" >&2; exit 1 ;; esac

command -v uv >/dev/null 2>&1 || { echo "uv was not found on PATH" >&2; exit 1; }
[ -f config/defender.yaml ] || { echo "config/defender.yaml is missing - run: uv run python -m cyberswarm init defender" >&2; exit 1; }
UV="uv run --offline --locked python"

if [ "$DASH_ONLY" = 0 ]; then
  VM_NAME="$($UV -c "from cyberswarm.config import load_config; print(load_config(role='defender').defender.vm.name)")"
  VBOX="$(command -v VBoxManage || echo /Applications/VirtualBox.app/Contents/MacOS/VBoxManage)"
  STATE="$("$VBOX" showvminfo "$VM_NAME" --machinereadable | sed -n 's/^VMState="\(.*\)"$/\1/p')"
  if [ "$STATE" != "running" ]; then
    if [ "$START_VM" = 1 ]; then
      echo "[1/3] Starting VM '$VM_NAME' headless (no settings are changed) ..."
      "$VBOX" startvm "$VM_NAME" --type headless
      echo "      waiting 60 s for Ubuntu to boot"; sleep 60
    else
      echo "VM '$VM_NAME' is '$STATE'. Start it in VirtualBox, or re-run with --start-vm." >&2; exit 1
    fi
  else
    echo "[1/3] VM '$VM_NAME' is running"
  fi
fi

echo "[2/3] Starting the defender dashboard on http://127.0.0.1:8501 ..."
$UV -m cyberswarm defender dashboard >"${TMPDIR:-/tmp}/cyberswarm-dashboard.log" 2>&1 &
DASH=$!
sleep 6
(open "http://127.0.0.1:8501" 2>/dev/null || xdg-open "http://127.0.0.1:8501" 2>/dev/null) || true

if [ "$DASH_ONLY" = 0 ]; then
  echo "[3/3] Preflight, lab reset, round, defender agent (mode=$MODE, $ITER iterations, $LIMIT s) ..."
  set +e
  # shellcheck disable=SC2086
  $UV -m cyberswarm defender run --defender-mode "$MODE" --max-iterations "$ITER" --time-limit "$LIMIT" \
      --tag "demo-$MODE" $DEV_FLAG
  RC=$?
  set -e
  [ "$RC" -eq 2 ] && echo "Run aborted: preflight failed. No agent was started and no round was opened." >&2
fi
echo "The dashboard is still running (pid $DASH). Stop it with: kill $DASH"
