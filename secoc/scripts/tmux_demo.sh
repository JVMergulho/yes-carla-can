#!/usr/bin/env bash
# =============================================================================
# tmux_demo.sh — set up the SecOC-lite demo in a tmux session.
# By DEFAULT it brings up CARLA (headless, via demo.sh); --no-carla keeps only the
# bus with the CAN log in a loop. Run on a Linux box with tmux, at the project root.
# PYTHON=... picks the interpreter (default: ~/venv/bin/python if present, else python3):
#
#     secoc/scripts/tmux_demo.sh                 # SecOC + CARLA headless (the "vel" window shows the speed)
#     secoc/scripts/tmux_demo.sh --no-carla      # bus only, no CARLA
#     secoc/scripts/tmux_demo.sh --passthrough   # no defense (baseline)
#     secoc/scripts/tmux_demo.sh --stop          # tear everything down
#
# Layout ("demo" window), following the frame path ecu -> bus -> car:
#   ┌───────────────────────────┬───────────────────────────┐
#   │ 0 vcan_ecu (before signing)   │ 1 vcan0 (bus)         │
#   ├───────────────────────────┼───────────────────────────┤
#   │ 2 vcan_car (car receives)     │ 3 gateway panel       │
#   ├───────────────────────────┴───────────────────────────┤
#   │ 4 attacker: command typed, press ENTER to attack      │
#   └───────────────────────────────────────────────────────┘
# "ids" window: the project's id_time IDS. "vel" window (CARLA only): vehicle
# speed. "shell" window: free (replay etc.).
# =============================================================================
set -euo pipefail

SESSION="${SESSION:-secoc}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
resolve_python() {  # PYTHON > active env > standard conda paths > conda env list > ~/venv > python3
    local env="${CONDA_ENV_NAME:-n4s_env}" p
    if [[ -n "${PYTHON:-}" ]]; then echo "${PYTHON}"; return; fi
    if [[ "${CONDA_DEFAULT_ENV:-}" == "${env}" && -x "${CONDA_PREFIX:-}/bin/python" ]]; then
        echo "${CONDA_PREFIX}/bin/python"; return
    fi
    for p in "$HOME/miniconda3" "$HOME/anaconda3" "$HOME/miniforge3" /opt/conda; do
        [[ -x "${p}/envs/${env}/bin/python" ]] && { echo "${p}/envs/${env}/bin/python"; return; }
    done
    p=$(conda env list 2>/dev/null | awk -v n="${env}" '$1==n {print $NF"/bin/python"}')
    [[ -n "${p}" && -x "${p}" ]] && { echo "${p}"; return; }
    [[ -x "$HOME/venv/bin/python" ]] && { echo "$HOME/venv/bin/python"; return; }
    command -v python3 || command -v python
}
PY="$(resolve_python)"
LOG="data/candump-2026-04-17_225932.log"
MODE_ARGS=()
ATTACH=1
CARLA=1

for arg in "$@"; do
    case "$arg" in
        --passthrough) MODE_ARGS+=(--passthrough) ;;
        --no-carla) CARLA=0 ;;
        --no-attach) ATTACH=0 ;;
        --stop)
            tmux kill-session -t "${SESSION}" 2>/dev/null || true
            "${REPO}/secoc/scripts/demo.sh" --stop
            exit 0 ;;
        -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
        *) echo "Unknown argument: $arg"; exit 1 ;;
    esac
done

cd "${REPO}"
tmux kill-session -t "${SESSION}" 2>/dev/null || true
if [[ ${CARLA} -eq 1 ]]; then
    echo "[tmux_demo] bringing up the CARLA backend (headless) — may take ~1 min..."
    PYTHON="${PY}" secoc/scripts/demo.sh --carla-up "${MODE_ARGS[@]}" \
        || { echo "Failed to bring up CARLA. Try: secoc/scripts/tmux_demo.sh --no-carla"; exit 1; }
else
    secoc/scripts/down_secure.sh --can-only >/dev/null 2>&1 || true
    PYTHON="${PY}" secoc/scripts/up_secure.sh --can-only "${MODE_ARGS[@]}" | grep -E "mode:|ERROR" || true
fi

run() {  # pane, title, command, [enter=1]
    tmux select-pane -t "${SESSION}:demo.$1" -T "$2"
    if [[ "${4:-1}" == "1" ]]; then
        tmux send-keys -t "${SESSION}:demo.$1" "$3" Enter
    else
        tmux send-keys -t "${SESSION}:demo.$1" "$3"
    fi
}

tmux new-session -d -s "${SESSION}" -n demo -c "${REPO}" -x 220 -y 60
tmux set-option -t "${SESSION}" -g mouse on
tmux set-option -t "${SESSION}" pane-border-status top
tmux set-option -t "${SESSION}" pane-border-format " #{pane_index}: #{pane_title} "

tmux split-window -v -t "${SESSION}:demo.0" -c "${REPO}" -l 8      # 1 = bottom (attacker)
tmux split-window -v -t "${SESSION}:demo.0" -c "${REPO}" -l 50%    # 1 = middle
tmux split-window -h -t "${SESSION}:demo.0" -c "${REPO}"           # top split
tmux split-window -h -t "${SESSION}:demo.2" -c "${REPO}"           # middle split
# final indices: 0 top-left, 1 top-right, 2 mid-left, 3 mid-right, 4 bottom

# Pane 0: canplayer injects the real capture on vcan_ecu (the traffic source, before
# signing) and candump shows that legit traffic. Ctrl+C stops both.
run 0 "vcan_ecu: real capture in a loop (before signing)" \
    "bash -c 'canplayer -I ${LOG} -l i vcan_ecu=vcan0 & trap \"kill \$! 2>/dev/null\" EXIT; candump -td -c vcan_ecu'"
run 1 "vcan0: shared bus (signed + attack)" "candump -td -c vcan0"
run 2 "vcan_car: what the car receives" "candump -td vcan_car"
run 3 "rx_gateway panel (verdicts and alerts)" "${PY} secoc/panel.py"
run 4 "ATTACKER: press ENTER to attack, Ctrl+C to stop" \
    "${PY} cyberattacks_module.py --feature hand_brake --period 0.001" 0

tmux new-window -t "${SESSION}" -n ids -c "${REPO}"
tmux send-keys -t "${SESSION}:ids" "${PY} intrusion_detection_module.py --detector id_time" Enter
if [[ ${CARLA} -eq 1 ]]; then
    tmux new-window -t "${SESSION}" -n vel -c "${REPO}"
    tmux send-keys -t "${SESSION}:vel" "${PY} secoc/scripts/vehicle_speed.py" Enter
fi
tmux new-window -t "${SESSION}" -n shell -c "${REPO}"
tmux select-window -t "${SESSION}:demo"
tmux select-pane -t "${SESSION}:demo.4"

if [[ ${ATTACH} -eq 1 ]]; then
    exec tmux attach -t "${SESSION}"
fi
