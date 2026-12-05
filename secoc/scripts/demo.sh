#!/bin/bash
# =============================================================================
# demo.sh — run the SecOC-lite demo in a single command (no tmux).
#
#   secoc/scripts/demo.sh                # CARLA headless (DEFAULT): brings up CARLA
#                                        # without a window, drives via replay and prints
#                                        # what to run in each terminal
#   secoc/scripts/demo.sh --gui          # CARLA window + keyboard driving (needs a display, e.g. VNC :1)
#   secoc/scripts/demo.sh --no-carla     # no CARLA: bus only, CAN log in a loop
#   secoc/scripts/demo.sh --passthrough  # any mode above, WITHOUT defense (baseline)
#   secoc/scripts/demo.sh --stop         # stop the demo and remove the interfaces
#
# In every mode the plugin (tx_adapter + rx_gateway) stays up and the "driver" is
# canplayer reinjecting the real capture in a loop on vcan_ecu. You fire the attack
# by hand (the command is printed), to compare before/after.
#
# Headless uses a virtual display (Xvfb) because the CARLA client opens a window
# (pygame + tkinter); nothing shows on screen. Needs CARLA installed (0_install).
#
# Variables: PYTHON, CARLA_FOLDER_NAME, MAP (default Town01), DISPLAY_NUM (Xvfb :99),
#            RES (passed to the client as --res; the client window itself is sized to half the screen),
#            DRIVE_LOG (capture used as the driver).
# =============================================================================
set -uo pipefail

SECOC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPTS_DIR="${SECOC_DIR}/scripts"
PROJECT_ROOT="$(cd "${SECOC_DIR}/.." && pwd)"
LOG_DIR="${SECOC_DIR}/logs"
CARLA_FOLDER_NAME="${CARLA_FOLDER_NAME:-carla-0-9-15}"
DRIVE_LOG="${DRIVE_LOG:-data/candump-2026-04-17_225932.log}"
DISPLAY_NUM="${DISPLAY_NUM:-:99}"
MAP="${MAP:-Town01}"
RES="${RES:-320x240}"    # --res for CARLA_client_module.py (its window is half the screen size)
AVTP_DIR="${PROJECT_ROOT}/avtp_network"

MODE="headless"          # headless | gui | nocarla
PASS=()                  # --passthrough forwarded to up_secure
CARLA_UP_ONLY=0          # internal use by tmux_demo.sh (bring up only the CARLA backend)
STOP=0

usage() { sed -n '2,24p' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --gui)          MODE="gui" ;;
        --no-carla)     MODE="nocarla" ;;
        --passthrough)  PASS+=(--passthrough) ;;
        --carla-up)     CARLA_UP_ONLY=1 ;;   # internal: bring up only the headless CARLA backend
        --stop)         STOP=1 ;;
        -h|--help)      usage; exit 0 ;;
        *) echo "Unknown argument: $1"; usage; exit 1 ;;
    esac
    shift
done

cd "${PROJECT_ROOT}" || exit 1
mkdir -p "${LOG_DIR}"

# -- Python (same criterion as up_secure.sh) --------------------------------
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
PYEXE="$(resolve_python)"

# -- cleanup ----------------------------------------------------------------
stop_all() {
    echo "[demo] stopping..."
    # "[x]yz" patterns: under sudo, a plain "pkill -f xyz" also matches the parent
    # "sudo pkill -f xyz" process, which then takes pkill down before it signals the target.
    kill "$(cat "${LOG_DIR}/driver.pid" 2>/dev/null)" 2>/dev/null || true
    sudo pkill -f "[c]yberattacks_module" 2>/dev/null || true
    sudo pkill -f "[C]ARLA_client_module" 2>/dev/null || true
    pkill -f "[v]ehicle_controls_module" 2>/dev/null || true
    pkill -f "[c]anplayer" 2>/dev/null || true
    sudo pkill -f "[C]arlaUE4" 2>/dev/null || true
    sudo pkill -f "[X]vfb ${DISPLAY_NUM}" 2>/dev/null || true
    # CARLA can take a while to honour SIGTERM; force it after ~10 s
    for _ in $(seq 10); do
        pgrep -f "[C]arlaUE4|[C]ARLA_client_module" >/dev/null || break
        sleep 1
    done
    sudo pkill -9 -f "[C]ARLA_client_module" 2>/dev/null || true
    sudo pkill -9 -f "[C]arlaUE4" 2>/dev/null || true
    "${SCRIPTS_DIR}/down_secure.sh" --can-only 2>/dev/null || true
    echo "[demo] done."
}
if [[ ${STOP} -eq 1 ]]; then stop_all; exit 0; fi

# -- driver: replay of the real capture in a loop on vcan_ecu ---------------
start_driver() {
    command -v canplayer >/dev/null || { echo "[demo] canplayer (can-utils) not found."; return 1; }
    pkill -f canplayer 2>/dev/null || true; sleep 0.5
    nohup setsid canplayer -I "${DRIVE_LOG}" -l i vcan_ecu=vcan0 < /dev/null > "${LOG_DIR}/driver.log" 2>&1 &
    echo $! > "${LOG_DIR}/driver.pid"
    echo "[demo] driver (replay loop) on vcan_ecu — PID $!"
}

# -- keyboard driver: the project's vehicle_controls window (you drive) ------
start_keyboard() {
    pkill -f vehicle_controls_module 2>/dev/null || true; sleep 1
    DISPLAY="${DISPLAY_NUM}" xhost +SI:localuser:root >/dev/null 2>&1 || true
    nohup setsid env DISPLAY="${DISPLAY_NUM}" PYTHONPATH=. "${PYEXE}" \
        "${PROJECT_ROOT}/vehicle_controls_module.py" --dbc data/carla.dbc --vcan vcan_ecu \
        < /dev/null > "${LOG_DIR}/vehicle_controls.log" 2>&1 &
    echo "[demo] keyboard driver up on ${DISPLAY_NUM} — click the 'Vehicle Controls' window (W/A/S/D, SPACE=handbrake)"
}

# -- headless CARLA backend: server + AVTP veth + Xvfb + client -------------
carla_up() {
    local carla_sh="${PROJECT_ROOT}/${CARLA_FOLDER_NAME}/CarlaUE4.sh"
    [[ -x "${carla_sh}" ]] || { echo "[demo] CARLA not found in ${CARLA_FOLDER_NAME}/. Run 0_install_dependencies.sh or use --no-carla."; exit 1; }

    if ! pgrep -f "CarlaUE4-Linux-Shipping" >/dev/null 2>&1; then
        echo "[demo] starting the CARLA server (headless)..."
        # setsid everywhere: background jobs get their own session, so a Ctrl+C in this
        # terminal (e.g. on the panel) never reaches them
        nohup setsid "${carla_sh}" -RenderOffScreen -quality-level=Low -nosound < /dev/null > "${LOG_DIR}/carla.log" 2>&1 &
    fi
    echo "[demo] waiting for the CARLA server to respond..."
    for i in $(seq 40); do
        "${PYEXE}" -c "import carla; carla.Client('localhost',2000).get_server_version()" 2>/dev/null && break
        sleep 3
    done

    # The camera (sensors/camera.py) does sys.exit(1) without veth-s: bring up the AVTP net.
    if ! ip link show veth-s >/dev/null 2>&1; then
        echo "[demo] configuring the AVTP network (veth-s)..."
        sudo bash "${AVTP_DIR}/setup.sh" --capture > "${LOG_DIR}/avtp.log" 2>&1 || true
        sudo ip netns exec sender ip link set veth-s netns 1 2>/dev/null || true
        sudo ip link set dev veth-s up 2>/dev/null || true
    fi

    # Virtual display (the client opens a pygame/tkinter window) — nothing shows on screen.
    if ! (DISPLAY="${DISPLAY_NUM}" xdpyinfo >/dev/null 2>&1); then
        command -v Xvfb >/dev/null || { echo "[demo] Xvfb not found (sudo apt-get install xvfb)."; exit 1; }
        sudo pkill -f "[X]vfb ${DISPLAY_NUM}" 2>/dev/null || true; sleep 1
        nohup setsid sudo -n Xvfb "${DISPLAY_NUM}" -screen 0 1280x720x24 -ac < /dev/null > "${LOG_DIR}/xvfb.log" 2>&1 &
        sleep 2
    fi

    # Load the map once (keeps the client from reloading it and crashing the server).
    "${PYEXE}" -c "import carla;c=carla.Client('localhost',2000);c.set_timeout(40);c.load_world('${MAP}')" 2>/dev/null || true

    # let root (the sudo'd client) open the display (needed on a real X like :1)
    DISPLAY="${DISPLAY_NUM}" xhost +SI:localuser:root >/dev/null 2>&1 || true
    if ! pgrep -f CARLA_client_module >/dev/null 2>&1; then
        echo "[demo] starting the CARLA client on ${DISPLAY_NUM} (${RES})..."
        # setsid: no controlling terminal, so sudo (Ubuntu's "Defaults use_pty") cannot
        # leave the terminal this script runs in stuck in raw mode
        nohup setsid sudo -n -E env DISPLAY="${DISPLAY_NUM}" PYTHONPATH=. "${PYEXE}" \
            "${PROJECT_ROOT}/CARLA_client_module.py" --vcan vcan_car --res "${RES}" \
            < /dev/null > "${LOG_DIR}/client.log" 2>&1 &
    fi
    echo "[demo] waiting for the vehicle to appear in the world..."
    local n=0
    for i in $(seq 30); do
        n=$("${PYEXE}" -c "import carla;c=carla.Client('localhost',2000);c.set_timeout(5);print(len(c.get_world().get_actors().filter('vehicle.*')))" 2>/dev/null)
        [[ "${n}" == "1" ]] && break; sleep 4
    done
    [[ "${n}" == "1" ]] && echo "[demo] vehicle ready." || echo "[demo] WARNING: vehicle not confirmed (see ${LOG_DIR}/client.log)."
}

MODE_LABEL="SecOC"; [[ ${#PASS[@]} -gt 0 ]] && MODE_LABEL="PASSTHROUGH (no defense)"

# ---------------------------------------------------------------------------
# Plugin + interfaces (common to every mode)
# ---------------------------------------------------------------------------
PYTHON="${PYEXE}" "${SCRIPTS_DIR}/up_secure.sh" --can-only "${PASS[@]}" | grep -E "mode:|started|ERROR" || true

if [[ "${MODE}" == "headless" || "${MODE}" == "gui" || ${CARLA_UP_ONLY} -eq 1 ]]; then
    carla_up
fi
# Internal use by tmux_demo.sh: bring up only the CARLA backend and exit.
[[ ${CARLA_UP_ONLY} -eq 1 ]] && exit 0

if [[ "${MODE}" == "gui" ]]; then
    start_keyboard      # you drive with the Vehicle Controls window
else
    start_driver        # canplayer replays the recorded driving
fi

# ---------------------------------------------------------------------------
# What to watch (step by step, in other terminals)
# ---------------------------------------------------------------------------
BRAKE_HINT=""
[[ "${MODE}" == "headless" ]] && BRAKE_HINT="   # under attack: SecOC -> keeps driving; passthrough -> locks"
case "${MODE}" in
    headless) MODE_DESC="CARLA headless";  DRIVER_DESC="the driver (replay loop)"; BASE_FLAG="";;
    gui)      MODE_DESC="CARLA + keyboard"; DRIVER_DESC="the keyboard driver (click the Vehicle Controls window)"; BASE_FLAG="--gui ";;
    *)        MODE_DESC="no CARLA";        DRIVER_DESC="the driver (replay loop)"; BASE_FLAG="--no-carla ";;
esac
cat <<EOF

======================================================================
 SecOC-lite demo up — mode: ${MODE_LABEL} (${MODE_DESC})
 The plugin and ${DRIVER_DESC} are already running in the background.
 Open separate terminals and run:

   # Gateway panel (verdicts and alerts)
   python3 secoc/panel.py

   # What reaches the car
   candump -td vcan_car

   # Attacker: forges the hand brake (fire it to compare before/after)
   python3 cyberattacks_module.py --feature hand_brake --period 0.001
EOF
if [[ "${MODE}" == "headless" ]]; then
cat <<EOF

   # Vehicle speed in CARLA (proves the physics, no camera)${BRAKE_HINT}
   python3 secoc/scripts/vehicle_speed.py
EOF
fi
cat <<EOF

 No-defense baseline: secoc/scripts/demo.sh --stop && secoc/scripts/demo.sh ${BASE_FLAG}--passthrough
 Stop:                secoc/scripts/demo.sh --stop
======================================================================
EOF
