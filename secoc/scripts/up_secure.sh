#!/bin/bash
# =============================================================================
# up_secure.sh — bring up YES, CARLA CAN with the SecOC-lite plugin attached.
#
# Reproduces 1_up_environment.sh's steps (without editing it), changing only the --vcan:
#
#   vehicle_controls ─► vcan_ecu ─► [tx_adapter] ─► vcan0 ◄─cangw─ vcan1 (attacker)
#   CARLA client     ◄─ vcan_car ◄─ [rx_gateway] ◄─ vcan0
#                       vcan_car ─► [rx_gateway] ─► vcan0   (sensor telemetry)
# =============================================================================

SECOC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_ROOT="$(cd "${SECOC_DIR}/.." && pwd)"

CARLA_FOLDER_NAME="${CARLA_FOLDER_NAME:-carla-0-9-15}"
CONDA_ENV_NAME="${CONDA_ENV_NAME:-n4s_env}"
DBC_PATH="${DBC_PATH:-data/carla.dbc}"
KEY_PATH="${KEY_PATH:-${SECOC_DIR}/secoc.key}"
MAP="${MAP:-}"
BUS_IF="vcan0"
ATTACKER_IF="vcan1"
ECU_IF="vcan_ecu"
CAR_IF="vcan_car"
AVTP_DIR="${PROJECT_ROOT}/avtp_network"
LOG_DIR="${SECOC_DIR}/logs"
PASSTHROUGH=0
CAN_ONLY=0
INTERFACES_ONLY=0
TOLERANCE_MS=100

usage() {
    cat <<EOF
Usage: $0 [--key PATH] [--dbc PATH] [--map NAME] [--passthrough] [--can-only] [--interfaces-only]

Bring up the YES, CARLA CAN environment with SecOC-lite (without modifying the original project).

  1. Generate the key (secoc/keygen.py) if it doesn't exist
  2. Bring up the CARLA server and the AVTP network (like 1_up_environment.sh)
  3. Create vcan0, vcan1 + cangw (like the original) and vcan_ecu, vcan_car (plugin)
  4. Start rx_gateway and tx_adapter in the background (logs and PIDs in secoc/logs/)
  5. Start CARLA_client_module.py --vcan vcan_car and vehicle_controls_module.py --vcan vcan_ecu

Options:
  --key PATH          SecOC key (default: secoc/secoc.key)
  --dbc PATH          DBC (default: data/carla.dbc)
  --map NAME          CARLA map (e.g. Town01)
  --tolerance-ms N    rx_gateway freshness window (default: 100)
  --passthrough       same topology, no crypto (baseline for comparison)
  --can-only          CAN only (interfaces + tx_adapter + rx_gateway), no CARLA/AVTP.
                      Useful for the manual cansend/candump test (Checkpoint 2)
  --interfaces-only   only create the CAN interfaces (for evaluate.py --interface socketcan)
  -h, --help          show this help

Variables: PYTHON (interpreter), CONDA_ENV_NAME (default: n4s_env), CARLA_FOLDER_NAME, KEY_PATH, MAP
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --key) KEY_PATH="$2"; shift 2 ;;
        --dbc) DBC_PATH="$2"; shift 2 ;;
        --map) MAP="$2"; shift 2 ;;
        --tolerance-ms) TOLERANCE_MS="$2"; shift 2 ;;
        --passthrough) PASSTHROUGH=1; shift ;;
        --can-only) CAN_ONLY=1; shift ;;
        --interfaces-only) INTERFACES_ONLY=1; CAN_ONLY=1; shift ;;
        *) echo "Unknown argument: $1"; usage; exit 1 ;;
    esac
done

# The original uses paths relative to the project root (./carla-0-9-15, data/carla.dbc).
cd "${PROJECT_ROOT}" || exit 1
export PYTHONPATH="${PROJECT_ROOT}:${PYTHONPATH:-}"
mkdir -p "${LOG_DIR}"

# Same criterion as 1_up_environment.sh to find the conda env's Python
# (PYTHON=/path/python forces a specific interpreter)
resolve_python() {  # PYTHON > active env > standard conda paths > conda env list > ~/venv > python3
    local env="${CONDA_ENV_NAME}" p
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
PYTHON_EXEC="$(resolve_python)"
echo "[secoc] Python: ${PYTHON_EXEC}"

# ---------------------------------------------------------------------------
# 1. Key
# ---------------------------------------------------------------------------
if [[ ${PASSTHROUGH} -eq 0 && ${INTERFACES_ONLY} -eq 0 && ! -f "${KEY_PATH}" ]]; then
    echo "[secoc] Key not found; generating ${KEY_PATH}"
    "${PYTHON_EXEC}" "${SECOC_DIR}/keygen.py" --out "${KEY_PATH}" || exit 1
fi

# ---------------------------------------------------------------------------
# 2. CARLA + AVTP (same as 1_up_environment.sh)
# ---------------------------------------------------------------------------
if [[ ${CAN_ONLY} -eq 0 ]]; then
    if [[ -n "${VK_ICD_FILENAMES}" ]]; then
        echo "VK_ICD_FILENAMES already set ('${VK_ICD_FILENAMES}')."
    else
        NVIDIA_ICD=$(find /usr/share/vulkan/icd.d /etc/vulkan/icd.d 2>/dev/null -name "nvidia_icd*.json" | head -1)
        if [[ -n "${NVIDIA_ICD}" ]]; then
            echo "NVIDIA Vulkan ICD detected (${NVIDIA_ICD})."
            export VK_ICD_FILENAMES="${NVIDIA_ICD}"
        fi
    fi

    echo "[secoc] Starting the CARLA server..."
    setsid ./${CARLA_FOLDER_NAME}/CarlaUE4.sh -RenderOffScreen -quality-level=Low -nosound < /dev/null 2>/dev/null &

    # The CARLA client's camera (sensors/camera.py) does sys.exit(1) if veth-s doesn't exist:
    # the AVTP network is required for the client to come up.
    echo "[secoc] Configuring the AVTP network..."
    sudo bash "${AVTP_DIR}/setup.sh" --capture
    sudo ip netns exec sender ip link set veth-s netns 1
    sleep 1
    sudo ip link set dev veth-s up
fi

# ---------------------------------------------------------------------------
# 3. CAN interfaces
# ---------------------------------------------------------------------------
echo "[secoc] Creating ${BUS_IF}, ${ATTACKER_IF} (+cangw), ${ECU_IF} and ${CAR_IF}..."
sudo modprobe vcan
sudo modprobe can-gw
for IF in "${BUS_IF}" "${ATTACKER_IF}" "${ECU_IF}" "${CAR_IF}"; do
    sudo ip link add dev "${IF}" type vcan 2>/dev/null || true
    sudo ip link set up "${IF}" 2>/dev/null || true
done
sudo cangw -A -s "${ATTACKER_IF}" -d "${BUS_IF}" -e 2>/dev/null || true
sudo cangw -A -s "${BUS_IF}" -d "${ATTACKER_IF}" -e 2>/dev/null || true

if [[ ${INTERFACES_ONLY} -eq 1 ]]; then
    echo "[secoc] Interfaces ready. Run: python secoc/evaluate.py --interface socketcan"
    exit 0
fi

# ---------------------------------------------------------------------------
# 4. Plugin in the background (CAN_RAW doesn't require root: runs as the user)
# ---------------------------------------------------------------------------
PLUGIN_ARGS=(--dbc "${DBC_PATH}" --key "${KEY_PATH}" --interface socketcan)
MODE_LABEL="SecOC"
if [[ ${PASSTHROUGH} -eq 1 ]]; then
    PLUGIN_ARGS+=(--passthrough)
    MODE_LABEL="PASSTHROUGH (no defense)"
fi

start_bg() {  # nome, comando...
    local name="$1"; shift
    local old_pid
    old_pid=$(cat "${LOG_DIR}/${name}.pid" 2>/dev/null)
    if [[ -n "${old_pid}" ]] && kill -0 "${old_pid}" 2>/dev/null; then
        echo "[secoc] ${name} already running (PID ${old_pid}); stopping before restart."
        kill "${old_pid}" 2>/dev/null; sleep 0.5
    fi
    # setsid: own session, so a Ctrl+C in this terminal does not reach the plugin
    nohup setsid "$@" < /dev/null > "${LOG_DIR}/${name}.log" 2>&1 &
    echo $! > "${LOG_DIR}/${name}.pid"
    echo "[secoc] ${name} started (PID $!, log in secoc/logs/${name}.log)"
}

# The gateway comes up first, so no sender frame is missed.
start_bg rx_gateway "${PYTHON_EXEC}" -u "${SECOC_DIR}/rx_gateway.py" "${PLUGIN_ARGS[@]}" \
    --bus "${BUS_IF}" --car "${CAR_IF}" --tolerance-ms "${TOLERANCE_MS}" \
    --no-dashboard --panel-file "${LOG_DIR}/rx_gateway.panel"
start_bg tx_adapter "${PYTHON_EXEC}" -u "${SECOC_DIR}/tx_adapter.py" "${PLUGIN_ARGS[@]}" \
    --src "${ECU_IF}" --dst "${BUS_IF}"
sleep 1
for name in rx_gateway tx_adapter; do
    if ! kill -0 "$(cat "${LOG_DIR}/${name}.pid")" 2>/dev/null; then
        echo "[secoc] ERROR: ${name} exited. See secoc/logs/${name}.log:"
        tail -n 20 "${LOG_DIR}/${name}.log"
        exit 1
    fi
done

# ---------------------------------------------------------------------------
# 5. YES, CARLA CAN modules (same sudo pattern as the original; only --vcan changes)
# ---------------------------------------------------------------------------
if [[ ${CAN_ONLY} -eq 0 ]]; then
    echo "[secoc] Waiting for CARLA to start..."
    sleep 5

    CLIENT_ARGS=(--vcan "${CAR_IF}")
    if [[ -n "${MAP}" ]]; then
        CLIENT_ARGS+=(--map "${MAP}")
    fi

    echo ""
    echo "======================================================================"
    echo " NETWORK INFRASTRUCTURE AND CARLA READY!"
    echo " Now open ANOTHER terminal and start the AVTP RECEIVER:"
    echo ""
    echo "   xhost +local:sudo"
    echo "   sudo -E DISPLAY=\$DISPLAY PYTHONPATH=. ip netns exec receiver \"\$CONDA_PREFIX/bin/python\" avtp_network/receiver.py -i veth-r -o ."
    echo ""
    echo "======================================================================"
    read -r -p "Press [ENTER] HERE after starting the receiver to bring up the CARLA clients..."

    echo "[secoc] Starting the CARLA client on ${CAR_IF}..."
    # setsid: without a controlling terminal, sudo ("Defaults use_pty") cannot leave this
    # terminal in raw mode while the client runs
    setsid sudo -E "${PYTHON_EXEC}" "${PROJECT_ROOT}/CARLA_client_module.py" "${CLIENT_ARGS[@]}" < /dev/null &

    echo "[secoc] Starting vehicle controls on ${ECU_IF}..."
    setsid sudo "${PYTHON_EXEC}" "${PROJECT_ROOT}/vehicle_controls_module.py" --dbc "${DBC_PATH}" --vcan "${ECU_IF}" < /dev/null &
    sleep 2
fi

# ---------------------------------------------------------------------------
# 6. Summary
# ---------------------------------------------------------------------------
cat <<EOF

======================================================================
 SecOC-lite up — mode: ${MODE_LABEL}
======================================================================
 Suggested terminals for the demo:

   1) Gateway panel:
        python3 secoc/panel.py

   2) Shared bus (8-byte frames on the protected IDs):
        candump -td ${BUS_IF}

   3) Attacker (the project's own attack module, on vcan1):
        python3 cyberattacks_module.py --feature hand_brake --period 0.001

   4) Replay of legit frames (capture while holding the hand brake with SPACE):
        candump -f /tmp/replay.log ${BUS_IF},604:7FF        # Ctrl+C after a few seconds
        canplayer -I /tmp/replay.log -l i -t -g 1 ${ATTACKER_IF}=${BUS_IF}

 Quick test without CARLA (Checkpoint 2):
        candump ${CAR_IF} &
        cansend ${ECU_IF} 604#00      # reaches ${CAR_IF} as 604#00
        cansend ${ATTACKER_IF} 604#01     # does NOT reach ${CAR_IF}

 To compare without defense:  secoc/scripts/down_secure.sh && secoc/scripts/up_secure.sh --passthrough
 To stop:                   secoc/scripts/down_secure.sh
======================================================================
EOF
