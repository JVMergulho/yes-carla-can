#!/bin/bash
# =============================================================================
# down_secure.sh — tear down the environment started by up_secure.sh.
#
#   1. Stop the plugin processes (rx_gateway, tx_adapter)
#   2. Call the original 2_down_environment.sh (modules, CARLA, vcan0/vcan1, AVTP)
#   3. Remove vcan_ecu / vcan_car and unload the vcan module
#
# 2_down_environment.sh tries "modprobe -r vcan" while vcan_ecu/vcan_car still
# exist; the "Module vcan is in use" warning it prints is expected and step 3
# unloads the module right after.
# =============================================================================

SECOC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_ROOT="$(cd "${SECOC_DIR}/.." && pwd)"
LOG_DIR="${SECOC_DIR}/logs"
CAN_ONLY=0

usage() {
    cat <<EOF
Usage: $0 [--can-only]

  --can-only   don't call 2_down_environment.sh (use it if you brought up with --can-only
               or --interfaces-only); removes vcan0, vcan1 and the cangw here.
EOF
}

for arg in "$@"; do
    case "$arg" in
        -h|--help) usage; exit 0 ;;
        --can-only) CAN_ONLY=1 ;;
        *) echo "Unknown argument: $arg"; usage; exit 1 ;;
    esac
done

# 1. plugin
for name in tx_adapter rx_gateway; do
    PID=$(cat "${LOG_DIR}/${name}.pid" 2>/dev/null)
    if [[ -z "${PID}" ]] || ! kill -0 "${PID}" 2>/dev/null; then
        PID=$(pgrep -d ' ' -f "secoc/${name}.py")
    fi
    if [[ -n "${PID}" ]]; then
        kill ${PID} 2>/dev/null
        echo "[secoc] ${name} (PID ${PID}) stopped."
    else
        echo "[secoc] ${name} was not running."
    fi
    rm -f "${LOG_DIR}/${name}.pid"
done
rm -f "${LOG_DIR}/rx_gateway.panel"

# 2. original environment
if [[ ${CAN_ONLY} -eq 0 ]]; then
    echo "[secoc] Calling the original 2_down_environment.sh..."
    echo "[secoc] (the 'Module vcan is in use' warning is expected: vcan_ecu/vcan_car are removed in the next step)"
    (cd "${PROJECT_ROOT}" && bash ./2_down_environment.sh)
else
    sudo cangw -D -s vcan1 -d vcan0 -e 2>/dev/null || true
    sudo cangw -D -s vcan0 -d vcan1 -e 2>/dev/null || true
    for IF in vcan1 vcan0; do
        sudo ip link set down "${IF}" 2>/dev/null || true
        sudo ip link delete "${IF}" 2>/dev/null || true
    done
    sudo modprobe -r can-gw 2>/dev/null || true
fi

# 3. plugin interfaces
for IF in vcan_ecu vcan_car; do
    sudo ip link set down "${IF}" 2>/dev/null || true
    sudo ip link delete "${IF}" 2>/dev/null && echo "[secoc] ${IF} removed."
done
sudo modprobe -r vcan 2>/dev/null || true

echo "[secoc] SecOC-lite environment shut down."
