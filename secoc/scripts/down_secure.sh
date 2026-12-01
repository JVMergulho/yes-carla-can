#!/bin/bash
# =============================================================================
# down_secure.sh — derruba o ambiente iniciado pelo up_secure.sh.
#
#   1. Para os processos do plugin (rx_gateway, tx_adapter)
#   2. Chama o 2_down_environment.sh original (módulos, CARLA, vcan0/vcan1, AVTP)
#   3. Remove vcan_ecu / vcan_car e descarrega o módulo vcan
#
# O 2_down_environment.sh tenta "modprobe -r vcan" enquanto vcan_ecu/vcan_car ainda
# existem; o aviso "Module vcan is in use" que ele imprime é esperado e o passo 3
# descarrega o módulo em seguida.
# =============================================================================

SECOC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_ROOT="$(cd "${SECOC_DIR}/.." && pwd)"
LOG_DIR="${SECOC_DIR}/logs"
CAN_ONLY=0

usage() {
    cat <<EOF
Uso: $0 [--can-only]

  --can-only   não chama o 2_down_environment.sh (use se subiu com --can-only
               ou --interfaces-only); remove vcan0, vcan1 e o cangw aqui mesmo.
EOF
}

for arg in "$@"; do
    case "$arg" in
        -h|--help) usage; exit 0 ;;
        --can-only) CAN_ONLY=1 ;;
        *) echo "Argumento desconhecido: $arg"; usage; exit 1 ;;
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
        echo "[secoc] ${name} (PID ${PID}) parado."
    else
        echo "[secoc] ${name} não estava rodando."
    fi
    rm -f "${LOG_DIR}/${name}.pid"
done
rm -f "${LOG_DIR}/rx_gateway.panel"

# 2. ambiente original
if [[ ${CAN_ONLY} -eq 0 ]]; then
    echo "[secoc] Chamando o 2_down_environment.sh original..."
    echo "[secoc] (o aviso 'Module vcan is in use' é esperado: vcan_ecu/vcan_car saem no passo seguinte)"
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

# 3. interfaces do plugin
for IF in vcan_ecu vcan_car; do
    sudo ip link set down "${IF}" 2>/dev/null || true
    sudo ip link delete "${IF}" 2>/dev/null && echo "[secoc] ${IF} removida."
done
sudo modprobe -r vcan 2>/dev/null || true

echo "[secoc] Ambiente SecOC-lite encerrado."
