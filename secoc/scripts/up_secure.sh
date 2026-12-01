#!/bin/bash
# =============================================================================
# up_secure.sh — sobe o YES, CARLA CAN com o plugin SecOC-lite acoplado.
#
# Reproduz os passos do 1_up_environment.sh (sem editá-lo) e muda apenas os --vcan:
#
#   vehicle_controls ─► vcan_ecu ─► [tx_adapter] ─► vcan0 ◄─cangw─ vcan1 (atacante)
#   CARLA client     ◄─ vcan_car ◄─ [rx_gateway] ◄─ vcan0
#                       vcan_car ─► [rx_gateway] ─► vcan0   (telemetria dos sensores)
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
Uso: $0 [--key PATH] [--dbc PATH] [--map NOME] [--passthrough] [--can-only] [--interfaces-only]

Sobe o ambiente do YES, CARLA CAN com o SecOC-lite (sem modificar o projeto original).

  1. Gera a chave (secoc/keygen.py) se ela não existir
  2. Sobe o servidor CARLA e a rede AVTP (como o 1_up_environment.sh)
  3. Cria vcan0, vcan1 + cangw (como o original) e vcan_ecu, vcan_car (plugin)
  4. Inicia rx_gateway e tx_adapter em background (logs e PIDs em secoc/logs/)
  5. Inicia CARLA_client_module.py --vcan vcan_car e vehicle_controls_module.py --vcan vcan_ecu

Opções:
  --key PATH          chave do SecOC (padrão: secoc/secoc.key)
  --dbc PATH          DBC (padrão: data/carla.dbc)
  --map NOME          mapa do CARLA (ex.: Town01)
  --tolerance-ms N    janela de freshness do rx_gateway (padrão: 100)
  --passthrough       mesma topologia, sem criptografia (baseline para comparar)
  --can-only          só a parte CAN (interfaces + tx_adapter + rx_gateway), sem CARLA/AVTP.
                      Útil para o teste manual com cansend/candump (Checkpoint 2)
  --interfaces-only   só cria as interfaces CAN (para evaluate.py --interface socketcan)
  -h, --help          mostra esta ajuda

Variáveis: PYTHON (interpretador), CONDA_ENV_NAME (padrão: n4s_env), CARLA_FOLDER_NAME, KEY_PATH, MAP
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
        *) echo "Argumento desconhecido: $1"; usage; exit 1 ;;
    esac
done

# O original usa caminhos relativos à raiz do projeto (./carla-0-9-15, data/carla.dbc).
cd "${PROJECT_ROOT}" || exit 1
export PYTHONPATH="${PROJECT_ROOT}:${PYTHONPATH:-}"
mkdir -p "${LOG_DIR}"

# Mesmo critério do 1_up_environment.sh para achar o Python do conda env
# (PYTHON=/caminho/python força um interpretador específico)
if [[ -n "${PYTHON:-}" ]]; then
    PYTHON_EXEC="${PYTHON}"
elif [[ -n "${CONDA_PREFIX}" && "${CONDA_DEFAULT_ENV}" == "${CONDA_ENV_NAME}" ]]; then
    PYTHON_EXEC="${CONDA_PREFIX}/bin/python"
else
    PYTHON_EXEC=$(conda env list 2>/dev/null | grep -E "^${CONDA_ENV_NAME}[[:space:]]" | awk '{print $NF"/bin/python"}')
fi
if [[ -z "${PYTHON_EXEC}" || ! -f "${PYTHON_EXEC}" ]]; then
    PYTHON_EXEC=$(command -v python || command -v python3)
fi
echo "[secoc] Python: ${PYTHON_EXEC}"

# ---------------------------------------------------------------------------
# 1. Chave
# ---------------------------------------------------------------------------
if [[ ${PASSTHROUGH} -eq 0 && ${INTERFACES_ONLY} -eq 0 && ! -f "${KEY_PATH}" ]]; then
    echo "[secoc] Chave não encontrada; gerando ${KEY_PATH}"
    "${PYTHON_EXEC}" "${SECOC_DIR}/keygen.py" --out "${KEY_PATH}" || exit 1
fi

# ---------------------------------------------------------------------------
# 2. CARLA + AVTP (igual ao 1_up_environment.sh)
# ---------------------------------------------------------------------------
if [[ ${CAN_ONLY} -eq 0 ]]; then
    if [[ -n "${VK_ICD_FILENAMES}" ]]; then
        echo "VK_ICD_FILENAMES já definido ('${VK_ICD_FILENAMES}')."
    else
        NVIDIA_ICD=$(find /usr/share/vulkan/icd.d /etc/vulkan/icd.d 2>/dev/null -name "nvidia_icd*.json" | head -1)
        if [[ -n "${NVIDIA_ICD}" ]]; then
            echo "NVIDIA Vulkan ICD detectado (${NVIDIA_ICD})."
            export VK_ICD_FILENAMES="${NVIDIA_ICD}"
        fi
    fi

    echo "[secoc] Iniciando o servidor CARLA..."
    ./${CARLA_FOLDER_NAME}/CarlaUE4.sh -RenderOffScreen -quality-level=Low -nosound 2>/dev/null &

    # A câmera do CARLA client (sensors/camera.py) faz sys.exit(1) se veth-s não existir:
    # a rede AVTP é obrigatória para o client subir.
    echo "[secoc] Configurando a rede AVTP..."
    sudo bash "${AVTP_DIR}/setup.sh" --capture
    sudo ip netns exec sender ip link set veth-s netns 1
    sleep 1
    sudo ip link set dev veth-s up
fi

# ---------------------------------------------------------------------------
# 3. Interfaces CAN
# ---------------------------------------------------------------------------
echo "[secoc] Criando ${BUS_IF}, ${ATTACKER_IF} (+cangw), ${ECU_IF} e ${CAR_IF}..."
sudo modprobe vcan
sudo modprobe can-gw
for IF in "${BUS_IF}" "${ATTACKER_IF}" "${ECU_IF}" "${CAR_IF}"; do
    sudo ip link add dev "${IF}" type vcan 2>/dev/null || true
    sudo ip link set up "${IF}" 2>/dev/null || true
done
sudo cangw -A -s "${ATTACKER_IF}" -d "${BUS_IF}" -e 2>/dev/null || true
sudo cangw -A -s "${BUS_IF}" -d "${ATTACKER_IF}" -e 2>/dev/null || true

if [[ ${INTERFACES_ONLY} -eq 1 ]]; then
    echo "[secoc] Interfaces prontas. Rode: python secoc/evaluate.py --interface socketcan"
    exit 0
fi

# ---------------------------------------------------------------------------
# 4. Plugin em background (CAN_RAW não exige root: roda como usuário)
# ---------------------------------------------------------------------------
PLUGIN_ARGS=(--dbc "${DBC_PATH}" --key "${KEY_PATH}" --interface socketcan)
MODE_LABEL="SecOC"
if [[ ${PASSTHROUGH} -eq 1 ]]; then
    PLUGIN_ARGS+=(--passthrough)
    MODE_LABEL="PASSTHROUGH (sem defesa)"
fi

start_bg() {  # nome, comando...
    local name="$1"; shift
    local old_pid
    old_pid=$(cat "${LOG_DIR}/${name}.pid" 2>/dev/null)
    if [[ -n "${old_pid}" ]] && kill -0 "${old_pid}" 2>/dev/null; then
        echo "[secoc] ${name} já está rodando (PID ${old_pid}); parando antes de reiniciar."
        kill "${old_pid}" 2>/dev/null; sleep 0.5
    fi
    nohup "$@" > "${LOG_DIR}/${name}.log" 2>&1 &
    echo $! > "${LOG_DIR}/${name}.pid"
    echo "[secoc] ${name} iniciado (PID $!, log em secoc/logs/${name}.log)"
}

# O gateway sobe primeiro, para não perder nenhum frame do emissor.
start_bg rx_gateway "${PYTHON_EXEC}" -u "${SECOC_DIR}/rx_gateway.py" "${PLUGIN_ARGS[@]}" \
    --bus "${BUS_IF}" --car "${CAR_IF}" --tolerance-ms "${TOLERANCE_MS}" \
    --no-dashboard --panel-file "${LOG_DIR}/rx_gateway.panel"
start_bg tx_adapter "${PYTHON_EXEC}" -u "${SECOC_DIR}/tx_adapter.py" "${PLUGIN_ARGS[@]}" \
    --src "${ECU_IF}" --dst "${BUS_IF}"
sleep 1
for name in rx_gateway tx_adapter; do
    if ! kill -0 "$(cat "${LOG_DIR}/${name}.pid")" 2>/dev/null; then
        echo "[secoc] ERRO: ${name} terminou. Veja secoc/logs/${name}.log:"
        tail -n 20 "${LOG_DIR}/${name}.log"
        exit 1
    fi
done

# ---------------------------------------------------------------------------
# 5. Módulos do YES, CARLA CAN (mesmo padrão de sudo do original; só muda --vcan)
# ---------------------------------------------------------------------------
if [[ ${CAN_ONLY} -eq 0 ]]; then
    echo "[secoc] Aguardando o CARLA iniciar..."
    sleep 5

    CLIENT_ARGS=(--vcan "${CAR_IF}")
    if [[ -n "${MAP}" ]]; then
        CLIENT_ARGS+=(--map "${MAP}")
    fi

    echo ""
    echo "======================================================================"
    echo " INFRAESTRUTURA DE REDE E CARLA PRONTOS!"
    echo " Agora, abra OUTRO terminal e inicie o RECEIVER AVTP:"
    echo ""
    echo "   xhost +local:sudo"
    echo "   sudo -E DISPLAY=\$DISPLAY PYTHONPATH=. ip netns exec receiver \"\$CONDA_PREFIX/bin/python\" avtp_network/receiver.py -i veth-r -o ."
    echo ""
    echo "======================================================================"
    read -r -p "Pressione [ENTER] AQUI após iniciar o receiver para subir os clientes do CARLA..."

    echo "[secoc] Iniciando o CARLA client em ${CAR_IF}..."
    sudo -E "${PYTHON_EXEC}" "${PROJECT_ROOT}/CARLA_client_module.py" "${CLIENT_ARGS[@]}" &

    echo "[secoc] Iniciando o vehicle controls em ${ECU_IF}..."
    sudo "${PYTHON_EXEC}" "${PROJECT_ROOT}/vehicle_controls_module.py" --dbc "${DBC_PATH}" --vcan "${ECU_IF}" &
    sleep 2
fi

# ---------------------------------------------------------------------------
# 6. Resumo
# ---------------------------------------------------------------------------
cat <<EOF

======================================================================
 SecOC-lite no ar — modo: ${MODE_LABEL}
======================================================================
 Terminais sugeridos para a demo:

   1) Painel do gateway:
        python3 secoc/panel.py

   2) Barramento compartilhado (frames de 8 bytes nos IDs protegidos):
        candump -td ${BUS_IF}

   3) Atacante (o mesmo módulo de ataques do projeto, em vcan1):
        python3 cyberattacks_module.py --feature hand_brake --period 0.001

   4) Replay de frames legítimos (capture enquanto puxa o freio de mão com SPACE):
        candump -f /tmp/replay.log ${BUS_IF},604:7FF        # Ctrl+C depois de alguns segundos
        canplayer -I /tmp/replay.log -l i -t -g 1 ${ATTACKER_IF}=${BUS_IF}

 Teste rápido sem CARLA (Checkpoint 2):
        candump ${CAR_IF} &
        cansend ${ECU_IF} 604#00      # chega em ${CAR_IF} como 604#00
        cansend ${ATTACKER_IF} 604#01     # NÃO chega em ${CAR_IF}

 Para comparar sem defesa:  secoc/scripts/down_secure.sh && secoc/scripts/up_secure.sh --passthrough
 Para encerrar:             secoc/scripts/down_secure.sh
======================================================================
EOF
