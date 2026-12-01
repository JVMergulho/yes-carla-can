#!/usr/bin/env bash
# =============================================================================
# reproduce.sh — reproduz os resultados do SecOC-lite com um comando só.
# Sem sudo e sem CARLA: roda na VM (Ubuntu/Debian) e no Mac.
#
#   1. Escolhe o Python (conda env n4s_env, se existir) e instala as dependências
#   2. Gera uma chave temporária
#   3. Roda os testes: python -m pytest tests secoc/tests
#   4. Roda a avaliação: python secoc/evaluate.py --interface virtual
#   5. Imprime os comandos da demo completa com CARLA
#
# Uso: secoc/scripts/reproduce.sh [--quick] [--duration S] [--seed N] [--no-install]
#   --quick       3 s por cenário em vez de 10 (para conferir rápido)
#   PYTHON=...    força um interpretador específico
# =============================================================================
set -euo pipefail

SECOC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_ROOT="$(cd "${SECOC_DIR}/.." && pwd)"
CONDA_ENV_NAME="${CONDA_ENV_NAME:-n4s_env}"
DURATION=10
SEED=1
INSTALL=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --quick) DURATION=3; shift ;;
        --duration) DURATION="$2"; shift 2 ;;
        --seed) SEED="$2"; shift 2 ;;
        --no-install) INSTALL=0; shift ;;
        -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
        *) echo "Argumento desconhecido: $1"; exit 1 ;;
    esac
done

cd "${PROJECT_ROOT}"
step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }


# ---------------------------------------------------------------------------
step "1/5 Python e dependências"
# ---------------------------------------------------------------------------
PY="${PYTHON:-}"
if [[ -z "${PY}" ]]; then
    if [[ "${CONDA_DEFAULT_ENV:-}" == "${CONDA_ENV_NAME}" && -x "${CONDA_PREFIX}/bin/python" ]]; then
        PY="${CONDA_PREFIX}/bin/python"
    elif command -v conda >/dev/null 2>&1; then
        ENV_PATH=$(conda env list 2>/dev/null | awk -v n="${CONDA_ENV_NAME}" '$1==n {print $NF}')
        if [[ -n "${ENV_PATH}" && -x "${ENV_PATH}/bin/python" ]]; then
            PY="${ENV_PATH}/bin/python"
        fi
    fi
fi
if [[ -z "${PY}" ]]; then
    # Sem o conda env: usa um venv próprio do plugin (não mexe no Python do sistema).
    VENV="${SECOC_DIR}/.venv"
    if [[ ! -x "${VENV}/bin/python" ]]; then
        BASE_PY=$(command -v python3 || command -v python || true)
        [[ -n "${BASE_PY}" ]] || { echo "Python 3 não encontrado."; exit 1; }
        echo "conda env '${CONDA_ENV_NAME}' não encontrado; criando venv em secoc/.venv com ${BASE_PY}"
        "${BASE_PY}" -m venv "${VENV}"
    fi
    PY="${VENV}/bin/python"
fi
echo "Python: ${PY} ($("${PY}" -c 'import platform; print(platform.python_version())'))"
"${PY}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' \
    || { echo "É preciso Python >= 3.8"; exit 1; }

if [[ ${INSTALL} -eq 1 ]]; then
    MISSING=()
    "${PY}" -c 'import can' 2>/dev/null || MISSING+=("python-can==4.6.1")
    "${PY}" -c 'import cantools' 2>/dev/null || MISSING+=("cantools==40.7.1")
    "${PY}" -c 'import pytest' 2>/dev/null || MISSING+=("pytest")
    "${PY}" -c 'import matplotlib' 2>/dev/null || MISSING+=("matplotlib")
    "${PY}" -c 'import wrapt' 2>/dev/null || MISSING+=("wrapt")
    if [[ ${#MISSING[@]} -gt 0 ]]; then
        echo "Instalando: ${MISSING[*]}"
        "${PY}" -m pip install --quiet "${MISSING[@]}"
    fi
    "${PY}" -m pip install --quiet -r "${SECOC_DIR}/requirements.txt"
fi
"${PY}" - <<'EOF'
import can, cantools, cryptography
print(f"python-can {can.__version__} | cantools {cantools.__version__} | cryptography {cryptography.__version__}")
EOF

# ---------------------------------------------------------------------------
step "2/5 Chave temporária"
# ---------------------------------------------------------------------------
TMP_DIR=$(mktemp -d)
trap 'rm -rf "${TMP_DIR}"' EXIT
KEY="${TMP_DIR}/secoc.key"
"${PY}" "${SECOC_DIR}/keygen.py" --out "${KEY}"

# ---------------------------------------------------------------------------
step "3/5 Testes (62 originais + plugin)"
# ---------------------------------------------------------------------------
"${PY}" -m pytest tests secoc/tests -q -p no:cacheprovider

# ---------------------------------------------------------------------------
step "4/5 Avaliação sem CARLA (interface virtual, ${DURATION} s por cenário)"
# ---------------------------------------------------------------------------
"${PY}" "${SECOC_DIR}/evaluate.py" --interface virtual --key "${KEY}" \
    --duration "${DURATION}" --seed "${SEED}" --out "${SECOC_DIR}/results"

# ---------------------------------------------------------------------------
step "5/5 Demo completa com CARLA (na VM Linux, com can-utils)"
# ---------------------------------------------------------------------------
cat <<'EOF'
  # Terminal 1: ambiente com SecOC (pede sudo; espera o receiver AVTP como o original)
  secoc/scripts/up_secure.sh --map Town01

  # Terminal 2: painel do gateway            # Terminal 3: barramento compartilhado
  python3 secoc/panel.py                      candump -td vcan0

  # Terminal 4: ataque do Experimento #1 -> o carro CONTINUA andando, o painel acusa
  python3 cyberattacks_module.py --feature hand_brake --period 0.001

  # Replay: capture frames legítimos de 0x604 enquanto segura SPACE no vehicle controls ...
  candump -f /tmp/replay.log vcan0,604:7FF    # Ctrl+C depois de alguns segundos
  # ... e reinjete pelo atacante (vcan1): rejeitado (auth_failed) pelo gateway
  canplayer -I /tmp/replay.log -l i -t -g 1 vcan1=vcan0  # <envio>=<log>, em rajada

  # Baseline sem defesa (mesma topologia): o freio de mão trava, como no Experimento #1
  secoc/scripts/down_secure.sh && secoc/scripts/up_secure.sh --passthrough --map Town01
  python3 cyberattacks_module.py --feature hand_brake --period 0.001

  # Encerrar
  secoc/scripts/down_secure.sh
EOF
echo
echo "Resultados: secoc/results/results.csv, results.json e hand_brake.png"
