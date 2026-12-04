#!/usr/bin/env bash
# =============================================================================
# reproduce.sh — reproduce the SecOC-lite results in a single command.
# No sudo, no CARLA: runs on the VM (Ubuntu/Debian) and on the Mac.
#
#   1. Pick the Python (conda env n4s_env, if present) and install the dependencies
#   2. Generate a temporary key
#   3. Run the tests: python -m pytest tests secoc/tests
#   4. Run the evaluation: python secoc/evaluate.py --interface virtual
#   5. Print the commands for the full CARLA demo
#
# Usage: secoc/scripts/reproduce.sh [--quick] [--duration S] [--seed N] [--no-install]
#   --quick       3 s per scenario instead of 10 (for a quick check)
#   PYTHON=...    force a specific interpreter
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
        *) echo "Unknown argument: $1"; exit 1 ;;
    esac
done

cd "${PROJECT_ROOT}"
step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }


# ---------------------------------------------------------------------------
step "1/5 Python and dependencies"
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
    # Without the conda env: use the plugin's own venv (doesn't touch the system Python).
    VENV="${SECOC_DIR}/.venv"
    if [[ ! -x "${VENV}/bin/python" ]]; then
        BASE_PY=$(command -v python3 || command -v python || true)
        [[ -n "${BASE_PY}" ]] || { echo "Python 3 not found."; exit 1; }
        echo "conda env '${CONDA_ENV_NAME}' not found; creating venv in secoc/.venv with ${BASE_PY}"
        "${BASE_PY}" -m venv "${VENV}"
    fi
    PY="${VENV}/bin/python"
fi
echo "Python: ${PY} ($("${PY}" -c 'import platform; print(platform.python_version())'))"
"${PY}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' \
    || { echo "Python >= 3.8 is required"; exit 1; }

if [[ ${INSTALL} -eq 1 ]]; then
    MISSING=()
    "${PY}" -c 'import can' 2>/dev/null || MISSING+=("python-can==4.6.1")
    "${PY}" -c 'import cantools' 2>/dev/null || MISSING+=("cantools==40.7.1")
    "${PY}" -c 'import pytest' 2>/dev/null || MISSING+=("pytest")
    "${PY}" -c 'import matplotlib' 2>/dev/null || MISSING+=("matplotlib")
    "${PY}" -c 'import wrapt' 2>/dev/null || MISSING+=("wrapt")
    if [[ ${#MISSING[@]} -gt 0 ]]; then
        echo "Installing: ${MISSING[*]}"
        "${PY}" -m pip install --quiet "${MISSING[@]}"
    fi
    "${PY}" -m pip install --quiet -r "${SECOC_DIR}/requirements.txt"
fi
"${PY}" - <<'EOF'
import can, cantools, cryptography
print(f"python-can {can.__version__} | cantools {cantools.__version__} | cryptography {cryptography.__version__}")
EOF

# ---------------------------------------------------------------------------
step "2/5 Temporary key"
# ---------------------------------------------------------------------------
TMP_DIR=$(mktemp -d)
trap 'rm -rf "${TMP_DIR}"' EXIT
KEY="${TMP_DIR}/secoc.key"
"${PY}" "${SECOC_DIR}/keygen.py" --out "${KEY}"

# ---------------------------------------------------------------------------
step "3/5 Tests (62 original + plugin)"
# ---------------------------------------------------------------------------
"${PY}" -m pytest tests secoc/tests -q -p no:cacheprovider

# ---------------------------------------------------------------------------
step "4/5 Evaluation without CARLA (virtual interface, ${DURATION} s per scenario)"
# ---------------------------------------------------------------------------
"${PY}" "${SECOC_DIR}/evaluate.py" --interface virtual --key "${KEY}" \
    --duration "${DURATION}" --seed "${SEED}" --out "${SECOC_DIR}/results"

# ---------------------------------------------------------------------------
step "5/5 Full CARLA demo (on the Linux VM, with can-utils)"
# ---------------------------------------------------------------------------
cat <<'EOF'
  # Terminal 1: SecOC environment (asks for sudo; waits for the AVTP receiver like the original)
  secoc/scripts/up_secure.sh --map Town01

  # Terminal 2: gateway panel                # Terminal 3: shared bus
  python3 secoc/panel.py                      candump -td vcan0

  # Terminal 4: Experiment #1 attack -> the car KEEPS driving, the panel flags it
  python3 cyberattacks_module.py --feature hand_brake --period 0.001

  # Replay: capture legit 0x604 frames while holding SPACE in vehicle controls ...
  candump -f /tmp/replay.log vcan0,604:7FF    # Ctrl+C after a few seconds
  # ... and reinject via the attacker (vcan1): rejected (auth_failed) by the gateway
  canplayer -I /tmp/replay.log -l i -t -g 1 vcan1=vcan0  # <write-if>=<log-if>, burst

  # No-defense baseline (same topology): the hand brake locks, as in Experiment #1
  secoc/scripts/down_secure.sh && secoc/scripts/up_secure.sh --passthrough --map Town01
  python3 cyberattacks_module.py --feature hand_brake --period 0.001

  # Stop
  secoc/scripts/down_secure.sh
EOF
echo
echo "Results: secoc/results/results.csv, results.json and hand_brake.png"
