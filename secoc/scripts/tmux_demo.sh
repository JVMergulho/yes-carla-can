#!/usr/bin/env bash
# =============================================================================
# tmux_demo.sh — monta a demo do SecOC-lite (sem CARLA) numa sessão tmux.
# Rode num Linux com tmux, na raiz do projeto. Use PYTHON=... para escolher o
# interpretador (padrão: ~/venv/bin/python se existir, senão python3):
#
#     secoc/scripts/tmux_demo.sh                 # com SecOC
#     secoc/scripts/tmux_demo.sh --passthrough   # sem defesa (baseline)
#     secoc/scripts/tmux_demo.sh --stop          # derruba tudo
#
# Layout (janela "demo"), seguindo o caminho do frame ecu -> barramento -> carro:
#   ┌───────────────────────────┬───────────────────────────┐
#   │ 0 vcan_ecu (antes de assinar) │ 1 vcan0 (barramento)  │
#   ├───────────────────────────┼───────────────────────────┤
#   │ 2 vcan_car (o carro recebe)   │ 3 painel do gateway   │
#   ├───────────────────────────┴───────────────────────────┤
#   │ 4 atacante: comando digitado, aperte ENTER para atacar│
#   └───────────────────────────────────────────────────────┘
# Janela "ids": o IDS id_time do projeto. Janela "shell": livre (replay etc.).
# =============================================================================
set -euo pipefail

SESSION="${SESSION:-secoc}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ -n "${PYTHON:-}" ]]; then PY="${PYTHON}"
elif [[ -x "${HOME}/venv/bin/python" ]]; then PY="${HOME}/venv/bin/python"
else PY="python3"; fi
LOG="data/candump-2026-04-17_225932.log"
MODE_ARGS=()
ATTACH=1

for arg in "$@"; do
    case "$arg" in
        --passthrough) MODE_ARGS+=(--passthrough) ;;
        --no-attach) ATTACH=0 ;;
        --stop)
            tmux kill-session -t "${SESSION}" 2>/dev/null || true
            "${REPO}/secoc/scripts/down_secure.sh" --can-only
            exit 0 ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "Argumento desconhecido: $arg"; exit 1 ;;
    esac
done

cd "${REPO}"
tmux kill-session -t "${SESSION}" 2>/dev/null || true
secoc/scripts/down_secure.sh --can-only >/dev/null 2>&1 || true
PYTHON="${PY}" secoc/scripts/up_secure.sh --can-only "${MODE_ARGS[@]}" | grep -E "modo:|ERRO" || true

run() {  # pane, título, comando, [enter=1]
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

tmux split-window -v -t "${SESSION}:demo.0" -c "${REPO}" -l 8      # 1 = baixo (atacante)
tmux split-window -v -t "${SESSION}:demo.0" -c "${REPO}" -l 50%    # 1 = meio
tmux split-window -h -t "${SESSION}:demo.0" -c "${REPO}"           # topo dividido
tmux split-window -h -t "${SESSION}:demo.2" -c "${REPO}"           # meio dividido
# índices finais: 0 topo-esq, 1 topo-dir, 2 meio-esq, 3 meio-dir, 4 baixo

# Painel 0: canplayer injeta a captura real no vcan_ecu (a origem do tráfego, antes
# de assinar) e o candump mostra esse tráfego legítimo. Ctrl+C encerra os dois.
run 0 "vcan_ecu: captura real em loop (antes de assinar)" \
    "bash -c 'canplayer -I ${LOG} -l i vcan_ecu=vcan0 & trap \"kill \$! 2>/dev/null\" EXIT; candump -td -c vcan_ecu'"
run 1 "vcan0: barramento compartilhado (assinado + ataque)" "candump -td -c vcan0"
run 2 "vcan_car: o que o carro recebe" "candump -td vcan_car"
run 3 "painel do rx_gateway (vereditos e alertas)" "${PY} secoc/panel.py"
run 4 "ATACANTE: aperte ENTER para atacar, Ctrl+C para parar" \
    "${PY} cyberattacks_module.py --feature hand_brake --period 0.001" 0

tmux new-window -t "${SESSION}" -n ids -c "${REPO}"
tmux send-keys -t "${SESSION}:ids" "${PY} intrusion_detection_module.py --detector id_time" Enter
tmux new-window -t "${SESSION}" -n shell -c "${REPO}"
tmux select-window -t "${SESSION}:demo"
tmux select-pane -t "${SESSION}:demo.4"

if [[ ${ATTACH} -eq 1 ]]; then
    exec tmux attach -t "${SESSION}"
fi
