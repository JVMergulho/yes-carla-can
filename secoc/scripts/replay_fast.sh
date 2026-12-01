#!/usr/bin/env bash
# =============================================================================
# replay_fast.sh — demonstra a defesa de REPLAY do SecOC-lite ao vivo.
#
# O replay com `canplayer` (ver README) reinjeta uma captura segundos depois, e o
# gateway o barra como `auth_failed`: o FV já saiu da janela de ±100 ms e o MAC
# reconstruído não confere. Este script mostra o outro caso, o replay *rápido*:
# captura um frame assinado do barramento e o reinjeta em milissegundos, ainda
# dentro da janela. Aí o MAC confere, mas o FV não é novo, e o gateway o barra
# como `REPLAY` — a única defesa que pega esse caso. É o equivalente ao vivo do
# cenário `replay_fast` do evaluate.py.
#
# Usa só candump + cansend (como o handoff pede para replay); não injeta nada
# forjado, só reenvia frames legítimos que já passaram pelo barramento.
#
# Rode num Linux com a demo em modo SecOC no ar (p.ex. via secoc/scripts/tmux_demo.sh):
#     secoc/scripts/replay_fast.sh              # 0x604 (hand_brake), 200 reenvios
#     secoc/scripts/replay_fast.sh 601 100      # outro ID, N reenvios
#     COUNT=0 secoc/scripts/replay_fast.sh      # sem fim (Ctrl+C para parar)
#
# Variáveis: BUS (padrão vcan0), ATTACKER (padrão vcan1).
# =============================================================================
set -euo pipefail

ID="${1:-604}"
COUNT="${2:-${COUNT:-200}}"
BUS="${BUS:-vcan0}"
ATTACKER="${ATTACKER:-vcan1}"

command -v candump >/dev/null || { echo "candump não encontrado (instale can-utils)."; exit 1; }
command -v cansend >/dev/null || { echo "cansend não encontrado (instale can-utils)."; exit 1; }

echo "Replay rápido de 0x${ID}: captura em ${BUS}, reinjeta em ${ATTACKER} dentro da janela de freshness."
[[ "${COUNT}" == "0" ]] && echo "(sem limite; Ctrl+C para parar)" || echo "(${COUNT} reenvios)"

i=0
while [[ "${COUNT}" == "0" || ${i} -lt ${COUNT} ]]; do
    # -L: formato de log "(ts) iface ID#DADOS"; o 3o campo (ID#DADOS) já é o que
    # o cansend espera. -n 1: pega o próximo frame do ID e sai. A captura e o
    # reenvio ocorrem em poucos ms, bem abaixo da tolerância de 100 ms do FV.
    frame=$(candump -n 1 -L "${BUS},${ID}:7FF" | awk '{print $3}')
    [[ -n "${frame}" ]] && cansend "${ATTACKER}" "${frame}"
    i=$((i + 1))
done

echo "Fim. No painel do gateway, a coluna 'replay' de 0x${ID} deve ter subido."
