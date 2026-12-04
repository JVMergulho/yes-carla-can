#!/usr/bin/env bash
# =============================================================================
# replay_fast.sh — demonstrate the SecOC-lite REPLAY defense live.
#
# The canplayer replay (see README) reinjects a capture seconds later, and the
# gateway blocks it as `auth_failed`: the FV has left the ±100 ms window and the
# reconstructed MAC doesn't match. This script shows the other case, the *fast* replay:
# it captures a signed frame off the bus and reinjects it within milliseconds, still
# inside the window. There the MAC matches but the FV is not new, so the gateway blocks it
# as `REPLAY` — the only defense that catches this case. It's the live equivalent of the
# `replay_fast` scenario in evaluate.py.
#
# Uses only candump + cansend (as the handoff asks for replay); it injects nothing
# forged, only resends legit frames that already crossed the bus.
#
# Run on a Linux box with the demo up in SecOC mode (e.g. via secoc/scripts/tmux_demo.sh):
#     secoc/scripts/replay_fast.sh              # 0x604 (hand_brake), 200 resends
#     secoc/scripts/replay_fast.sh 601 100      # another ID, N resends
#     COUNT=0 secoc/scripts/replay_fast.sh      # endless (Ctrl+C to stop)
#
# Variables: BUS (default vcan0), ATTACKER (default vcan1).
# =============================================================================
set -euo pipefail

ID="${1:-604}"
COUNT="${2:-${COUNT:-200}}"
BUS="${BUS:-vcan0}"
ATTACKER="${ATTACKER:-vcan1}"

command -v candump >/dev/null || { echo "candump not found (install can-utils)."; exit 1; }
command -v cansend >/dev/null || { echo "cansend not found (install can-utils)."; exit 1; }

echo "Fast replay of 0x${ID}: capture on ${BUS}, reinject on ${ATTACKER} inside the freshness window."
[[ "${COUNT}" == "0" ]] && echo "(no limit; Ctrl+C to stop)" || echo "(${COUNT} resends)"

i=0
while [[ "${COUNT}" == "0" || ${i} -lt ${COUNT} ]]; do
    # -L: log format "(ts) iface ID#DATA"; the 3rd field (ID#DATA) is exactly what
    # cansend expects. -n 1: grab the next frame of that ID and exit. Capture and
    # resend happen within a few ms, well below the FV's 100 ms tolerance.
    frame=$(candump -n 1 -L "${BUS},${ID}:7FF" | awk '{print $3}')
    [[ -n "${frame}" ]] && cansend "${ATTACKER}" "${frame}"
    i=$((i + 1))
done

echo "Done. In the gateway panel, the 'replay' column for 0x${ID} should have risen."
