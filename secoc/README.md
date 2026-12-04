# SecOC-lite: defense against CAN Injection for YES, CARLA CAN

In a **CAN Injection** attack (Tindell, 2023; CVE-2023-29389) the attacker injects forged
frames onto the bus and the ECUs accept them because the internal messages are not
authenticated. YES, CARLA CAN reproduces this: `cyberattacks_module.py` forges the
`hand_brake` (0x604) and locks the car in CARLA.

This plugin authenticates the actuation messages **AUTOSAR-SecOC style**: every frame carries
a *freshness value* and a 24-bit AES-CMAC. Frames without a valid MAC, forged or replayed,
never reach the car. No original project file is changed: everything lives in `secoc/` and
plugs in through the `--vcan` that the modules already accept.

```
 vehicle_controls ─► vcan_ecu ─► [tx_adapter: sign]   ─► vcan0 ◄── attacker (vcan1 + cangw)
 CARLA client     ◄─ vcan_car ◄─ [rx_gateway: verify] ◄─ vcan0
```

## How to run

### 1. Tests and evaluation (no sudo, no CARLA; Linux or Mac)

```bash
secoc/scripts/reproduce.sh            # installs deps, runs the tests and the evaluation (~3 min)
secoc/scripts/reproduce.sh --quick    # quick version (3 s per scenario)
```

The script prints a table for each attack (spoofing, fuzzy, forgery, replay) with and without
defense, and writes `secoc/results/` (`results.csv`, `results.json`, `hand_brake.png`).

### 2. Step-by-step demo (one terminal per piece)

`demo.sh` brings up the plugin and the "driver" (the real capture replayed in a loop on
`vcan_ecu`) in the background and prints what to run in the other terminals. **By default it
uses CARLA** (headless, no window — needs a GPU and CARLA installed via
`0_install_dependencies.sh`); **`--no-carla`** keeps only the bus, with the CAN log in a loop.

**Terminal 1 — start the demo:**
```bash
secoc/scripts/demo.sh              # CARLA headless (default)
# or, without CARLA (bus only):
secoc/scripts/demo.sh --no-carla
```

**Terminal 2 — gateway panel (verdicts and alerts):**
```bash
python3 secoc/panel.py
```

**Terminal 3 — what reaches the car:**
```bash
candump -td vcan_car
```

**Terminal 4 — vehicle speed (CARLA mode only; proves the physics without a camera):**
```bash
python3 secoc/scripts/vehicle_speed.py
```

**Terminal 5 — the attack (fire it to compare before/after):**
```bash
python3 cyberattacks_module.py --feature hand_brake --period 0.001
```

With **SecOC** the forged hand brake is rejected: the panel counts the dropped frames, nothing
new reaches `vcan_car` and the car **keeps driving**. To see the attack succeed, bring up the
**no-defense** baseline (same topology, no crypto) — the hand brake engages and the speed drops
to zero:
```bash
secoc/scripts/demo.sh --stop && secoc/scripts/demo.sh --passthrough
```

Stop: `secoc/scripts/demo.sh --stop`.

Want to drive yourself, with the CARLA window and the keyboard (original flow)? Use
`secoc/scripts/demo.sh --gui` (needs a display/VNC).

### 3. Quicker alternative: everything in one tmux session

Same demo as section 2, but in a single command with all the panels already open:

```bash
secoc/scripts/tmux_demo.sh              # SecOC + CARLA headless
secoc/scripts/tmux_demo.sh --no-carla   # bus only, no CARLA
secoc/scripts/tmux_demo.sh --passthrough   # no-defense baseline
secoc/scripts/tmux_demo.sh --stop          # tear everything down
```

The `demo` window follows a frame's path: **vcan_ecu** before signing (pane 0), **vcan0** on the
bus already signed and with the attack (pane 1), **vcan_car** with what the car receives (pane 2)
and the **gateway panel** (pane 3); pane 4 fires the attack on ENTER. There is also an `ids`
window (the `id_time` detector), a `vel` window with the vehicle speed (CARLA mode only) and a
free `shell` window (e.g. for `replay_fast.sh`).

### 4. Replay (demonstrates the freshness defense)

```bash
candump -f /tmp/replay.log vcan0,604:7FF               # capture while holding SPACE; Ctrl+C
canplayer -I /tmp/replay.log -l i -t -g 1 vcan1=vcan0  # late replay: lands in auth_failed
secoc/scripts/replay_fast.sh                           # fast replay: lands in replay (repeated FV)
```

`canplayer` reinjects seconds later (FV outside the window → `auth_failed`); `replay_fast.sh`
captures and reinjects within milliseconds, inside the window, triggering the freshness defense
(`replay`).

### 5. Quick test without CARLA (Checkpoint 2)

```bash
secoc/scripts/up_secure.sh --can-only
candump vcan_car &
cansend vcan_ecu 604#00     # legit: reaches vcan_car
cansend vcan1 604#01        # attacker: does not reach it
secoc/scripts/down_secure.sh --can-only
```

## Requirements

The same as the project (conda env `n4s_env`, `python-can`, `cantools`) plus `cryptography`
(`secoc/requirements.txt`). The demo uses can-utils (`candump`, `cansend`, `canplayer`). The
headless CARLA mode also needs the CARLA server (via `0_install_dependencies.sh`) and `Xvfb`.
