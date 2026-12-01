# SecOC-lite: defesa contra CAN Injection para o YES, CARLA CAN

No ataque **CAN Injection** (Tindell, 2023; CVE-2023-29389), o atacante injeta frames forjados
no barramento, e as ECUs os aceitam porque as mensagens internas não são autenticadas. O
YES, CARLA CAN reproduz isso: o `cyberattacks_module.py` forja o `hand_brake` (0x604) e trava
o carro no CARLA.

Este plugin autentica as mensagens de atuação no estilo **AUTOSAR SecOC**: cada frame leva um
*freshness value* e um AES-CMAC de 24 bits. Frames sem MAC válido, forjados ou repetidos não
chegam ao carro. Nenhum arquivo do projeto original é alterado: tudo fica em `secoc/` e se
encaixa pelo `--vcan` que os módulos já aceitam.

```
 vehicle_controls ─► vcan_ecu ─► [tx_adapter: assina] ─► vcan0 ◄── atacante (vcan1 + cangw)
 CARLA client     ◄─ vcan_car ◄─ [rx_gateway: verifica] ◄─ vcan0
```

## Como rodar

### 1. Testes e avaliação (sem sudo e sem CARLA; Linux ou Mac)

```bash
secoc/scripts/reproduce.sh            # instala dependências, roda os testes e a avaliação (~3 min)
secoc/scripts/reproduce.sh --quick    # versão rápida (3 s por cenário)
```

O script imprime uma tabela com cada ataque (spoofing, fuzzy, forgery, replay) com e sem
defesa, e grava `secoc/results/` (`results.csv`, `results.json`, `hand_brake.png`).

### 2. Demo com o CARLA (VM Linux)

```bash
secoc/scripts/up_secure.sh --map Town01      # sobe CARLA, AVTP, vcans e o plugin (pede sudo)
python3 secoc/panel.py               # terminal 2: painel do gateway
candump -td vcan0                    # terminal 3: barramento
python3 cyberattacks_module.py --feature hand_brake --period 0.001   # terminal 4: ataque
```

Com o SecOC, o carro **continua andando** e o painel mostra os frames rejeitados.

Para comparar **sem defesa**, suba com `--passthrough` (mesma topologia, sem criptografia). Com
o mesmo ataque, o freio de mão trava:

```bash
secoc/scripts/down_secure.sh && secoc/scripts/up_secure.sh --passthrough --map Town01
```

Replay de frames legítimos (o gateway os rejeita):

```bash
candump -f /tmp/replay.log vcan0,604:7FF               # capture segurando SPACE; Ctrl+C
canplayer -I /tmp/replay.log -l i -t -g 1 vcan1=vcan0  # replay tardio: cai em auth_failed
secoc/scripts/replay_fast.sh                           # replay rápido: cai em replay (FV repetido)
```

O `canplayer` reinjeta segundos depois (FV fora da janela → `auth_failed`); o `replay_fast.sh`
captura e reinjeta em milissegundos, dentro da janela, acionando a defesa de freshness (`replay`).

Para encerrar: `secoc/scripts/down_secure.sh`

### 3. Só a parte CAN, sem o CARLA (VM Linux)

```bash
secoc/scripts/up_secure.sh --can-only
candump vcan_car &
cansend vcan_ecu 604#00     # legítimo: chega em vcan_car
cansend vcan1 604#01        # atacante: não chega
secoc/scripts/down_secure.sh --can-only
```

### 4. Demo rápida em tmux (sem CARLA)

Alternativa mais rápida à seção 3: um único comando sobe as interfaces e o plugin e abre
uma sessão tmux com todos os painéis já rodando. Útil para mostrar o efeito da defesa sem
precisar do CARLA nem abrir vários terminais à mão.

```bash
secoc/scripts/tmux_demo.sh                 # com SecOC
secoc/scripts/tmux_demo.sh --passthrough   # baseline sem defesa
secoc/scripts/tmux_demo.sh --stop          # encerra a sessão e remove as interfaces
```

A janela `demo` segue o caminho de um frame: **vcan_ecu** antes de assinar (painel 0),
**vcan0** no barramento já assinado e com o ataque (painel 1), **vcan_car** com o que o carro
recebe (painel 2) e o **painel do gateway** com os vereditos e alertas (painel 3). O painel 4
dispara o ataque ao apertar ENTER. Há ainda uma janela `ids` com o detector `id_time` e uma
janela `shell` livre (p.ex. para o `secoc/scripts/replay_fast.sh`). Precisa de `tmux` e
can-utils; a subida das interfaces pede sudo, como o `up_secure.sh`.

## Requisitos

Os mesmos do projeto (conda env `n4s_env`, `python-can`, `cantools`) mais o `cryptography`
(`secoc/requirements.txt`). A demo usa o can-utils (`candump`, `cansend`, `canplayer`).
