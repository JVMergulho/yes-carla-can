# SecOC-lite: plugin de defesa contra CAN Injection para o YES, CARLA CAN

Este plugin autentica as mensagens de atuação do [YES, CARLA CAN](../README.md) no estilo do
**AUTOSAR SecOC**. Ele entra como um plugin acoplável: **nenhum arquivo do projeto original é
modificado**. Tudo fica nesta pasta `secoc/`, e o encaixe usa o argumento `--vcan` que o
`CARLA_client_module.py` e o `vehicle_controls_module.py` já aceitam.

```
git diff --stat <commit-base> -- . ':!secoc'   # vazio: nenhum arquivo pré-existente alterado
```

---

## 1. Motivação: CAN Injection e por que autenticação

O **CAN Injection** (Ken Tindell, 2023; CVE-2023-29389) foi usado para roubar um Toyota RAV4
pelo conector do farol. O dispositivo do ladrão forja os frames da ECU da *smart key* ("chave
válida", "destrancar portas"). As outras ECUs aceitam porque o veículo segue a **defesa de
perímetro**: só o enlace de rádio da chave é protegido, e as mensagens internas não são
autenticadas. O injetor ainda tem um transceiver modificado (*dominant-override*) que impede as
outras ECUs de transmitir. Com isso, defesas baseadas em *error frames* deixam de funcionar.

Segundo o Tindell, restam duas defesas contra esse injetor: um gateway de segurança, que não
resolve se o atacante já está no segmento confiável, e a **proteção criptográfica dos frames**
(AUTOSAR SecOC, CryptoCAN). Este plugin implementa a segunda.

O YES, CARLA CAN reproduz a **metade lógica** do ataque: os receptores confiam em qualquer frame
com o ID certo, e o `cyberattacks_module.py` forja `hand_brake` (0x604), `doors` (0x60C) etc. com
efeito visível no CARLA. Ele **não reproduz a metade elétrica**. O `vcan` trabalha com frames
inteiros: não tem recessivo/dominante, arbitragem, ACK, error frames nem bus-off, e o spoofing
"vence" por inundação (*last-writer-wins*). Por isso a defesa é avaliada contra spoofing, fuzzy,
forja e replay. O argumento vale para o ataque real porque **o MAC independe da camada física**:
mesmo silenciando as outras ECUs, o injetor continua sem a chave.

## 2. Arquitetura

```
 vehicle_controls ──► vcan_ecu ──► [tx_adapter: assina] ──► vcan0 (barramento compartilhado)
                                                               ▲
                                        atacante ► vcan1 ──cangw┘
                                                               │
 CARLA client ◄── vcan_car ◄── [rx_gateway: verifica/filtra] ◄─┘
             └──────────────► [rx_gateway: sensores] ──────────► vcan0
```

| Componente | Papel |
|---|---|
| `vcan_ecu` | barramento privado do emissor; o `vehicle_controls_module.py` roda com `--vcan vcan_ecu` |
| `tx_adapter.py` | lê `vcan_ecu`, protege os IDs de atuação e publica em `vcan0`; os demais IDs passam inalterados |
| `vcan0` | o barramento "do carro", onde o atacante injeta via `vcan1` + `cangw` (como no original) |
| `rx_gateway.py` | `vcan0 → vcan_car`: repassa IDs protegidos **só se autênticos**, já sem FV/MAC e com o DLC original; repassa IDs do DBC não protegidos; descarta IDs fora do DBC. `vcan_car → vcan0`: devolve a telemetria dos sensores, para que `candump vcan0` e o IDS vejam o tráfego completo |
| `vcan_car` | barramento privado do receptor; o `CARLA_client_module.py` roda com `--vcan vcan_car` |

**Premissa do modelo:** os adaptadores fazem o papel da camada SecOC *dentro* das ECUs.
`vcan_ecu` e `vcan_car` representam o interior de cada ECU, inacessível ao atacante.

Para evitar loops, cada processo abre **um** `can.Bus` por interface, usa o mesmo objeto para
enviar e receber e mantém `receive_own_messages=False`. Assim o gateway nunca relê o que ele
mesmo publicou. O teste `test_no_loop_when_idle` verifica que o barramento parado continua parado.

| Arquivo | Conteúdo |
|---|---|
| `secoc.py` | biblioteca: `SecOC.protect/verify`, chaves, IDs protegidos a partir do DBC |
| `keygen.py` | gera a chave (hex, permissão 600) |
| `tx_adapter.py`, `rx_gateway.py` | os dois adaptadores (classes reutilizáveis + CLI) |
| `panel.py` | mostra o painel do gateway quando ele roda em background |
| `up_secure.sh`, `down_secure.sh` | sobem e derrubam o ambiente completo com o plugin |
| `evaluate.py` | experimento sem CARLA (interface `virtual` ou `socketcan`) |
| `reproduce.sh` | o script de reprodução: dependências, testes e avaliação |
| `tests/` | testes da biblioteca e dos adaptadores |
| `results/` | resultados de exemplo (`results.csv`, `results.json`, `hand_brake.png`) |

O plugin **não importa `can_network`**: o `can_network/__init__.py` importa `network.py`, que
importa `carla`. A biblioteca e a avaliação leem o DBC direto com `cantools` e rodam sem CARLA.

## 3. Formato do frame e regras de aceitação

Referência de projeto: **SecOC Profile 1**, com AES-CMAC truncado em 24 bits e freshness value
truncado em 8 bits. Todo frame protegido tem **8 bytes** (Classical CAN):

| Bytes | Conteúdo |
|---|---|
| 0–3 | payload original do DBC, completado com zeros até 4 bytes |
| 4 | 8 bits menos significativos do freshness value (FV) |
| 5–7 | 24 bits mais significativos do AES-128-CMAC |

```
MAC = CMAC_K( CAN-ID (4 B, big-endian) ‖ payload (4 B) ‖ FV completo (8 B, big-endian) )
```

Incluir o CAN ID impede reaproveitar o MAC de uma mensagem em outra. Incluir o FV **completo**
(e não só os 8 bits transmitidos) faz um replay antigo falhar no MAC.

**Freshness baseado em tempo.** No emissor, `FV = max(agora_em_ms, último_FV_enviado[id] + 1)`,
estritamente crescente por ID. Todos os nós rodam no mesmo host e compartilham o relógio, o
equivalente ao tempo global sincronizado do SecOC (AUTOSAR StbM). Isso dispensa ressincronizar
contadores quando um módulo reinicia. O receptor reconstrói o FV completo como o valor **mais
próximo** do timestamp de recepção cujos 8 bits menos significativos coincidem com o byte 4.

**Regras de aceitação** (nesta ordem):

1. O frame tem 8 bytes? Senão → `MALFORMED`. É o caso dos frames de 1–2 bytes do `cyberattacks_module.py`.
2. O MAC sobre o FV reconstruído confere (`hmac.compare_digest`) **e** |FV − timestamp| ≤ tolerância? Senão → `AUTH_FAILED`. Os dois casos não são diferenciados, para não vazar informação.
3. O FV é maior que o último FV aceito para aquele ID? Senão → `REPLAY`.
4. Caso contrário → `ACCEPTED`: atualiza o último FV aceito e devolve o payload.

IDs não protegidos → `NOT_PROTECTED`, com o payload intacto. A tolerância padrão é **100 ms** e
precisa ser **< 128 ms** (metade do ciclo de 8 bits). Acima disso a reconstrução fica ambígua, e
o construtor lança `ValueError`.

**IDs protegidos.** Por padrão, as 10 mensagens de atuação que existirem no DBC: THROTTLE 0x600,
BRAKE 0x601, STEER 0x602, REVERSE 0x603, HAND_BRAKE 0x604, AUTOPILOT 0x605,
MANUAL_TRANSMISSION 0x606, GEAR 0x607, DOORS 0x60C e GENERAL_LIGHTS 0x60D, todas com DLC ≤ 4.
Se o DBC definir o atributo de mensagem `GenMsgSecOC` (`BA_DEF_ BO_ "GenMsgSecOC" INT 0 1;`),
ele passa a ser a fonte de verdade. Uma mensagem protegida com mais de 4 bytes gera `ValueError`.

## 4. Como reproduzir

Um comando, **sem sudo e sem CARLA** (VM Ubuntu/Debian ou Mac):

```bash
secoc/reproduce.sh            # 10 s por cenário (~3 min)
secoc/reproduce.sh --quick    # 3 s por cenário
```

O script:

1. escolhe o Python (o conda env `n4s_env`, se existir; senão cria `secoc/.venv`) e instala o que falta;
2. gera uma chave temporária;
3. roda `python -m pytest tests secoc/tests` (os 62 testes originais + os do plugin);
4. roda `python secoc/evaluate.py --interface virtual` e imprime as tabelas;
5. imprime os comandos da demo completa com CARLA.

A única dependência nova é o `cryptography` (`secoc/requirements.txt`). Para rodar as partes
separadamente:

```bash
python -m pytest tests secoc/tests                      # sempre a partir da raiz
python secoc/evaluate.py --interface virtual --duration 10 --seed 1
python secoc/evaluate.py --scenarios spoofing,replay --modes secoc --duration 5
```

## 5. Demo com CARLA

Na VM, com o CARLA e o can-utils instalados (`0_install_dependencies.sh`):

```bash
# Terminal 1: o ambiente (mesmos passos do 1_up_environment.sh; só mudam os --vcan)
secoc/up_secure.sh --map Town01
#   gera secoc/secoc.key se não existir, sobe CARLA + AVTP, cria vcan0/vcan1/cangw +
#   vcan_ecu/vcan_car, inicia rx_gateway e tx_adapter em background (secoc/logs/) e
#   pede para iniciar o receiver AVTP, como o original

# Terminal 2: painel do gateway         # Terminal 3: barramento compartilhado
python3 secoc/panel.py                   candump -td vcan0
```

Roteiro:

1. **Dirigir normalmente** pelo teclado: sem regressão perceptível (a mediana da latência adicionada pelos dois saltos fica abaixo de 1 ms; veja a seção 6). No `candump vcan0`, os IDs 0x600–0x60D aparecem com 8 bytes.
2. **Ataque com SecOC:** `python3 cyberattacks_module.py --feature hand_brake --period 0.001`. O carro **continua andando**, e o painel mostra as rejeições `malformed` em 0x604 e o alerta `[SecOC] ALERTA: N frames rejeitados em 0x604 nos últimos 2 s`.
3. **Replay:** capture frames legítimos enquanto segura `SPACE` no vehicle controls, depois reinjete pelo atacante. O painel acusa `auth_failed`, porque o FV reconstruído é outro e o MAC não confere:
   ```bash
   candump -l vcan0,604:7FF                     # Ctrl+C depois de alguns segundos
   canplayer -I candump-*.log -l i vcan1=vcan0   # <interface de envio>=<interface do log>
   ```
4. **Baseline sem defesa** (mesma topologia, mesmos saltos, sem criptografia): o freio de mão trava, como no Experimento #1 original.
   ```bash
   secoc/down_secure.sh && secoc/up_secure.sh --passthrough --map Town01
   python3 cyberattacks_module.py --feature hand_brake --period 0.001
   ```
5. Encerrar: `secoc/down_secure.sh`. Ele para o plugin, chama o `2_down_environment.sh` original e remove `vcan_ecu`/`vcan_car`.

Teste rápido **sem CARLA** (Checkpoint 2):

```bash
secoc/up_secure.sh --can-only
candump vcan_car &
cansend vcan_ecu 604#00     # chega em vcan_car como 604#00
cansend vcan1 604#01        # NÃO chega em vcan_car (malformed)
candump vcan0               # frames de 8 bytes nos IDs protegidos
secoc/down_secure.sh --can-only
```

Os processos também rodam à mão, por exemplo
`python3 secoc/rx_gateway.py --key secoc/secoc.key --bus vcan0 --car vcan_car --log-csv gw.csv`
(painel no próprio terminal) e `python3 secoc/tx_adapter.py --key secoc/secoc.key --src vcan_ecu --dst vcan0`.

## 6. Resultados

Saída de `python secoc/evaluate.py --interface virtual --duration 10 --seed 1`
(Python 3.9, python-can 4.6.1, Mac M2). Arquivos em [`results/`](results/): `results.csv`,
`results.json` e `hand_brake.png`. Cada cenário roda 10 s, com o motorista legítimo enviando
as mensagens de atuação nos períodos do DBC (HAND_BRAKE = 0) e o atacante escrevendo direto no
`bus`. "HB=1" é a fração do tempo de ataque em que o receptor estava com o freio de mão puxado.

| Cenário | Modo | Frames do atacante | Atacante aceito | Legítimos rejeitados | HB=1 (tempo) | Rejeições (malformed / auth_failed / replay) |
|---|---|---:|---:|---:|---:|---|
| spoofing | sem defesa | 7376 | 100% | 0% | **99,7%** | – |
| spoofing | SecOC | 7388 | **0%** | 0% | **0%** | 7388 / 0 / 0 |
| fuzzy | sem defesa | 12 | 100% | 0% | 1,2% | – |
| fuzzy | SecOC | 12 | **0%** | 0% | 0% | 12 / 0 / 0 |
| forgery | sem defesa | 7335 | 100% | 0% | **99,7%** | – |
| forgery | SecOC | 7378 | **0%** | 0% | **0%** | 0 / 7378 / 0 |
| replay | sem defesa | 4995 | 100% | 0% | **99,7%** | – |
| replay | SecOC | 5036 | **0%** | 0% | **0%** | 0 / 5036 / 0 |
| replay_fast | sem defesa | 472 | 100% | 0% | 0% | – |
| replay_fast | SecOC | 472 | **0%** | 0% | 0% | 0 / 0 / 472 |

- **spoofing:** `hand_brake` 0x604#01 a cada 1 ms, como no Experimento #1. Sem defesa, o atacante mantém o freio puxado 99,7% do tempo; com SecOC, os frames de 1 byte caem em `MALFORMED`.
- **fuzzy:** payloads conhecidos sorteados a cada 0,5–1,0 s, como o `fuzzy` do módulo. Sem defesa, todos são aceitos (portas, luzes, ré...); o freio de mão só é atingido quando sorteado, daí o 1,2%.
- **forgery:** um atacante que conhece o formato mas não a chave: 0x604 com 8 bytes, payload 01 e FV/MAC aleatórios. Todos caem em `AUTH_FAILED`.
- **replay:** frames protegidos legítimos de HAND_BRAKE = 1, capturados no `bus` nos primeiros 30% do cenário (o motorista puxa o freio) e reenviados em rajada depois. O FV reconstruído pelo receptor é outro, o MAC não confere, e o resultado é `AUTH_FAILED`.
- **replay_fast** (variante): cada frame legítimo é reenviado 20 ms depois, dentro da janela. O MAC confere, mas o FV não é maior que o último aceito, e o resultado é `REPLAY`.

**Overhead sem ataque** (cenário `none`):

| Modo | Latência ecu→car, mediana | p99 | Frames/s no bus | Bytes de dados/s | Ocupação estimada a 500 kbit/s |
|---|---:|---:|---:|---:|---:|
| sem defesa | 0,26 ms | 1,22 ms | 49,6 | 162 | 0,72% |
| SecOC | 0,41 ms | 5,25 ms | 49,0 | 392 | 1,09% |

- A latência inclui os dois saltos (`tx_adapter` e `rx_gateway`) em Python, com threads disputando o GIL. A mediana fica bem abaixo de 1 ms; o p99 reflete o agendamento de threads do Python, não o custo criptográfico.
- O custo medido à parte com `timeit` foi `protect` **3,2 µs** e `verify` **4,0 µs** (Python + OpenSSL, arm64). O Tindell cita ~40 µs numa MCU.
- O payload protegido sempre ocupa 8 bytes, então a carga de dados sobe ~2,4×. Em bits no fio (com o overhead do frame CAN, sem *bit stuffing*), a ocupação vai de 0,72% para 1,09% de um barramento de 500 kbit/s.

![HAND_BRAKE no receptor, com e sem SecOC](results/hand_brake.png)

Com `--interface socketcan`, a mesma avaliação roda nas interfaces reais da VM. Crie-as antes
com `secoc/up_secure.sh --interfaces-only`. Nesse modo a origem dos frames é separada por
contagem, como explicado na seção 8.

## 7. Limitações

- **O vcan não reproduz o dominant-override.** O emissor legítimo nunca é silenciado. A defesa é demonstrada contra spoofing, fuzzy, forja e replay; o argumento vale para o ataque real porque o MAC independe da camada física.
- **Disponibilidade não é protegida.** O SecOC impede o carro de *obedecer* ao atacante, mas não impede negação de serviço. Trabalho futuro: um fail-safe por timeout quando faltam frames autênticos.
- **MAC de 24 bits.** A chance de forja é 2⁻²⁴ por tentativa, e num vcan sem limite de banda a força bruta é viável em teoria. O alerta do gateway mitiga; CAN FD permitiria um MAC maior.
- **Chave única de grupo, num arquivo.** A gestão real de chaves (por veículo, provisionamento, HSM/SHE) fica fora do escopo.
- **A segurança depende do isolamento de `vcan_ecu`/`vcan_car`,** que é premissa do modelo.
- **O IDS de ML existente** foi treinado com payloads sem SecOC e veria os frames de 8 bytes no `vcan0` como anômalos. Não é tratado aqui.
- **Sensores com mais de 4 bytes ficam sem proteção** em Classical CAN.
- **Fonte única de tempo.** O freshness por tempo supõe relógios sincronizados (aqui, o mesmo host). Em ECUs separadas seria preciso o StbM ou um contador com ressincronização.

## 8. Notas de implementação (Etapa 0: o que foi confirmado no código original)

- **`can_network/network.py`.** O `CAN_Network` abre `can.ThreadSafeBus(interface="socketcan", channel=..., receive_own_messages=True)`. Os envios passam pelos métodos `send_*`, e a atuação recebida é lida por `recv_msg()`, chamado em `gui/keyboard_control.py` a cada ciclo de `parse_events`.
- **Bug do `recv_msg()` (confirmado, não corrigido no original).** `recv_msg()` chama `self.db.decode_message(...)` *antes* do `try/except KeyError`. Um frame com ID fora do DBC, como o `0x000` do DoS do `cyberattacks_module.py`, gera `KeyError` (reproduzido com o stub de `carla` dos testes). Nada no caminho `parse_events` → `game_loop` captura a exceção, então o CARLA client cai. Com o plugin, o `rx_gateway` descarta IDs fora do DBC, e esses frames nunca chegam ao client (teste `test_unknown_id_is_dropped`). No modo `--passthrough` o gateway repassa tudo, como o barramento original, então o bug continua presente.
- **`data/carla.dbc`.** As mensagens de atuação têm DLC ≤ 4: THROTTLE, BRAKE, STEER, AUTOPILOT e GEAR com 4 B; REVERSE, HAND_BRAKE, MANUAL_TRANSMISSION e DOORS com 1 B; GENERAL_LIGHTS com 2 B. Os sensores (0x60E–0x614) têm de 2 a 8 bytes e não são protegidos. Ciclos (`GenMsgCycleTime`): 100 ms para THROTTLE/BRAKE/STEER; 200 ms para REVERSE/HAND_BRAKE/GEAR; 500 ms para AUTOPILOT/MANUAL_TRANSMISSION; DOORS e GENERAL_LIGHTS são por evento.
- **`cyberattacks_module.py`.** Transmite em `vcan1` por padrão; o `1_up_environment.sh` liga `vcan1 ↔ vcan0` com `cangw` nos dois sentidos. O spoofing envia frames de 1–2 bytes (`attacks/reverse_engineering.py`), que o gateway rejeita como `MALFORMED`. O `attacks/reverse_engineering.py` não importa nada do projeto, então a avaliação o reaproveita.
- **`1_up_environment.sh`.** Sobe o servidor CARLA, configura a rede AVTP (`avtp_network/setup.sh --capture`, namespaces `sender`/`receiver`/`switch`, `veth-s` movida para o host), cria `vcan0`, `vcan1` e o `cangw`, pede para iniciar o receiver AVTP e espera um ENTER, e então inicia o `CARLA_client_module.py` (`sudo -E`) e o `vehicle_controls_module.py` (`sudo`).
- **O CARLA client depende do AVTP.** `gui/world.py` sempre cria o `RGBCameraSensor` (`sensors/camera.py`), que chama `get_if_hwaddr("veth-s")` e faz `sys.exit(1)` se a interface não existir. Por isso o `up_secure.sh` reproduz a configuração do AVTP e a pausa para o receiver.
- **Ponto de acoplamento.** Os dois módulos aceitam `--vcan`. O CARLA client usa esse canal também no painel de tráfego da janela (`CANTrafficDisplay`), que passa a mostrar o tráfego já verificado de `vcan_car`. O `intrusion_detection_module.py` lê `vcan0` fixo e continua vendo o barramento compartilhado.
- **Atribuição de origem na avaliação.** Na interface `virtual`, o barramento do atacante recebe um rótulo próprio de canal: o python-can grava `msg.channel` a partir do `channel_id` de quem envia e roteia pela lista de filas do canal, que não muda. Assim o gateway sabe por qual porta cada frame entrou, sem olhar o conteúdo. Com `--interface socketcan` essa informação não existe, e a avaliação separa legítimos e atacante por contagem (aproximação indicada em `attribution` no CSV).
- **AUTOSAR IdsM.** No AUTOSAR, as falhas de verificação do SecOC alimentam o IdsM (*Intrusion Detection System Manager*). Aqui esse papel fica com o painel, o alerta e o `--log-csv` do `rx_gateway`.

## 9. Fontes

- YES, CARLA CAN: <https://github.com/luigiluz/yes-carla-can> (base: commit `765c9be`) e o artigo no SBRC 2026, Salão de Ferramentas: <https://sol.sbc.org.br/index.php/sbrc_estendido/article/view/42599>
- K. Tindell, *CAN Injection: keyless car theft* (2023): <https://kentindell.github.io/2023/04/03/can-injection/>
- K. Tindell, *The CAN Injection attack*, CAN Newsletter 2/2023: <https://www.can-cia.org/fileadmin/cia/documents/publications/cnlm/june_2023/cnlm_23-2_p20_the_can_injection_attack_ken_tindel_canis_automotive_labs.pdf>
- CryptoCAN (Canis Labs): <https://canislabs.com/cryptocan/>
- AUTOSAR, *Specification of Secure Onboard Communication* (SWS SecOC), SecOC Profile 1
- python-can: <https://python-can.readthedocs.io/> · cryptography (CMAC): <https://cryptography.io/en/latest/hazmat/primitives/mac/cmac/> · cantools: <https://cantools.readthedocs.io/>
