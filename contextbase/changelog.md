# Bitácora Histórica del Proyecto (Changelog)

Registro metódico del progreso técnico, las decisiones de arquitectura y la
evolución del sistema. Formato basado en Keep a Changelog.

---

## Cambios Realizados
- [2026-11-12] [commit] 875dbf8 docs(contextbase): record commit c1ed681
- [2026-11-12] [commit] c1ed681 feat(qa): cierre de la ola de endurecimiento y redeploy de campo
- [2026-11-12] QA 2026-11-12 (olea completa): endurecimiento de fallos y validacion. Implementado: BSSID/canal validados (fail-closed antes de tocar aire), scope YAML no-dict sin traceback, filtro de scope case-insensitive, live sin herramientas -> Exit 2 (nunca datos demo), resume validado contra scope (cadena de custodia), pcap truncado/incl_len imposible -> ValueError limpio, hashcat --outfile-format=3 (PSK con ':' ya no se trunca), artefactos con credenciales 0600 + escritura atomica, escape rich + sanitizacion MD/CSV de SSID, gate de MAC fail-closed (strict), --force-roe deja rastro en data/roe_bypass.log, SQLite WAL + busy_timeout, lease con PID (release no deslinca el ajeno), db-init saltea filas sin OUI, guardian difiere restore con captura viva (max 12 ticks) + heartbeat guardian.hb. Tests: 183 passed, 14 skipped (tests/test_guards.py nuevo + tests/test_resilience.py). Docs: matriz-validacion-auris-2026-11-12.md y estrategia-implementacion.md actualizados.
- [2026-11-12] [commit] d525928 docs(contextbase): record commit 23862cc
- [2026-11-12] [commit] 23862cc feat(qa): validation matrix, failure-path hardening and resilience tests
- [2026-11-12] [commit] 7abdb3b docs(contextbase): record field-hardening commit e2bd4ed
- [2026-11-12] [commit] e2bd4ed feat(field): field-hardening from Kali 2026-11-12 audit
- [2026-11-12] [auto] Sincronización automática de archivos modificados: .pytest_cache/v/cache/nodeids

### 2026-11-12 - Auditoria de campo Kali (ALEXANDRA) y tooling ath9k

- `monitor.py`: `iw {iface} set monitor none` (antes `control`: el driver ath9k
  entrega cero tramas con `control`; causa real de "no visible" en el primer
  run). Nuevo `get_current_channel()` / `set_channel()` (nl80211).
- `runner.py`: retirado `--rcascan=p` (hcxdumptool >= 7 rechaza `--rcascan`
  junto con `-w`); captura airodump afinada por `iw set channel` y SIN `-c`
  (el ioctl legacy deja la RX muerta en QCA9565).
- `cli.py`: `--target-channel` / `--target-ssid` para objetivos fuera del scan.
- `doctor.py`: reporta el canal actual de la radio (limitacion ath9k visible
  antes de auditar).
- `decision_engine.py`: lockout WPS ahora conserva CAPTURE_PMKID/
  CAPTURE_HANDSHAKE/PSK_* (retira solo vectores WPS; hallazgo de campo).
- `broadcom.py` + nuevo `pcap_ie.py`: evaluacion pasiva Broadcom/WPS desde
  pcap radiotap (parser propio, sin scapy en AURIS). Comando:
  `auris broadcom --pcap <captura>`.
- `fieldlease.py`: lease de radio para que el guardian no pelee una captura.
- `scripts/auris_guardian.sh`: health-check de enlace de gestion (NM restart +
  `nmcli con up` si wlan0 no reasocia en 60 s); el lease activo NO se salta.
- `scripts/auris_lab.sh`, `scripts/auris_lab_setup.sh`: instalacion de
  one-shot en Kali + accesos directos .desktop.
- Resultado campo: ALEXANDRA NO_BROADCOM_EVIDENCE (pasivo y upstream
  INCONCLUSIVE por deauth a STAs desconocidas); WPS lockout confirmado
  (cero intentos); PMKID en curso. Tests: 166 passed, 14 skipped.

### 2026-10-22 — Cadena de evaluación secuencial (`BROADCOM_EVAL`)

- `decision_engine.py`: las rutas WPS (pin de clase y v1.0) prepónen la fase
  `BROADCOM_EVAL`, que no forma parte de `ATTACK_PHASES`.
- `runner.py`: `_phase_broadcom_eval` ejecuta el fingerprint vendorizado con
  timeout y registra el veredicto. `PATCHED_HOSTAPD` marca `skipped` las fases
  exclusivas de WPS (`WPS_ONLY_PHASES`) y deja correr la ruta PSK; un AP
  vulnerable registra `zero_day_wps_broadcom`. Estado por objetivo
  (`_broadcom_patched`, `_broadcom_eval`) reiniciado en cada target y volcado
  como `broadcom_eval` en el JSON de sesión.
- `report_writer.py`: secciones `## Contraseñas recuperadas` y
  `## Vulnerabilidades verificadas`; notas de render al pie cuando se omite
  una subsección por datos faltantes; `write_passwords_file()` genera
  `reports/auris_<ts>_claves.txt` (`SSID;BSSID;tipo;clave`) solo con claves.
- `cli.py`: guardia de filas sin BSSID en el bucle de objetivos y cableado del
  TXT de claves tras el informe.
- `broadcom.py`: timeouts 240 s (`fingerprint`), 180 s (`_run`) y 120 s (YARA);
  `TimeoutExpired` → `BroadcomError` controlado, sin cuelgues del análisis.
- `targeting.py`: RSSI ausente suma el motivo "señal desconocida"; `brand_of`
  respeta primero la marca explícita de la fila.
- `vendor_profiles.py`: aviso único `[WARN] mapa OUI no disponible` si el
  archivo existe pero no parsea.
- Tests: `tests/test_eval_chain.py` (14 casos nuevos). Suite: 160 passed,
  14 skipped.

### 2026-10-22 — Selección autónoma de objetivos (`--auto`)

- `src/auris/targeting.py`: ranking explicable (señal, WPS abierto/lockout,
  WEP/WPA, WPA3 penalizado, clientes y catálogo Broadcom) con `--top N`.
- `run-all --auto` imprime el ranking y audita esa selección sin preguntar.
  No firma el RoE: en modo automático sigue exigiendo `--force-roe`.
- El resultado de cada AP guarda `broadcom_catalog` (modelos afectados del
  fabricante) en el JSON de sesión e informe.
- Tests: `tests/test_targeting.py` (8 casos). Suite: 146 passed, 14 skipped.

### 2026-10-22 — Integración funcional completa de Broadcom WPS

- `src/auris/broadcom.py`: catálogo offline (`lookup`), orquestación del
  fingerprinter (`fingerprint`, artefactos en `evidence/`) y escaneo YARA
  (`scan_firmware`, parser de salida). AURIS no importa scapy: ejecuta el
  script vendorizado como subproceso.
- `data/seed/broadcom_affected.csv`: 57 equipos afectados y 4 parcheados
  extraídos del README upstream (consulta sin red).
- `auris broadcom` pasa a tres modos mutuamente excluyentes: `--lookup`,
  `--firmware` y `--interface`+`--ssid`; `auris doctor` reporta artefactos,
  `yara` y `uv`.
- Tests nuevos en `tests/test_broadcom_catalog.py` (catálogo, parser YARA,
  fingerprint con runner inyectado, modos del CLI). Suite: 137 passed,
  14 skipped.

### 2026-10-20 — Publicación en GitHub

- Push de `main` a `REGT-URRED/AURIS.net`: `baa378f`, `a24a16e`, `cc7dd3a`,
  `55a742b` (más el amend `8400f30` con la referencia a #27).
- Issue upstream abierto: <https://github.com/qkaiser/broadcom-wps/issues/28>
  proponiendo una sección "Integrations" y ofreciendo un PR. El cuerpo vive en
  `docs/upstream/broadcom-wps-integration.md`.

### 2026-10-20 — Licencia y propuesta de integración upstream

- Se agregó `LICENSE` (MIT, 2026 REGT-URRED): el README lo declaraba pero el
  archivo no existía, lo que bloqueaba cualquier contribución upstream.
- `docs/upstream/broadcom-wps-integration.md`: texto listo para abrir un issue
  en `qkaiser/broadcom-wps` proponiendo una sección "Integrations" y ofreciendo
  un PR. No se publicó: falta autenticación de GitHub en el entorno.

### 2026-10-20 — Consolidación de broadcom-wps dentro de AURIS.net

- Se incorporó `research/broadcom-wps/` con el fingerprinter, las reglas YARA,
  el README upstream y la licencia MIT (commit `0727296`), más `VENDOR.md` con
  procedencia, uso y límites. Se descartaron cachés locales (`.atl/`,
  `.ruff_cache/`).
- Nuevo subcomando `auris broadcom --interface <mon> --ssid <ssid>`: delega en
  el script vendorizado, prefiriendo `uv run --with scapy` y cayendo a
  `python3 + scapy`; error explícito si falta el runtime.
- `scripts/pack.sh` incluye `research/` en el paquete de campo; `.gitignore`
  ignora los artefactos `broadcom-fingerprint-*/`.
- Tests portables: `test_bundle_debs` se omite si falta `offline_bundle/`,
  los shims `/bin/sh` se omiten en Windows, `test_mac_stable_loopback` sólo
  corre en Linux y las lecturas de archivos usan UTF-8 explícito. La suite
  queda en verde en Windows de desarrollo.

### 2026-10-20 — Integración de memoria técnica persistente (contextbase)

- Se vendorizó ContextBase v1.0.0 en `tools/contextbase/` (Node ESM, sin
  dependencias npm) para que el proyecto no dependa de una instalación global
  ni de red.
- Se agregó `scripts/contextbase.sh`: wrapper POSIX que valida Node `>= 18`,
  resuelve la raíz del repo y ejecuta el CLI vendorizado.
- **Fix upstream:** `contextbase task done` lanzaba `ReferenceError`
  (`lines`, `matched`, `query` sin declarar). Se reescribió el bucle con
  variables locales; el comando ahora mueve la tarea a "Completadas".
- **Fix upstream:** `installSkill()` no cubría OpenCode. Se agregó
  `~/.config/opencode/skills/contextbase/SKILL.md` (solo si el directorio
  existe), además de los paths de Gemini y Claude.
- Se inicializó `contextbase/` con contenido real del proyecto (no genérico):
  arquitectura por módulo, flujo RoE, fases, deuda técnica y comandos.
- Se inyectó el bloque de reglas en `AGENTS.md`, `CLAUDE.md`, `.cursorrules` y
  `.windsurfrules`; `AGENTS.md` además lleva comandos y reglas propias del repo.
- `auris doctor` ahora reporta Node, el wrapper y el estado de los tres
  documentos de contextbase.
- `setup.sh`: verifica/instala `nodejs`, crea el comando global
  `/usr/local/bin/contextbase` y muestra el estado de la memoria al final.
- `scripts/bootstrap.sh`: `nodejs` entra en la lista de paquetes del bundle
  offline.
- `scripts/pack.sh`: `contextbase/` y `tools/` entran en el `.tar.gz` de campo.
- `tests/test_contextbase.py`: verifica documentos, wrapper y el fix de
  `task done` (se omite si no hay Node).
- `.gitignore`: se ignoran `contextbase-pack.txt` y `node_modules/`.
- `.gitattributes`: `eol=lf` forzado en `.sh`/`.py`; en Windows el checkout
  dejaba CRLF y `bash -n setup.sh` fallaba.

### 2026-09-15 — Flujo wifite y Top-20 defaults

- `docs(readme)`: flujo wifite interactivo, fase Top-20 y comandos CLI.
- `feat(psk)`: Top-20 defaults sigiloso tras CAPTURE, con jitter 2-5 s y
  omisión automática de WPS/diccionarios si acierta.
- `fix(monitor+runner)`: adopción de `wlan0mon` renombrado, sintaxis
  hcxdumptool 6.3.1 válida, NetworkManager verificado y restaurado.
- `feat(roe)`: flujo sin BSSIDs previos; el marcado explícito es la firma.

### 2026-09-14 — Selección estilo wifite y empaquetado

- `feat(run-all)`: escaneo de 25 s, pausa y selección `1,3-5`/`all`/`q`;
  `--select`, `--targets`, `--all`.
- `fix(setup)`: guards `|| true` en pipelines con `head` bajo
  `set -e + pipefail` (SIGPIPE mataba la instalación).
- `docs`: despliegue Kali offline/online y README sin emojis.
- `build(packaging)`: arquitectura Wifite4 integrada al bundle y al CLI.

### 2026-09-14 — Base de la versión 2.1.0-wifite4

- HAL userland, generador heurístico, motor por fases, WIDS, gobernanza RoE,
  informes MITRE ATT&CK / D3FEND y suite de tests hermética.

---

## Cambios por Hacer

- Cablear `pipeline.py` (PhaseProtocol) en `runner.py` y retirar el dispatcher
  `if/elif` legacy.
- Agregar `PSK_DEFAULTS` al registry de `phases/__init__.py`; hoy solo existe en
  el camino legacy.
- Integrar `wids.py` a tramas reales del HAL y quitar el etiquetado
  `[SIMULATED]`.
- Evaluar backend PyUSB real para `WirelessTransceiver` (hoy solo contrato).
- CI mínimo en Linux (pytest + `contextbase status`) para que la memoria no se
  desincronice del código.

---

*Nota: cada cambio completado se registra aquí y se refleja en `tasklist.md`.*
