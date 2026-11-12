# Informe de auditoría de campo — 2026-11-12

**Equipo auditado**: 5 redes de propiedad del operador (autorización vía RoE,
`config/scope.yml` en el Kali, ventana 2026-10-01 .. 2027-01-31).
**Plataforma**: Kali Linux 2026.3 (USB live, kernel 7.1.5), adaptador integrado
Atheros QCA9565/AR9565 (ath9k), en la red ARMANDA CASTILLO del laboratorio.
**Herramienta**: AURIS — `run-all`, `broadcom`, `doctor`, guardian de campo.

> Este informe es una línea base honesta de lo verificado en campo: lo que se
> midió, lo que quedó bloqueado físicamente y lo que falta para cerrar.

## Resumen de estado

| # | Red | BSSID | Canal | Estado |
|---|-----|-------|-------|--------|
| 1 | ALEXANDRA | 7c:db:98:2a:1d:9f | 1 | Parcial: lockout WPS confirmado; sin material PMKID (ver §3) |
| 2 | EDWIN 3 2.4G | d4:01:45:c0:cd:06 | 11 | Bloqueada (§4) |
| 3 | Artemisa 2.4G | 80:ca:4b:bd:67:6c | 11 | Bloqueada (§4) |
| 4 | MORENO_AQUINO | cc:d4:a1:37:14:68 | 11 | Bloqueada (§4) |
| 5 | MOVISTAR_PLUS_ED70 | — | — | No observada en 2.4 GHz (§5) |

## 1. Entorno verificado

- `auris doctor`: **19 OK / 0 ERROR** (hcxdumptool 7.1.2 + hcxtools 7.1.2 instalados vía .deb del mirror, tras firma rota de apt).
- Tests del repo: **166 passed**, 14 skipped.
- Watchdog `auris-guardian` (systemd) + atajos de escritorio + `auris-lab` desplegado y **verificado en vivo**: restauró el modo managed tras dos caídas forzadas (incluida una que provocó el propio operador del script, p.ej. al matar la shell que contenía el patrón) y tras un bloqueo de canal con lease vigente.
- Nuevo en este campo: lease de radio (`fieldlease.py`), `auris_guardian.sh` con health-check de enlace de gestión (NM restart + `nmcli con up`), que **no interviene mientras el lease esté vigente** (arreglado tras detectarse que el chequeo corría antes de la guardia del lease).

## 2. ALEXANDRA — vectores de acceso

- **Broadcom WPS (broadcom-wps)**: el fingerprinter vendorizado (`research/broadcom-wps`) no llegó al test diferencial: el AP **desasocia a STAs desconocidas** (`could not authenticate and associate selected target`) → upstream INCONCLUSIVE. Sobre los mismos pcaps, el **evaluador pasivo nuevo** (`auris broadcom --pcap`, parser propio sin scapy) arroja **NO_BROADCOM_EVIDENCE** para ALEXANDRA. El barrido de las 16 redes visibles no muestra ningún IE propietario Broadcom (`00:10:18:02`) ni WPS con identidad Broadcom (UUID fijo de Broadcom, model `1234`, `BroadcomAP`).
  → El vector Broadcom early vulnerable **no aplica** a esta flota (MitraStar / Realtek / Ralink / TP-Link / Mercusys).
- **WPS PIN / pixie-dust**: `wash` confirmó **lockout** de WPS en ALEXANDRA. AURIS se detuvo **sin gastar un solo intento de PIN** (decisión lockout → se conservan captura PMKID/handshake y crack offline; ver `decision_engine.py`).
- **PMKID / handshake**: no se capturó material. Ver §3.

## 3. Bloqueo físico del radio (medido)

El adaptador ath9k QCA9565 solo escucha el **canal de asociación**:

- `airodump` con filtro por BSSID en monitor (sin `-c`, afinado por `iw set channel 1`): **0 tramas** de ALEXANDRA. Los APs visibles en el CSV estaban **todos en ch6** (el canal de asociación de la Kali). `iw dev wlan0 info` reporta "channel 1" pero RX sigue escuchando ch6.
- `iw set channel 1` / `iw set freq 2412` en monitor: **sin efecto en RX**.
- Forzar asociación a ch1 vía `wpa_supplicant` + `freq_list=2412` (nodo ARMANDA): **el mesh no asoció** (`channel detectado: ninguno`).
- Durante las pruebas la sesión SSH cayó repetidamente; la red se recuperó sola vía guardian/lease (o, una vez, mediante intervención física del operador).

**Solución disponible**: adaptador USB AR9271/MT7921AU (monitor+injection libre de canales), o cambiar el canal 2.4 GHz de cada objetivo desde su propio panel de administración a uno en el que la Kali pueda escuchar. Con cualquiera de los dos, las fases PMKID → crack offline (rockyou, top-20, SSID-logic) cierran el objetivo.

## 4. EDWIN 3 2.4G / Artemisa 2.4G / MORENO_AQUINO — canal 11

Fuera del alcance del radio integrado (mismo bloqueo que §3). No se ejecutó ningún intento de captura, deauth ni inyección hasta que exista una vía de canal.

## 5. MOVISTAR_PLUS_ED70

No se observó en 2.4 GHz en ninguno de los barridos (`iw scan`, airodump). Únicamente "MOVISTAR_3410" apareció en el aire (otra red, fuera de alcance). La tarjeta QCA9565 es solo 2.4 GHz: es probable que sea una red 5 GHz o que esté fuera de alcance/desconectada. Requiere ubicación física o confirmación de que sigue activa.

## 6. Incidentes con implicación de secreto

- Un script de prueba con `set -x` imprimió la **PSK del WiFi casero** en el journal del equipo de campo. **Purgada y verificada** (`journalctl --rotate` + `--vacuum-size` + restart de journald; `grep -c` sobre el journal = 0 ocurrencias). **Se recomienda cambiar la contraseña de ARMANDA CASTILLO**, porque el valor también quedó expuesto en registros/transcripts de la sesión.
- Un `pkill -f` mal acotado mató la propia shell del unit → wlan0 sin modo managed: recuperado automáticamente por el guardian. Incidente cerrado; patrón corregido.

## 7. Conclusiones

- Estado honesto y medible: 166 tests en verde, entorno 19/0, guardian verificado, informes parciales en `evidence/34026cf3` y `reports/auris_1794458414*` (en el Kali; RAM-only).
- **Ninguna clave fue recuperada.** Las causas documentadas con medidas, no opiniones: canal físico, lockout WPS, deauth de AP a STAs desconocidas y ausencia de IE Broadcom en la flota.
- Para completar el objetivo se necesita exactamente una de estas entradas: adaptador USB 2.4 GHz, reconfiguración de canales de los objetivos, o la ubicación de MOVISTAR_PLUS_ED70.

## Anexo — evidencia

- Kali (RAM): `evidence/34026cf3`, `evidence/7714454c`, `evidence/pmkid-20261112`, `reports/auris_1794458414*`, `broadcom-fingerprint-20261112T04*`.
- Windows: `contextbase/changelog.md` (entradas 2026-11-12), este informe.
- Impacto tests: `tests/test_field_ready.py`, `tests/test_broadcom_catalog.py`.
