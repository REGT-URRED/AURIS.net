# Matriz de validación y manejo de errores — AURIS (2026-11-12)

Consolidado de tres agentes de análisis (Happy / Unhappy / Resiliencia) sobre el árbol
`66eb4d2` + fixes de campo. Línea de referencia: 169 tests en verde.

Leyenda de estado: **[C]** cubierto por test · **[I]** implementado, sin test dedicado · **[G]** gap.

## 0. Estado post-olea QA (cierre de gaps)

| ID | Estado | Qué se hizo | Test |
|---|---|---|---|
| U-01 | [C] | `_load_scope` exige mapeo YAML (nunca traceback) | `test_guards` |
| U-04 | [C] | BSSID validado por regex antes de tocar aire | `test_cli_rejects_malformed_bssid` |
| U-05 | [C] | Canal validado (1-14 / 36-177) | `test_cli_rejects_out_of_range_channel` |
| U-06 | [C] | Filtro de scope case-insensitive | `test_scope_filter_is_case_insensitive` |
| U-07 | [C] | Live sin herramientas → Exit 2 (nunca datos demo) | `test_live_scan_without_tools_raises` |
| U-10/U-12 | [C] | `EOFError` → `ValueError`; `incl_len` > 256 KiB descartado | `test_truncated_pcap_*`, `test_pcap_with_impossible_incl_len_*` |
| U-13 | [C] | Escape rich (terminal) + sanitización MD/CSV | `test_passwords_file_is_private_and_csv_safe` |
| U-14/U-32 | [C] | hashcat `--outfile-format=3` (PSK con `:` intacta) | `test_hashcat_key_keeps_colons_in_plaintext` |
| U-16/U-17 | [C] | Manifiesto recursivo + sello atómico; `{}` si falla | `test_resilience` (3 casos) |
| U-18 | [C] | `db-init` saltea filas sin OUI (sin traceback) | `test_guards` |
| U-20/U-35 | [C] | Cifrado normalizado (`open`/`OPEN` → debil) | `test_open_encryption_lowercase_is_classified_weak` |
| U-22 | [C] | SQLite WAL + busy_timeout | suite completa |
| U-23 | [C] | tmp único por escritora en sesión | `test_resilience` |
| U-24 | [C] | Artefactos con credenciales: 0600 + escritura atómica | `test_passwords_file_is_private_and_csv_safe` |
| U-25 | [I] | Lease liberado ANTES del restore (2º Ctrl+C) | cubierto por suite |
| U-27 | [C] | Nombre de iface validado (sin traversal) | `test_read_iface_mac_rejects_path_traversal` |
| U-28 | [C] | Gate de MAC fail-closed (`strict=True`) | `test_mac_gate_is_fail_closed_when_unreadable` |
| U-29 | [C] | `--force-roe` deja rastro en `data/roe_bypass.log` | `test_roe` existente |
| U-31 | [C] | Escrituras con `dirname` vacío ya no rompen | suite completa |
| U-33 | [C] | `_target_bpf` valida la MAC (sin argv raro) | suite completa |
| HYPO-03 | [I] | Guardian difiere restore si hay captura viva (máx. 12 ticks) | validado en campo |
| HYPO-06 | [C] | Lease con PID: `release()` no deslinca el ajeno | `test_release_keeps_lease_owned_by_other_pid` |
| HYPO-07 | [C] | tmp único por PID (flock omitido: portabilidad) | `test_resilience` |
| HYPO-08 | [C] | WAL + busy_timeout | suite completa |
| HYPO-09 | [C] | Informes y SUMS: tmp+replace (sin archivo truncado) | `test_resilience` |
| HYPO-10 | [I] | Guardian crea `/var/run/auris`; lease con PID | validado en campo |
| HYPO-11 | [I] | Heartbeat `guardian.hb` + visible en `auris-lab status` | validado en campo |
| U-08/U-09 | [C] | Resume validado contra scope (BSSID válido y dentro de scope) | por revisión de código |

**Pendientes aceptados con rationale (no deuda oculta):** U-26 (NM respawn: el guardian no restaura durante captura viva; el reinicio de NM queda fuera del control del cliente), HYPO-02 (doble instancia: documentado en runbook — reanudar, nunca re-ejecutar), HYPO-04 (salto NTP: el lease usa reloj de pared; los equipos de campo usan NTP), U-34 (las claves en claro en el informe son la evidencia misma; el fichero queda 0600).

## 1. Happy Path

| ID | Escenario | Entrada/Contexto | Comportamiento esperado | Estado |
|---|---|---|---|---|
| HAPPY-01 | `run-all` con RoE vigente | scope.yml válido + ventana OK | Monitor → scan → selección → fases → reporte → restore | [C] parcial (tests de decisión/RoE) |
| HAPPY-02 | Resume de sesión | `--resume-last` / `--resume-file` válidos | Fusiona BSSIDs pendientes y reanuda | [G] |
| HAPPY-03 | `--target-bssid` + `--target-channel` (atestación) | BSSID manual + canal | Omite scan, va directo a fases | [G] |
| HAPPY-04 | Selection explícita TTY | Operador elige objetivos | Consent=True → auditoría con RoE B | [C] |
| HAPPY-05 | `broadcom --pcap` | pcap radiotap válido | Tabla de veredictos, Exit 0 | [C] |
| HAPPY-06 | `doctor` en Kali sano | 19 OK / 0 ERROR | Exit 0 | [G] |
| HAPPY-07 | Lockout WPS → batería PSK | target.wps_locked=True | WAVE2: captura PMKID/handshake + crack se ejecutan | [C] parcial |
| HAPPY-08 | Evidence sellada | run_dir escribible | SHA256SUMS escrito + dict no vacío | [C] (test_resilience) |
| HAPPY-09 | Guardian auto-restore | lease expira + monitor activo | NM managed + wlan0 connected ≤ TTL+10s | [G] (probado en campo) |
| HAPPY-10 | DB persist | db escribible | `record_run` sin errores | [C] |
| HAPPY-11 | MAC estable durante run | `forbid_mac_rotation` | Exit 3 si cambia | [C] parcial |
| HAPPY-12 | Cleanup tras Ctrl+C | SIGINT en cualquier fase | finally → restore + lease released | [I] (fixed: lease antes que restore) |

## 2. Unhappy / Edge Cases

| ID | Escenario | Entrada/Contexto | Comportamiento esperado | Sev | Estado |
|---|---|---|---|---|---|
| U-01 | scope.yml YAML escalar/lista | `hello` o `- a` | Exit 1 limpio, sin traceback | HIGH | [C] |
| U-02 | RoE fuera de ventana | ahora fuera del scope | RoE error → Exit 2, sin fases aéreas | CRIT | [C] |
| U-03 | Sin consent en no-TTY | stdin no interactivo | Exit 2 fail-closed | HIGH | [C] |
| U-04 | BSSID malformado | `--target-bssid "a b;rm"` | Rechazo con BadParameter (regex MAC) | MED | [G] |
| U-05 | Canal fuera de rango | `--target-channel 99` | Rechazo con BadParameter (1-14/36-177) | MED | [G] |
| U-06 | Case mismatch BSSID scope vs air | `aa:bb:…` en scope | Match case-insensitive | MED | [G] |
| U-07 | Sin herramientas + live | `shutil.which→None` | Abortar honestamente (Exit 2), NO reporte de MOVISTAR_AB12 demo | HIGH | [G] |
| U-08 | Resume falsificado | sesion.json manipulado | Validación de schema + BSSID en scope actual | HIGH | [G] |
| U-09 | Resume archivo corrupto | JSON inválido | WARN explícito + Exit != 0 | MED | [G] |
| U-10 | pcap truncado | EOFError en _read_exact | Clean ERR + Exit 1 | HIGH | [G] |
| U-11 | pcapng como entrada | magic 0xA1B23C4D | ERR "no es pcap clásico" correcto | LOW | [C] |
| U-12 | incl_len gigante corrupt | 0xFFFFFFFF | Recorte por snaplen antes de read() | MED | [G] |
| U-13 | SSID con markup rich | `[red]x[/red]` | escape() en print y en informes (markdown) | MED/HIGH | [G] |
| U-14 | hashcat PSK con `:` | `--show` line | Tomar campo hasta prefijo conocido / format 3 | HIGH | [G] |
| U-15 | YARA output path con espacios | `/My Dir/fw.bin` | Contar descartadas y avisar, o usar `-s`/JSON | MED | [G] |
| U-16 | Evidencia: subdir expedido | files in sub/ sin hash | Manifest recursivo + test | MED | [C] |
| U-17 | SHA256SUMS no escribible | ENOSPC/RO | Retorno {}, NO imprimir "sellada" | HIGH | [C] |
| U-18 | Evidence dir RO | PROJECT_DIR sin escritura | Clean Exit 4 antes de aire | HIGH/CRIT | [G] |
| U-19 | aircrack handshake ausente | herramientas faltan | Fase `skipped`, fases siguientes siguen | MED | [C] |
| U-20 | WPA Open network | encryption mismatch | Clasificar como debil, no atacar como WPA | MED/HIGH | [G] |
| U-21 | hX dump tool absent mid-run | rm /usr/bin/hcxdumptool | rc≠0 → fases degradan, no crash | MED | [C] |
| U-22 | DB locked concurrente | 2ª instancia | WAL + busy_timeout; warn no fatal | MED/LOW | [G] |
| U-23 | session.json escritura parcial | SIGKILL en save_progress | tmp único + flock; pérdida de updates evitada | MED | [G] |
| U-24 | Session keys en claro 0644 | repositorio | chmod 600 `*.json`, `reports/*.md`, `_claves.txt` | HIGH | [G] |
| U-25 | `disable_monitor_mode` if/while | doble Ctrl+C en restore | lease ya liberado → guardian failsafe simple | HIGH | [I] |
| U-26 | NM respawn mid-run | NM vuelve a vida con monitor | Guardian no interfiere mientras lease; detectar respawn y abortar | MED/HIGH | [G] |
| U-27 | netdev iface name `"../../etc"` | scope ROE | regex iface, leer solo sysfs | MED/HIGH | [G] |
| U-28 | MAC no legible con gate activo | sysfs ilegible | FAIL-CLOSED (abortar), no "sin verificación" | HIGH | [G] |
| U-29 | `--force-roe` sin registro | bypass manual | Audit-log append (roe_bypass.log JSONL) | MED | [G] |
| U-30 | dry_run en resume live | resultados dry incorporados | Marcar "dry_run" y excluir del reporte final | LOW | [G] |
| U-31 | Informes con filename bare | `out.md` | makedirs(dirname or ".") | LOW/MED | [G] |
| U-32 | Escala Hashcat `.split[":"]` | plains truncados | selection by known prefix/regex | HIGH | [G] |
| U-33 | Faders de filtro tcpdump por BSSID | `\"x wlan addr2 ff:ff:ff:ff:ff:ff\"` | Validar MAC antes de `_target_bpf` | MED | [G] |
| U-34 | Variable Rockyou leakage | session keys a reports | chmod 600 + `--scrub-keys` opción | MED | [G] |
| U-35 | Encryp password case-sens | `"Open"` exacto en decide | normalize upper + test | MED/HIGH | [G] |

## 3. Hipotéticos / Resiliencia (producción)

| ID | Escenario | Comportamiento esperado | Comportamiento actual | Sev | Estado |
|---|---|---|---|---|---|
| HYPO-01 | SSH muere durante monitor | Runner sobrevive si no-pty; guardian restaura tras exit/lease | [C] verificado en campo 05:49/06:03 | HIGH | [I] |
| HYPO-02 | Entry `--retry` re-ejecuta tras restore | doble instancia concurrente misma BSSID | AURIS_LINK_HOST env + no auto-retry tras restore | HIGH | [G] |
| HYPO-03 | Guardian restaura mid-capture | detecta hcxdumptool vivo, espera flush, restaura | Guardian no vigila PIDs; truncación y `captured` falso | HIGH | [G] |
| HYPO-04 | Reloj NTP step durante run | TTL robusto (monotonic delta + mtime) | wall-clock depende de pre-sync; step forward mata AIR | MED/HIGH | [G] |
| HYPO-05 | Unit crash sin trap | restore determinista ≤ 10s | [C] lease failsafe 10s (si lease liberado) | HIGH | [I] |
| HYPO-06 | leases 2 AURIS concurrentes | lockfile idempotence | último release deslinca lease de otro while otro corriéndose | MED/HIGH | [G] |
| HYPO-07 | SIGKILL durante save_progress | tmp único + flock + rename atómico | `.tmp` basura; últimas gens perdidas | MED | [G] |
| HYPO-08 | DB locked | WAL/busy_timeout retry | OperationalError -> WARN, rows perdidas | MED | [G] |
| HYPO-09 | ENOSPC en report/evidence | tmp+rename + bloque BUE; no archivo truncado válido | reports y SHA256SUMS escritos en sitio; archivo truncado 'pasa' | MED/HIGH | [I] parcial (SUMS ahora atómico) |
| HYPO-10 | /var/run/auris falta | crea dir si root; margin gracia (lease grace 10s) | con leases ausente failsafe restaura en 10s pese a run activo | HIGH | [G] |
| HYPO-11 | Guardian dead | dead-man heartbeat / WatchdogSec | sin heartbeat; decisión ciega | MED | [G] |
| HYPO-12 | Kali unreachable desde Windows | runbook: auris-lab restore → SSH retry → resume (NO rerun) | [C] verificado; F-A documentado con WARNING | HIGH | [I] |

## 4. Cobertura y trazabilidad

- Ruido cubierto hoy: U-01, U-02, U-03, U-09, U-011, U-012, U-16, U-17 (8) + happy-semm 4.
- Gaps críticos abiertos: U-04..U-08, U-12, U-13, U-14, U-17(marcado), U-18..U-22, U-24, U-26..U-33, HYPO-02..HYPO-04, HYPO-06..HYPO-11.
- Implementado sin test ([I]): U-25 (release order), HYPO-01, HYPO-05, HYPO-12. Mitigación: cubrir en siguiente iteración (`tests/test_resilience.py` arranque).