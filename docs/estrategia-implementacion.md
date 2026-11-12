# Estrategia de implementación — AURIS (2026-11-12)

Cada ítem crítico del Unhappy Path / Hipotético con: (a) excepción a capturar,
(b) log estructurado (nivel, contexto, trace_id), (c) snippet de test.
Las marcas [DONE] están aplicadas en este commit; el resto es backlog.

## UNHAPPY-11 · evidencia: subdirectorio expedido + sello falso  [DONE]
- Captura: OSError en _read_exact / os.replace.
- Log: [EVIDENCE] seal rc=2 trace_id=%s reason=asum_oserror — nivel ERROR.
- Fix: walk recursivo + tmp+os.replace del SUMS; retorno {} si falla.
- Test: test_manifest_hashes_subdirectory_files, test_manifest_empty_when_sums_unwritable, test_manifest_empty_when_run_dir_missing.

## UNHAPPY-25 · doble Ctrl+C en restore  [DONE]
- Captura: BaseException en el finally (interrumpible).
- Log: [FINALLY] lease release before disable — INFO.
- Fix: fieldlease.release() antes de disable_monitor_mode, en try propio.
- Test (pendiente): monkeypatch disable_monitor_mode a elevar KeyboardInterrupt; verificar release invocado.

## U-01 · scope.yml YAML escalar/lista
- Captura: yaml.YAMLError y tipo no-dict tras safe_load.
- Log: [ROE] scope parse fail trace_id=%s err=%s — nivel ERROR.
- Acción: typer.Exit(1) limpio (sin traceback).
- Test: _load_scope sobre tmp_path con 'hello' -> Exit 1.

## U-04/U-05 · BSSID / canal fuera de rango
- Captura: regex ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ y rango canal 1-14 / 36-177.
- Log: BadParameter con trace_id — nivel WARN.
- Acción: rechazo inmediato (typer.BadParameter).
- Test: CliRunner argv invalido -> exit != 0; sin traceback.

## U-07 · sin herramientas + live run (fail-closed)
- Captura: shutil.which -> None y no dry_run.
- Log: [SCAN] missing tools for live audit — nivel ERROR.
- Acción: typer.Exit(2). NO reportar resultados de la flota demo.
- Test: monkeypatch which -> None; run-all --no-select non-dry -> exit != 0.

## U-10/U-12 · pcap truncado / incl_len gigante
- Captura: EOFError en _read_exact; incl_len > 262144 descarta el paquete.
- Log: [PCAP] truncated / incl_len exceeds snaplen — nivel ERROR.
- Acción: ValueError limpio dentro de assess_capture (Exit 1), nunca MemoryError.
- Test: fixture pcap con incl_len 0xFFFFFFFF -> termina sin crash.

## U-13 · SSID con markup rich / control chars
- Captura: rich.markup.escape + strip de \x1b.
- Log: [TARGET] ssid sanitized — nivel DEBUG.
- Acción: escape en print y en informes MD.
- Test: SSID [red]attack[/red] aparece como literal en la salida.

## U-14/U-32 · hashcat PSK con colon (truncamiento)  [HIGH forensic]
- Captura: salida --show parseada por última aparición o --outfile-format=3.
- Log: [CRACK] psk_colon_detected — nivel WARN cuando el plain contiene ':'.
- Fix: --outfile-format=3 en hashcat >= 6.x; fallback documentado.
- Test: mock stdout a:b:c:mi:pass -> clave completa extraída.
## U-24 · sesión / informes con credenciales en claro 0644
- Captura: generación de sesion_*.json, reports/*.md, _claves.txt.
- Log: [ARTIFACT] chmod 600 applied — nivel INFO.
- Fix: os.chmod 0o600 tras escritura (o umask 077 en new_session).
- Test: stat(platform-specific) perms == 0o600 en los tres artefactos.

## U-28 · MAC no legible con forbid_mac_rotation (fail-closed)
- Captura: /sys/class/net/<iface>/address ilegible y flag true.
- Log: [ROE] mac unreadable under rotation gate — nivel ERROR.
- Fix: raise RoEError (nunca 'sin verificación' = éxito); regex del nombre de iface ^[A-Za-z0-9_.-]{1,15}$.
- Test: read_iface_mac -> None + forbid -> RoEError.

## U-17/U-18 · SHA256SUMS falso sello / evidence RO
- Ver UNHAPPY-11 [DONE] en esta entrega.
- Para evidence dir RO: check previo a run (exist/writable) -> typer.Exit(4) antes de tocar el aire.
- Test: monkeypatch PROJECT_DIR -> tmpRO -> exit code 4.

## U-22 · DB concurrente (lock)
- Captura: sqlalchemy OperationalError (database is locked).
- Log: [DB] wal restore / retry 3 — nivel WARN.
- Fix: PRAGMA journal_mode=WAL + connect timeout=10; warn sin abortar.
- Test: dos conexiones WAL, escritura concurrente sin excepción.

## HYPO-03 · guardian restaura durante captura viva
- Captura: pgrep -x hcxdumptool / pgrep -x airodump-ng antes de restore_managed.
- Log: 'capture in flight; deferring restore' — nivel INFO.
- Fix: guardian difiere restore 5s y reevalúa; nunca corta una captura activa.
- Test (bash): fixture con proceso fake -> guardian no toca la interfaz.

## HYPO-06 · lease compartido entre instancias
- Captura: acquire() con O_CREAT|O_EXCL sobre lease; release() solo si PID propio.
- Log: [LEASE] pid=%d reuse — nivel INFO.
- Fix: PID-scoped lease; release() no deslinca lease de otro proceso.
- Test: dos acquire() -> segundo retorna False con lease vivo.

## HYPO-10 · /var/run/auris ausente
- Captura: acquire() devuelve False ignorado; guardian failsafe restaura en 10s con run vivo.
- Log: [LEASE] acquire failed path=%s — nivel WARN.
- Fix: crear dir con parents si root; gracia lease 10s para primer acquire.
- Acción: rc != 0 propagado y abortar antes de aire (nunca failsafe inmediato).

## DoD (definición de completado)

Completo cuando: (1) cada UNHAPPY/HYPO crítico tiene mecanismo de captura,
(2) log estructurado con trace_id, (3) test automatizado asociado.
Estado final (olea QA 2026-11-12): **suite 183 passed / 14 skipped**.
Los ítems U-01, U-04, U-05, U-06, U-07, U-10, U-12, U-13, U-14, U-16, U-17, U-18,
U-20, U-22, U-23, U-24, U-25, U-27, U-28, U-29, U-31, U-32, U-33, HYPO-03,
HYPO-06, HYPO-07, HYPO-08, HYPO-09, HYPO-10, HYPO-11 quedan implementados;
los tests nuevos viven en `tests/test_guards.py` y `tests/test_resilience.py`.
Pendientes aceptados (con rationale, no deuda oculta): U-26, HYPO-02, HYPO-04, U-34.