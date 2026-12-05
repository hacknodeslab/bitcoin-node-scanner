## 1. Schema y modelo

- [x] 1.1 Crear migración alembic `012_daily_snapshot` con la tabla del design D1 (date PK, ~17 columnas tipadas, `payload_json`, `created_at`) y reflejarla en `_migrate_schema` (`src/db/connection.py`) para setups SQLite-first.
- [x] 1.2 Añadir modelo `DailySnapshot` en `src/db/models.py` y método de repositorio (`db/repositories/`) para upsert de la fila y lectura de series por métrica y rango de fechas.

## 2. Cómputo del snapshot

- [x] 2.1 Implementar `src/db/snapshot.py`: función `compute_snapshot(session, today=None)` que calcula todos los contadores del catálogo (totales, redes, riesgo, `reachable_48h`, `fresh_7d`, `churn_new`, blocklisted, RPC verificado, dev-version) + `payload_json` (distribución de versiones vía `core_version` sobre alcanzables con bucket `unknown`, ASN top-10, país top-10, delta de alcanzables vs día anterior). Idempotente (upsert por fecha).
- [x] 2.2 Tests de `compute_snapshot` con fixtures de nodos (clearnet/onion, reachable/no reachable, versiones derivables y `unknown`): contadores exactos, payload coherente con `reachable_48h`, re-ejecución mismo día sobrescribe.

## 3. CLI db-snapshot y backfill

- [x] 3.1 Añadir `db-snapshot` a `src/db/cli.py`: sin args computa/upserta hoy; `--date YYYY-MM-DD --from-db <path>` recomputa desde un backup (solo lectura); `--backfill <dir>` recorre `bitcoin_scanner-*.db` e inserta solo fechas ausentes, reportando por fichero (ok / skip / error ilegible) según D5.
- [x] 3.2 Tests del CLI: backfill aditivo no sobrescribe, backup corrupto reporta y continúa, `--date` escribe la fila pedida.

## 4. Stage en el pipeline

- [x] 4.1 Añadir stage `daily-snapshot` a `scripts/run_ingestion.py` tras `db-enrich-ips` y antes del freshness report; registrar `snapshot.date` en el freshness JSON; fallo aislado según las reglas del orquestador.
- [x] 4.2 Test del orquestador (mock de stages): orden de stages, freshness incluye `snapshot`, fallo del stage no enmascara los anteriores.

## 5. API pública de series

- [x] 5.1 Endpoint `GET /api/v1/stats/series` en `src/web/routers/stats.py`: `metric` obligatorio validado contra catálogo (400 con lista si desconocida), `days` default 90 máx 365, respuesta `{metric, days, points:[{date,value}]}` sin interpolación; público (sin API key ni risk token).
- [x] 5.2 Tests del endpoint: métrica válida ordenada ascendente, días sin fila omitidos, métrica desconocida 400, acceso anónimo 200, cap de days.

## 6. Verificación y docs

- [x] 6.1 Suite completa `venv/bin/python -m pytest tests/` en verde + frontend `pnpm test` si se toca algo compartido.
- [x] 6.2 Actualizar `docs/API.md` (endpoint nuevo) y `docs/METHODOLOGY.md` (qué son las series, resolución por-run, historia solo desde el backup más antiguo, 2026-12-03).
- [x] 6.3 Deploy y verificación en el CT: `alembic upgrade head` vía deploy.sh, ejecutar `db-snapshot` manual una vez, comprobar la fila del día y `GET /api/v1/stats/series?metric=nodes_total` devolviendo el primer punto. Ejecutar `--backfill backups/` para sembrar las fechas 2026-12-03/04. — Verificado 2026-12-05: la fila del día la escribió el timer; endpoint público OK. El backfill destapó un bug (backups pre-012 sin tabla `daily_snapshot`, fix en PR #48); los backups pre-011 son incompatibles y se saltan; la fila sembrada del 4-dic se descartó por capturar estado pre-import (reachable_48h=0), la serie empieza 2026-12-05.
