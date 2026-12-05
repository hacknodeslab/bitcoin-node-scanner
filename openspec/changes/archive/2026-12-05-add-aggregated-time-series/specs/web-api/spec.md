## ADDED Requirements

### Requirement: Aggregated series endpoint

`GET /api/v1/stats/series` SHALL devolver series temporales agregadas desde `daily_snapshot` (capacidad `aggregated-time-series`). Parámetros: `metric` (obligatorio, validado contra el catálogo; 400 con la lista de métricas si es desconocida) y `days` (opcional, default 90, máximo 365). Respuesta 200: `{metric, days, points: [{date, value}]}`. El endpoint SHALL ser público (sin `X-API-Key` ni token de riesgo) porque solo contiene agregados; no expone ningún dato per-IP, por lo que no entra en el gating de exploitability ni de riesgo.

#### Scenario: Días sin fila se omiten
- **WHEN** el rango solicitado incluye fechas sin snapshot
- **THEN** esas fechas no aparecen en `points` (sin interpolación)

#### Scenario: Cap de days
- **WHEN** se solicita `days=1000`
- **THEN** se responde con 365 días como máximo (o 422 si se elige validación estricta) documentado en la respuesta
