## ADDED Requirements

### Requirement: Daily snapshot stage closes the chain

La cadena diaria SHALL terminar con un stage `daily-snapshot` ejecutado después de `db-enrich-ips` y antes del freshness report, que computa y upserta la fila agregada del día (capacidad `aggregated-time-series`). El freshness JSON SHALL incluir una entrada `snapshot` con la fecha escrita. El stage SHALL seguir las reglas de aislamiento de fallos del orquestador: su fallo no enmascara stages anteriores y queda registrado en el resumen del run.

#### Scenario: Timer diario escribe el snapshot
- **WHEN** el timer ejecuta la cadena completa
- **THEN** tras `db-enrich-ips` se escribe la fila del día en `daily_snapshot` y el freshness JSON reporta `snapshot.date`

#### Scenario: Fallo aislado del stage
- **WHEN** el stage `daily-snapshot` falla
- **THEN** el run se marca con ese stage en `failed`, pero los stages anteriores y el freshness report se completan igualmente
