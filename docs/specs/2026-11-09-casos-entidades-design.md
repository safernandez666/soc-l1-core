# Diseño: Casos + Entidades

> Estado: Fase 1 construida 2026-11-09. Fase 2 (Casos) construida 2026-11-09:
> correlación por IP y usuario (host no); ventana 24h live-config
> (`core/correlation_settings.py`, aplicada como TTL del índice entidad→caso);
> ciclo auto-abre/auto-cierra/reabre. `core/cases.py`, `api/cases.py`
> (`GET /cases`, `/cases/{id}`), sección y página `casos.html`, chip de caso en
> el detalle. Fase 3 construida 2026-11-09: veredicto (TP/FP/benigno) opcional
> al resolver, acumulado por entidad (`record_incident_verdict`), surfaceado en
> el bloque Entidades del detalle ("cerrada antes como FP · probable falso
> positivo") y en el reporte.
> Inspirado en features de ASP (FunnyWolf/agentic-soc-platform), adaptado a `soc-l1-core`.

## Objetivo
Pasar de "lista plana de incidentes" a **Casos correlacionados**, apoyados en un
**store de entidades** que recuerda IPs/usuarios/hosts entre incidentes y muestra
contexto histórico ("¿ya vimos esto?").

## Conceptos

**Entidad** — registro durable de un objeto real visto a lo largo de incidentes:
`ip`, `user` (cuenta), `host` (agente). Futuro: `hash`, `dominio`.
- Clave Redis: `entity:{tipo}:{valor_normalizado}`.
- Campos: `type`, `value`, `display`, `first_seen`, `last_seen`, `count`,
  `incident_ids[]` (cap 50), `reputation` (snapshot opcional).
- Retención: **90 días deslizantes** desde `last_seen` (TTL renovado en cada upsert).

**Caso** (Fase 2) — agrupación de incidentes relacionados que comparten entidades
dentro de una ventana. Clave `case:{id}` (`CASE-YYYYMMDD-NNNN`).

## Decisiones tomadas (Fase 1)
1. **Alcance:** arrancar por Fase 1 (store + contexto histórico), sin Casos.
2. **Retención:** 90 días deslizantes.
3. **Influencia en score:** NINGUNA en Fase 1 — solo se muestra. El ajuste de
   riesgo por reincidencia se calibra más adelante con datos reales.

## Decisiones de implementación (no requieren confirmación)
- **Tipos de entidad:** IP + usuario + host. En la UI, IP y usuario prominentes;
  host más discreto.
- **Normalización:** IP válida y no privada/loopback/multicast; usuario en
  minúsculas sin dominio (`DOM\u`→`u`, `u@dom`→`u`); host por `agent_name`/`agent_id`.
- **Denylist de ruido:** `unknown`, `127.0.0.1`, `::1`, broadcast, vacíos, etc.
- **Backfill:** al desplegar, un pase único (guardado por flag `entities:backfilled`)
  siembra entidades desde los incidentes existentes → historia desde el día 1.
- **Hook:** upsert al final de `enrichment_agent.process` (fail-soft), donde ya
  están resueltos IP/usuario y la reputación.

## Dónde toca el código (Fase 1)
- `core/entities.py` (nuevo): normalización, extracción, upsert, lectura,
  `historical_context(incident)`.
- `agents/enrichment_agent.py`: llamar `record_incident_entities` antes del return.
- `api/incidents.py`: `GET /incidents/{id}` adjunta `entities` (lookup en vivo).
- `api/entities.py` (nuevo): `GET /entities/{tipo}/{valor}` (historia completa).
- `api/main.py`: registrar router + backfill en el lifespan.
- `api/static/incidents.html` (Kimi): bloque "Entidades" en el detalle.

## Fases siguientes (diseño pendiente)
- **Fase 2 — Casos:** correlador tras enrichment agrupa incidentes por entidad
  compartida + ventana. Decisiones abiertas: fuerza por tipo (IP/usuario fuerte,
  host débil/off), ventana (24 h, live-config), ciclo del caso (auto-cierra cuando
  todos sus incidentes se resuelven).
- **Fase 3 — Conocimiento:** veredicto al cerrar (TP/FP/benigno) guardado en la
  entidad; sugerencia "casos similares" al llegar un incidente nuevo.
