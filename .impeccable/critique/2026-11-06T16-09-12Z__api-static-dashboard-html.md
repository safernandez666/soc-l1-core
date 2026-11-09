---
target: dashboard actual y adaptación de TailAdmin
total_score: 14
max_score: 40
na_heuristics: 
p0_count: 2
p1_count: 2
target_identity: "file:/Users/santiago/Proyects/soc-l1-core/api/static/dashboard.html"
target_fingerprint: "sha256:17fa7a1c0863c2b90576ee455e0f3079c27cba58d7925c0baa349ea52124643b"
target_path: /Users/santiago/Proyects/soc-l1-core/api/static/dashboard.html
timestamp: 2026-11-06T16-09-12Z
slug: api-static-dashboard-html
closed: true
---
Method: dual-agent (A: agent-1 · B: agent-2)

# Revisión del dashboard y adaptación de TailAdmin

## Design Health Score — 14/40

| # | Heurística | Score | Problema principal |
|---|---|---:|---|
| 1 | Visibilidad del estado | 1 | Sin hora de actualización; varios widgets fallan en silencio. |
| 2 | Correspondencia con el mundo real | 2 | “Alertas” y “Conectores activos” no describen exactamente lo que cuentan. |
| 3 | Control y libertad | 1 | Pendientes no accionables; IDs recientes abren la cola genérica. |
| 4 | Consistencia y estándares | 2 | Shell consistente, pero selector temporal y terminología no lo son. |
| 5 | Prevención de errores | 1 | Aprobación individual inmediata y confirmación masiva sin objetivos. |
| 6 | Reconocimiento antes que recuerdo | 2 | La lista reciente omite título, riesgo y estado de aprobación. |
| 7 | Flexibilidad y eficiencia | 1 | Sin deep links ni ruta rápida a pendientes; orden local de sólo 25 filas. |
| 8 | Estética minimalista | 1 | Siete KPI y once visualizaciones desplazan el trabajo urgente. |
| 9 | Recuperación de errores | 1 | Vacío, cero, error HTTP y fuente no instrumentada se confunden. |
| 10 | Ayuda y documentación | 2 | Buenas explicaciones puntuales, faltan límites de MTTR/retención. |
| **Total** | | **14/40** | **Pobre: requiere una revisión UX importante** |

## Design Specificity Verdict

El dashboard parece un admin genérico con vocabulario SOC, no un puesto de trabajo diseñado para triaje L1. La especificidad del producto sí aparece en el detalle del incidente —fundamento del riesgo, enriquecimiento, narrativa y plan— pero queda fuera del recorrido inicial. Cambiando “MITRE”, “incidentes” y “conectores”, la portada podría pertenecer a infraestructura, ventas u operaciones.

El detector encontró 28 hallazgos: 14 warnings y 14 advisories. La mayoría no son problemas reales del sistema vigente: 11 `cramped-padding` son falsos positivos frente a paddings de 16/24 px, y 15 `design-system-*` comparan contra un DESIGN.md histórico. Sí es útil `flat-type-hierarchy`: body 13 px, h3 15 px y h2 18 px producen una jerarquía demasiado comprimida. Inter es una decisión intencional del sistema actual, no un defecto por sí mismo.

## Overall Impression

La base está prolija y es usable, pero la portada no responde la pregunta principal del analista: “¿qué necesita mi atención ahora?”. TailAdmin puede mejorar composición, densidad y consistencia, pero copiar más widgets agravaría el problema. La oportunidad es convertir un reporte general en una consola operativa.

## What’s Working

- Datos honestos: MTTR y automatización muestran “Sin datos”; geolocalización explica su ausencia en vez de fabricar valores (`api/static/dashboard.html:470-479`, `api/static/dashboard.html:709-717`, `api/static/dashboard.html:1261-1264`).
- Base compartida consistente: sidebar, tarjetas, tipografía y responsive; el render móvil no produjo overflow horizontal.
- Detalle del incidente sólido: riesgo explicado, fuentes, narrativa, plan y distinción entre ejecutada, fallida y simulada (`api/static/incidents.html:650-655`, `api/static/incidents.html:799-836`).

## Qué tomar de TailAdmin

### Adoptar ya

- KPI cards de la portada, pero sólo cuatro primarias: incidentes creados, abiertos, incidentes con acciones pendientes y acciones procesadas. Sin deltas inventados ni juicio “positivo” ante más incidentes. Fuente: https://react-demo.tailadmin.com/
- Recent Orders como modelo de una tabla compacta de incidentes con título/ID, equipo, riesgo, prioridad, estado, antigüedad y aprobación. Debe subir inmediatamente después del bloque principal y abrir el incidente concreto. Fuente: https://react-demo.tailadmin.com/
- Statistics como un único gráfico principal con tabs para Incidentes, Prioridad y Acciones; no otra galería simultánea. Fuente: https://react-demo.tailadmin.com/
- Basic/Data Tables y Support Tickets para toolbar, tabs, badges, paginación y filtros reales en Incidentes. Fuentes: https://react-demo.tailadmin.com/basic-tables, https://react-demo.tailadmin.com/data-tables y https://react-demo.tailadmin.com/support-tickets
- Integrations para Marketplace; Form Elements/Form Layout para plugins y guardrails; Dialogs para aprobaciones/rechazos destructivos; Dropdowns y Empty States compartidos. Fuentes: https://react-demo.tailadmin.com/integrations, https://react-demo.tailadmin.com/form-elements, https://react-demo.tailadmin.com/form-layout, https://react-demo.tailadmin.com/dialogs, https://react-demo.tailadmin.com/dropdowns y https://react-demo.tailadmin.com/empty-state-01
- Profile read-only, como ya está planteado, sin edición/2FA/redes inexistentes. Fuente: https://react-demo.tailadmin.com/profile

### Adaptar, no copiar literalmente

- Monthly Target/radial: cobertura MITRE o automatización real, nunca un objetivo mensual inventado.
- Customers Demographic/Vector Map: mantener ranking; mapa sólo cuando un plugin escriba `source_geo`.
- Calendar: como mucho selector de rango si el backend admite `from/to`; no calendario operativo completo.
- Support Ticket Reply: reforzar el expediente/timeline, sin composer ni workflow inexistente.
- Task List/Kanban: útil para MITRE estático; la tabla sigue siendo superior para triaje.
- SaaS Activities/notificaciones: sólo después de agregar un escritor real de `audit_events`.

### Descartar por ahora

Customers, Orders, Revenue, precios y copy ecommerce; sign-up/social login/forgot password; API Keys CRUD; instalación dinámica de plugins; export/share/scheduled export; file manager, carousel, pricing, chat genérico; Kanban draggable de incidentes y calendario completo. No resuelven el trabajo SOC o requieren backend inexistente.

## Composición propuesta

1. Cuatro KPI primarias y frescura visible de datos.
2. Fila 2:1: tendencia principal con tabs + “Requiere tu aprobación”; hasta que exista filtro servidor, cobertura MITRE/automatización como resumen secundario.
3. Incidentes recientes/priorizados inmediatamente después, con deep link al detalle.
4. Analítica secundaria bajo tabs: Incidentes, Respuesta y Detección.
5. Actividad y mapa fuera de posiciones privilegiadas mientras no tengan fuentes reales.

Conservar dark-only, slate/cyan, Inter y JetBrains Mono de `api/tailwind/input.css`. No copiar Outfit, índigo ni el universo visual ecommerce de TailAdmin.

## Priority Issues

### P0 — La landing no lleva al trabajo urgente

Las aprobaciones son un número inerte y los incidentes concretos están al final (`api/static/dashboard.html:178-338`, `api/static/dashboard.html:1306-1312`). En móvil la página midió 5.920 px y los KPI 1.472 px. Fix: cuatro señales primarias, cola priorizada arriba, pendientes accionables, título/riesgo/aprobación en cada fila y deep links al detalle. Comando sugerido: `$impeccable layout`.

### P0 — La revisión final de acciones destructivas es insuficiente

La aprobación individual dispara el POST inmediatamente; la masiva no lista acciones ni objetivos (`api/static/incidents.html:513-524`, `api/static/incidents.html:869-887`). Fix: diálogo con incidente, tipo, objetivo y total; bloquear doble submit; mantener “aprobada/en cola” separado de “ejecutada”; no afirmar dry-run sin contrato real. Comando sugerido: `$impeccable harden`.

### P1 — Etiquetas y vacíos debilitan la confianza

“Alertas” cuenta incidentes; “Conectores activos” incluye otros plugins; “Acciones ejecutadas” puede incluir fallidas/simuladas (`api/static/dashboard.html:502-531`, `api/dashboard.py:468-489`, `api/dashboard.py:530-533`). “No hay actividad” es incorrecto cuando no existe escritor de auditoría. Fix: nombres exactos, separar procesadas/completadas/fallidas/simuladas, y estados cargando/sin datos/no disponible/error con reintento. Comando sugerido: `$impeccable clarify`.

### P1 — Contraste y alternativas accesibles insuficientes

Texto crítico 3.00:1, alto 2.86:1 y éxito 4.03:1; líneas crítica/alta 1.69:1 y 2.36:1. Canvas sin alternativa textual; tabs sin relaciones ARIA; slideover sin gestión de foco (`api/tailwind/input.css:124-140`, `api/static/incidents.html:840-867`). Fix: tokens AA, marcadores/etiquetas directas, resumen tabular, tabs y diálogo accesibles. Comando sugerido: `$impeccable audit`.

### P2 — El selector temporal parece global, pero no lo es

Día/Semana/Mes sólo recarga dos KPI; otros datos son snapshots o ventanas fijas (`api/static/dashboard.html:181-185`, `api/static/dashboard.html:414-421`). Fix: ubicarlo junto a las métricas afectadas, marcar “Estado actual”, mostrar “Sin base comparativa” y publicar `generated_at`. Comando sugerido: `$impeccable clarify`.

## Persona Red Flags

**Alex, power user:** no puede saltar a un incidente o a pendientes; la campana abre la cola genérica; ordenar por riesgo sólo ordena 25 resultados; desconoce frescura y fallos; aprobación masiva sin objetivos.

**Sam, accesibilidad:** contraste AA insuficiente, canvas sin equivalente, tablist incompleto, mensajes dinámicos sin región viva y diálogo/menú sin foco o fondo inerte. La longitud móvil aumenta el costo de teclado/lector.

## Minor Observations

- “Pendientes de tu aprobación” cuenta incidentes, no acciones.
- Automatización mezcla cifra de hoy con tarjeta de 14 días.
- El buscador deshabilitado ocupa la topbar; mejor retirarlo hasta que funcione.
- Copy como `GET /incidents` es ruido de implementación para analistas.
- Flechas verdes/rojas sugieren que más alertas es bueno/malo sin contexto.
- Líneas suavizadas y sparklines sin ejes pueden sobreinterpretar series enteras diarias.

## Backend que desbloquea la siguiente iteración

1. `GET /incidents?pending_approval=true`.
2. Búsqueda y orden servidor (`q`, `sort`, `direction`).
3. `closed_at`/`resolved_at` reales.
4. Escritor de `audit_events`.
5. Enriquecimiento `source_geo`.
6. Rangos `from/to`, sólo si hacen falta.

## Questions to Consider

- Si el analista sólo pudiera ver una cifra y una lista, ¿elegiría cobertura MITRE o aprobaciones pendientes?
- ¿Qué decisión permite tomar cada uno de los once gráficos en los próximos cinco minutos?
- ¿El dashboard es para operar incidentes o reportar la plataforma? Si son dos trabajos, ¿por qué compiten?
- ¿Quién aprobaría varias acciones destructivas sin revisar la lista exacta de objetivos?
