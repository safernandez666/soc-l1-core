---
name: SOC L1 Core
description: SOAR agnóstico de vendor para triaje de incidentes; sobrio, factual y sin datos fabricados.
colors:
  brand-primary: "#6246EA"
  brand-hover: "#8B73FF"
  light-bg: "#EFF0F3"
  light-panel: "#FFFFFE"
  light-text: "#2B2C34"
  light-muted: "#5F6366"
  dark-bg: "#0D0D0D"
  dark-panel: "#2A2A2A"
  dark-text: "#FFFFFE"
  dark-muted: "#C7C9CB"
  on-accent: "#FFFFFE"
typography:
  heading:
    fontFamily: "Outfit, Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: "18px"
    fontWeight: 600
    lineHeight: 1.3
  body:
    fontFamily: "Outfit, Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "Outfit, Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 600
  mono:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
rounded:
  sm: "8px"
  md: "12px"
  lg: "16px"
  full: "9999px"
spacing:
  sm: "8px"
  md: "16px"
  lg: "24px"
components:
  button-primary:
    backgroundColor: "{colors.brand-primary}"
    textColor: "{colors.on-accent}"
    rounded: "{rounded.sm}"
    padding: "10px 16px"
  card:
    backgroundColor: "{colors.dark-panel}"
    rounded: "{rounded.lg}"
    padding: "24px"
  theme-toggle:
    position: "topbar, inmediatamente antes de la campana"
    size: "38x38px"
---

# Design System: SOC L1 Core

## Overview

SOC L1 es una consola operativa para analizar incidentes y decidir respuestas.
La interfaz prioriza lectura rápida, acciones identificables y datos reales.
No usa lenguaje celebratorio ni métricas inventadas para rellenar espacios.

La fuente de tokens es `api/tailwind/input.css`; el CSS servido se genera en
`api/static/tailwind.css`. Los dos archivos se versionan juntos.

## Color

La identidad es **Happy Hues 6**: negros `#0D0D0D` y `#2A2A2A`, gris
`#EFF0F3`, violeta `#6246EA`, lavanda `#D1D1E9`, coral `#E45858` y blanco
`#FFFFFE`. El violeta es la marca (acciones, enlaces, foco, selección); la
lavanda viste los botones secundarios y el coral es el acento de "amenaza".
Las derivaciones de tono se usan para contraste y jerarquía, no como colores
de estado adicionales.

### Tema claro

- Fondo: `#EFF0F3`; paneles: `#FFFFFE`.
- Texto principal: `#2B2C34`.
- Texto secundario y placeholders: `#5F6366`.
- Enlaces, foco, acciones primarias y selección: violeta `#6246EA` con texto
  blanco `#FFFFFE` (contraste AA verificado sobre ambos fondos claros, no
  necesita una derivación más oscura).
- Separadores: negro con alpha; superficies secundarias: violeta con alpha.

### Tema oscuro

- Fondo: `#0D0D0D`.
- Paneles: `#2A2A2A`.
- Texto principal: `#FFFFFE`.
- Texto secundario: `#C7C9CB`.
- Enlaces, foco, acciones primarias y selección: lavanda clara `#8B73FF`
  (el violeta base aclarado para que siga leyéndose sobre fondos oscuros).
- Separadores: blanco con alpha.

### Estados semánticos

La identidad no reemplaza el semáforo operativo:

- Éxito: verde, con texto oscuro en claro y verde claro en oscuro.
- Crítico/error: rojo.
- Advertencia/prioridad alta: ámbar oscuro en claro y ámbar claro en oscuro.

Violeta, lavanda o coral nunca son la única señal de un estado: texto,
etiquetas, iconos, posición o patrones de línea acompañan el significado.
Todo cambio de tokens exige una medición WCAG AA de texto, controles y foco.

### Selección de tema

- Oscuro es el valor inicial; `soc.theme=light|dark` guarda la elección.
- Cada HTML valida y restaura la preferencia antes de cargar el CSS.
- El botón compartido de 38×38px está inmediatamente antes de la campana.
- Luna invita a oscuro y sol a claro; `aria-label`, `title` y `theme-color`
  acompañan el tema activo.
- El evento `soc:themechange` redibuja los gráficos activos.

## Typography

- **Outfit variable** para interfaz, títulos y datos generales, con
  **Inter** como fallback si Outfit no carga.
- **JetBrains Mono** para IDs, código, rutas y valores técnicos.
- Cuerpo base de 14px; descripciones y metadatos de 12–13px.
- Títulos de página de 24px; títulos de sección de 18px; widgets de 14–15px.
- Los números tabulares se usan en métricas, tablas y contadores.
- Las fuentes están vendorizadas localmente; no hay CDN tipográfico.

## Layout

- Sidebar desktop de 280px, sticky a la altura de la ventana y colapsable.
- Topbar compartida con selector de tema, campana de pendientes y usuario.
- Contenido en `.container`, ancho máximo de 1400px.
- Por debajo de 900px la sidebar se convierte en panel deslizante.
- Las tablas principales cambian a filas apiladas según su espacio disponible;
  Incidentes usa 1100px y Dashboard 760px.
- No se agregan buscadores, menús o controles sin una función real.

### Grupos del sidebar

Operación, Protección y Plataforma son rótulos no clicables. Cada grupo
posterior al primero abre con separador horizontal, margen superior y espacio
propio. El primer grupo no lleva una línea redundante.

## Elevation & Depth

La elevación es discreta: borde de 1px y `shadow-theme-xs` en `.section`.
Los componentes anidados agrupan con un fondo tintado y no duplican borde y
sombra del contenedor. Overlays y diálogos pueden tener una sombra mayor por
su separación física del contenido.

## Shapes

- Controles y botones: 8px.
- KPI, grupos internos y controles compuestos: 8–12px.
- Tarjetas principales, modales y slide-overs: 12–16px.
- Tags y badges: píldoras completas.
- Bordes de 1px; el anillo de foco usa `--color-soc-focus`.

## Components

### Buttons

- Primary: violeta sólido (`#6246EA` claro / `#8B73FF` oscuro) con texto
  blanco `#FFFFFE` en ambos temas.
- Secondary: superficie y borde del tema, texto principal.
- Success: verde con texto `#0D0D0D`.
- Danger: fondo rojo con alpha, borde y texto rojo; nunca se confunde con una
  acción primaria.
- Disabled/loading: opacidad reducida y cursor coherente, sin ocultar el estado.

### Forms

- Fondo `--color-gray-950`, texto principal y borde del tema.
- Foco con borde y anillo `--color-soc-focus`.
- Placeholders y labels mantienen contraste AA.
- Checkbox y switches usan el violeta de marca para selección.
- La sección Notificaciones de `config.html` incluye habilitación y agrupa los
  campos en Correo, Telegram, Slack, Teams y Mensajes, con el logo de cada canal.
  Las plantillas multilínea usan `textarea` y muestran las variables; `panel_url`
  alimenta `{incident_url}`. Una guía explica Incidente, Aprobación y Escalamiento,
  sus plantillas y la adaptación del contenido a cada canal.
- La prueba desglosa el resultado por canal y distingue éxito, fallo y resultado
  no informado, sin convertir una configuración completa en conexión verificada.

### Login

- Adapta el signin de TailAdmin: formulario a la izquierda y panel de marca a
  la derecha en desktop; mobile conserva una sola columna.
- `/auth/config` decide entre cuenta local/directorio, SSO o ambos; no muestra
  métodos que el despliegue no tenga configurados.
- El formulario usa `POST /auth/login` y presenta los errores en la página, sin
  un desafío HTTP Basic para abrir el modal nativo al rechazar credenciales.
- Las navegaciones HTML protegidas redirigen al login cuando no hay sesión; el
  desafío Basic se reserva para llamadas API de clientes de máquina.
- `sidebar.js` envuelve los fetch del panel y redirige una sola vez al login si
  una pestaña existente recibe 401; el login queda excluido para evitar loops.
- No incluye registro, recuperación de contraseña ni proveedores sociales que
  no existen en el producto.

### Análisis con IA

- `ai.html` sigue la sobriedad de TailAdmin API Keys: tarjeta de estado real,
  radio cards por proveedor y campos derivados de `/settings/llm`.
- Las fuentes `env`/`stored` se muestran como chips; los secretos conservan la
  máscara y tienen control para mostrar/ocultar. Ajustes avanzados queda plegado.
- Probar informa `detail` y `latency_ms`; guardar refresca el estado y muestra
  `applies`, mientras un 409 conserva el estado anterior y explica el motivo.
- El enlace queda debajo de Configuración y sólo se agrega cuando la sesión
  tiene `profile.permissions.can_configure`.

### Cards y widgets

- `.section` es la unidad principal de agrupación.
- KPI y contenido interno usan tintes de fondo en vez de doble borde.
- Estados de carga, vacío, error y reintento son explícitos.
- Ningún widget inventa valores: si falta el endpoint, queda vacío y se encarga
  al backend.

### Integraciones

- Marketplace contiene sólo integraciones externas; Notificaciones vive en
  Configuración. Adapta TailAdmin Integrations con logo, nombre, descripción,
  tipos, configuración, prueba y switch de habilitación.
- La grilla usa tres columnas en desktop amplio, dos en espacios intermedios y
  una en mobile. Configurar expande la tarjeta para dar espacio al formulario.
- Los logos de Wazuh, Entra ID y Fortinet se sirven localmente desde
  `api/static/assets/integrations/`; Wazuh alterna versiones para fondos claros
  y oscuros. No se agregan integraciones ni menús falsos.

### Dashboard

- La cola de aprobación y los incidentes recientes preceden a la analítica.
- **Estadísticas** adapta el patrón CRM de TailAdmin: selector
  Mensual/Trimestral/Anual, totales reales y área de creados/resueltos.
- Los períodos consultan 30/90/365 días. Trimestral y Anual muestran el aviso
  de que el historial actual retiene hasta 30 días.
- “Resueltos” se explica como una aproximación basada en `updated_at`.
- Análisis secundario conserva estado, categoría, prioridad, equipos, nuevos
  activos/identidades, acciones, automatización, MITRE y severidad. Prioridad usa
  barras agrupadas y nuevos activos/identidades usa barras diarias, no líneas.
- Categorías, equipos y acciones por tipo adaptan el patrón “Ventas por canal”
  de TailAdmin Sales: total real, barra proporcional y filas con cantidad y
  porcentaje calculado. No muestran tendencias si el endpoint no las provee.
- Todo gráfico tiene descripción y tabla de datos plegable. Se omiten gridlines
  y bordes de eje; las etiquetas, ticks, leyendas y tooltips conservan la lectura.

### Incidentes

- Deep links, filtros, paginación numerada y selección entre páginas.
- La cabecera sigue Recent Orders: búsqueda local de la página cargada y dropdown
  con radios para estado/severidad y checkbox de pendientes, sin combos nativos.
- Encabezados de tabla neutros, filas divididas y estados como badges redondeados.
- Aprobar/rechazar exige revisión y confirmación; no hay POST silencioso.
- Tras confirmar, la cola se actualiza y el detalle abierto vuelve a pedirse sin
  loader ni cambio de foco. El log agrega decisiones y ejecuciones a la línea
  temporal, con proveedor, estado y mensaje; simulación advierte DRY_RUN activo.
- El encabezado usa `has_pending_approval` del detalle para su badge; Contenido
  usa verde de éxito.
- Modales y slide-overs conservan foco, Escape, contenido largo y prevención de
  doble envío.

## Reglas obligatorias

- No fabricar datos, estados, porcentajes, comparativas ni actividad.
- No presentar un control inexistente o desconectado como disponible.
- Mantener copy factual y no celebratorio.
- Verificar ambos temas, desktop/mobile, teclado, overflow y estados de error.
- Recompilar `tailwind.css` después de editar `input.css`.
- Mantener `AGENTS.md` y este archivo alineados con la UI entregada.
