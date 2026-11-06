---
name: SOC L1 Core
description: SOAR agnóstico de vendor para triaje de incidentes de un analista SOC L1 -- plano, factual, sin dato fabricado.
colors:
  brand-primary: "#0466c8"
  brand-hover: "#0353a4"
  brand-active: "#023e7d"
  deep-navy-800: "#002855"
  deep-navy-900: "#001845"
  near-black-navy: "#001233"
  slate-mid: "#33415c"
  slate-light: "#5c677d"
  stone-blue: "#7d8597"
  pale-stone-blue: "#979dac"
typography:
  heading:
    fontFamily: "Outfit, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "18px"
    fontWeight: 600
    lineHeight: 1.3
  body:
    fontFamily: "Outfit, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "Outfit, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "12px"
    fontWeight: 600
    letterSpacing: "0.03em"
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
rounded:
  sm: "8px"
  lg: "16px"
  full: "9999px"
spacing:
  sm: "8px"
  md: "16px"
  lg: "24px"
components:
  button-primary:
    backgroundColor: "{colors.brand-primary}"
    textColor: "#ffffff"
    rounded: "{rounded.sm}"
    padding: "10px 16px"
  button-primary-hover:
    backgroundColor: "{colors.brand-hover}"
  button-danger:
    backgroundColor: "#0012331a"
    textColor: "{colors.near-black-navy}"
    rounded: "{rounded.sm}"
    padding: "10px 16px"
  card:
    backgroundColor: "#ffffff"
    rounded: "{rounded.lg}"
    padding: "24px"
---

# Design System: SOC L1 Core

## Overview

**Creative North Star: "El panel de guardia nocturna"**

Un solo azul, de punta a punta, en los dos temas -- no es una paleta de
marca con acentos de estado superpuestos, es una paleta de estado
construida íntegramente sobre diez tonos de un mismo azul. Esa
restricción, pedida explícitamente por quien opera este producto, es la
decisión de diseño más visible del sistema: no hay rojo de error ni
verde de éxito en ningún lado, la severidad se lee por qué tan oscuro
(modo claro) o qué tan saturado (modo oscuro) es el azul, nunca por el
matiz. El resultado es deliberadamente sobrio -- el tono de una sala de
operaciones a las 3 de la mañana, no el de un dashboard de ventas.

El sistema es honesto antes que pulido: un control que no hace nada
todavía se ve apagado y dice por qué (no se disfraza de funcional), y un
widget sin datos reales explica la ausencia en vez de fabricar un
número. Craft visual (tarjetas sin doble borde, leyendas de gráfico con
swatches sólidos, botones destructivos que se leen distinto de uno
primario) importa, pero nunca a costa de prometer algo que el backend no
entrega.

**Key Characteristics:**
- Monocromático a propósito -- diez anchors, cero colores nuevos, ni
  siquiera para "señal de peligro".
- Modo claro con fondo blanco real; modo oscuro con los anchors más
  oscuros de la misma paleta como fondo, no un negro genérico.
- Severidad por intensidad, no por matiz -- y esa regla se invierte
  entre temas (más oscuro = más grave en claro; más vívido = más grave
  en oscuro), documentado inline en el CSS para que nadie lo reintroduzca
  mal en el futuro.
- Tarjetas agrupan por fondo con tinte, no por borde duplicado dentro de
  otra tarjeta.

## Colors

Un solo matiz (azul), dos rampas: una saturada (marca/severidad) y una
desaturada (grises/texto). Nada de rojo, verde ni ámbar en ningún lado,
incluidos los estados de éxito/error/advertencia.

### Primary
- **Azul vívido** (`#0466c8`): el anchor más saturado. Acento primario
  en los dos temas -- botones primarios, enlaces, nav activo, foco. En
  modo oscuro también es el ancla de "éxito/positivo" y el texto de
  "error" (ahí la regla se invierte: más vívido = más grave).
- **Azul hover** (`#0353a4`): hover/active de todo lo primario.

### Neutral
- **Navy casi-negro** (`#001233`): el extremo más oscuro. Fondo de
  página en modo oscuro; texto de encabezados y de "crítico"/"error" en
  modo claro (el mismo tono cumple los dos roles porque "más oscuro"
  significa "más grave" en claro).
- **Navy profundo** (`#001845` / `#002855`): fondo de tarjetas en modo
  oscuro; bordes y texto secundario fuerte en modo claro.
- **Azul pizarra** (`#33415c` / `#5c677d`): bordes en modo oscuro,
  texto secundario en modo claro.
- **Piedra azulada** (`#7d8597` / `#979dac`): los únicos dos tonos de
  la rampa desaturada que pasan 4.5:1 de contraste contra los fondos
  oscuros del tema oscuro -- por eso cargan casi todo el texto
  secundario/muted ahí.

### Named Rules
**La Regla del Matiz Único.** Ningún componente usa un color fuera de
estos diez anchors (sólidos o con alpha sobre ellos mismos), ni siquiera
para severidad. Si un futuro hallazgo "necesita rojo", la respuesta es
cambiar de forma (borde, relleno, ícono), no agregar un hue nuevo.

**La Regla de la Inversión por Tema.** Modo claro: más oscuro = más
grave (funciona porque el fondo es claro). Modo oscuro: más saturado/
vívido = más grave (si no, el "crítico" se volvería invisible contra un
fondo que ya es el tono más oscuro de la paleta). Las dos reglas
conviven a propósito, documentadas en el CSS donde se definen los
tokens -- no es una inconsistencia, es la única forma de que "grave" siga
leyéndose en los dos temas con un solo matiz disponible.

## Typography

**Display/Body Font:** Outfit (vendorizada localmente, sin pedir red)

**Character:** Geométrica, redondeada, sin personalidad decorativa --
una tipografía que no compite con el contenido, apropiada para una
herramienta que se lee rápido bajo presión.

### Hierarchy
- **Heading** (600, 18px, 1.3): títulos de sección (`.section h2/h3`).
- **Body** (400, 13-14px, 1.5): texto de página, descripciones.
- **Label** (600, 11-12px, uppercase, tracking .03em): headers de
  tabla, labels de KPI, badges.
- **Mono**: IDs técnicos (incidentes, técnicas MITRE), rutas de API
  citadas en el copy, código.

## Layout

Sidebar fija de 250px (colapsable a un ícono flotante) + topbar con
buscador (hoy deshabilitado a propósito, sin búsqueda real conectada) +
contenido en `.container` centrado, máximo 1200px. Tarjetas (`.section`)
como unidad de agrupación principal: `padding: 24px`, `border-radius:
16px`, una sola por bloque de contenido -- los componentes internos
(KPI cards, tarjetas de plugin/guardrail) ya NO llevan su propio borde
(ver Shapes), para no duplicar el contorno de la tarjeta que los
contiene. Responsive: por debajo de 900px la sidebar pasa a panel
deslizante; por debajo de 700px la tabla de incidentes se convierte en
tarjetas apiladas (una por fila, con label+valor en vez de columnas).

## Elevation & Depth

Casi plano. Una sola sombra (`shadow-theme-xs`, muy sutil) en las
tarjetas `.section`; nada más tiene sombra propia. La profundidad se
transmite por **tinte de fondo**, no por elevación: un elemento agrupado
dentro de una tarjeta usa un fondo con alpha sutil (`gray-50` en claro,
`#ffffff08` en oscuro) en vez de su propio borde+sombra.

### Named Rules
**La Regla del Tinte, no el Borde.** Un componente anidado dentro de
`.section` (tarjeta KPI, tarjeta de plugin, tarjeta de guardrail) agrupa
con un fondo propio, nunca con su propio `border`. Fue un hallazgo real
de un detector automático (tarjeta-dentro-de-tarjeta) y la regla quedó
fija para no reintroducirlo.

## Shapes

Esquinas redondeadas consistentes por rol: `8px` en controles
interactivos (botones, inputs, íconos), `16px` en tarjetas/contenedores
(`.section`), `9999px` (píldora completa) en tags/badges/botones de
período. Bordes de 1px, nunca más gruesos. El botón destructivo es la
única excepción deliberada a "sin borde propio en tarjetas anidadas":
lleva un borde visible a propósito, porque ahí el borde ES la señal de
"esto es distinto" en una paleta sin color de peligro dedicado.

## Components

### Buttons
- **Shape:** `rounded-lg` (8px), padding `10px 16px` (`btn-sm`: menos).
- **Primary:** fondo azul vívido sólido, texto blanco.
- **Secondary/Ghost:** borde gris + fondo blanco/transparente, texto gris oscuro.
- **Danger:** fondo navy-casi-negro a 10% de alpha + borde a 28% de
  alpha + texto navy sólido -- nunca relleno sólido como el primario; la
  única señal de "destructivo" disponible en esta paleta es forma
  (pálido+bordeado) en vez de matiz.

### Tags / Badges (pills)
- **Style:** `rounded-full`, fondo con alpha del tono de severidad +
  texto sólido del mismo tono. Prioridad/estado/risk score comparten
  exactamente este patrón.

### Cards / Containers
- **.section** (unidad principal): `rounded-2xl` (16px), borde 1px,
  sombra `shadow-theme-xs`, fondo blanco (`gray-dark` en oscuro).
- **Anidadas** (KPI, plugin, guardrail, perfil): sin borde propio, fondo
  con tinte alpha sutil -- ver Elevation & Depth.

### Inputs / Fields
- **Style:** borde 1px gris, fondo blanco (`gray-900` en oscuro), radius 8px.
- **Focus:** `box-shadow` anillo de foco (alpha del azul de marca), sin
  cambiar el borde de color.
- **Deshabilitado:** opacidad reducida + `cursor: not-allowed` +
  `title` explicando por qué -- nunca un input que parece vivo y no
  hace nada (ver el buscador del topbar).

### Navigation
- Sidebar con ítems siempre texto+ícono (nunca ícono solo), activo
  marcado con fondo tintado + texto en el azul de marca.

### Pagination (Signature Component)
Estilo "Outlined Pagination" (tomado de la referencia TailAdmin):
botones individuales bordeados de 34×34px, página activa con relleno
sólido del azul de marca, elipsis para rangos truncados, primera/última
página siempre alcanzables. Reemplazó un patrón de "Cargar más" que
acumulaba resultados sin límite.

## Do's and Don'ts

### Do:
- **Do** derivar cualquier color nuevo de los diez anchors de la
  paleta (sólido o alpha sobre sí mismo) -- nunca introducir un hue que
  no esté ahí.
- **Do** marcar un control no-funcional-todavía como deshabilitado de
  verdad (`disabled`, opacidad, `title` explicativo), nunca dejarlo
  parecer interactivo.
- **Do** usar tinte de fondo para agrupar un componente anidado dentro
  de una tarjeta, nunca un borde propio.
- **Do** re-verificar contraste real (no a ojo) cada vez que se toque
  un token de color compartido -- el P0 más grave de esta sesión fue
  justamente eso, no detectado hasta medirlo en vivo.

### Don't:
- **Don't** fabricar un dato, un número o un estado para que un widget
  "se vea completo". Un estado vacío honesto es siempre la opción
  correcta.
- **Don't** usar copy celebratorio o motivacional sobre métricas de
  seguridad -- más incidentes nunca es "bueno".
- **Don't** repetir el patrón tarjeta-dentro-de-tarjeta con doble
  borde -- es el hallazgo de detector más repetido de toda la auditoría.
- **Don't** asumir que "más oscuro = más grave" vale en los dos temas
  por igual -- en oscuro se invierte a "más saturado = más grave" (ver
  Colors).
