# Product

<!-- impeccable:product-schema 1 -->

<!-- Escrito con `/impeccable init`, a partir de una sesión extensa de
desarrollo + auditoría/crítica de diseño sobre este mismo repo, no de una
entrevista en vivo: la evidencia (código, decisiones ya tomadas y
confirmadas explícitamente por el usuario durante la sesión) era lo
bastante fuerte como para no repetirle preguntas que ya habíamos resuelto.
Lo que es inferencia mía (no una confirmación textual del usuario) está
marcado como tal. -->

## Platform

web

## Stack

HTML/CSS/JS plano, sin framework de frontend ni paso de build para las
páginas (Tailwind v4 se compila una vez a `api/static/tailwind.css`,
Chart.js vendorizado localmente). Backend FastAPI. Decisión preexistente
del proyecto, no algo a decidir ahora.

## Users

El usuario principal es un **analista SOC L1** triageando alertas de
seguridad entrantes: decide qué es real, aprueba o rechaza las acciones
de contención que el sistema propone, y necesita ver rápido qué es grave
y qué no en una cola que puede tener cientos de incidentes. Es un
usuario *interno* de la organización que opera la plataforma, no un
cliente externo -- no hay onboarding de nuevos clientes ni journey de
ventas en ningún lado de la app.

*(Inferido con alta confianza: el vocabulario de toda la app --
"Triaje", "Aprobar/Rechazar", "Risk score", "Guardrails" -- y el modo de
autenticación básico de un solo operador compartido apuntan directo a
esto; no hay ninguna señal de un público distinto.)*

## Product Purpose

SOC L1 Core es una plataforma **SOAR (Security Orchestration, Automation
and Response) agnóstica de vendor**: recibe alertas de distintas fuentes
(hoy Wazuh como SIEM, Active Directory como enriquecimiento de
identidad), las enriquece, las prioriza con un score de riesgo explicable
("Risk score" + motivos), arma un plan de respuesta, ejecuta lo que es
seguro automatizar y pide aprobación humana para lo que no. Existe para
que ese triaje de primer nivel deje de ser 100% manual sin volverse una
caja negra que actúa sola sobre cuentas o hosts reales.

## Positioning

A diferencia de un SOAR comercial atado a un vendor de SIEM, esta
plataforma está pensada para ser **agnóstica de vendor desde el diseño**
(arquitectura de plugins -- hoy Wazuh + AD, pensada para sumar más sin
reescribir el core) y con un **piso de seguridad fijo no configurable**:
ninguna acción destructiva se auto-aprueba nunca, sea cual sea la
configuración de guardrails que un operador cargue. Esa combinación
(agnóstico + piso de seguridad que ni el propio operador puede apagar)
es lo que un fork específico de un vendor no podría prometer igual.

## Operating Context

Se opera desde un dashboard web servido por el propio backend, en un
entorno de laboratorio/interno (hoy desplegado en un host propio, sin
exposición pública), con autenticación HTTP Basic de un único operador
compartido (modo `basic`) o SSO genérico vía OIDC (modo `oidc`, para
cuando haya cuentas individuales reales). El analista pasa la mayor
parte del tiempo en la cola de incidentes y, en menor medida, revisando
cobertura MITRE ATT&CK, guardrails configurados y el marketplace de
plugins habilitados.

## Capabilities and Constraints

**Confirmado, explícito, a preservar:**
- Nunca se fabrican datos ni estados: un widget sin datos reales
  (geolocalización, por ejemplo) muestra un estado vacío que explica por
  qué, nunca un número o gráfico inventado. Esto se reforzó muchas veces
  durante la sesión y es, probablemente, el principio de producto más
  repetido de todos.
- Ninguna acción destructiva se auto-aprueba, independientemente de la
  configuración de guardrails -- es un piso de seguridad fijo en el
  backend (`agents/executor_agent.py`), no una opción de UI.
- Los guardrails configurables son *aditivos* sobre ese piso: pueden
  bloquear, exigir aprobación o escalar prioridad, nunca aflojar el piso.
- Paleta de 10 colores fija (un azul monocromático, pedido explícito del
  usuario), incluyendo los estados de severidad/éxito/error -- ver
  DESIGN.md para el detalle completo y el porqué.

**Constraints técnicos confirmados:**
- Sin build step de frontend: cualquier componente nuevo se escribe en
  HTML/CSS/JS plano, consistente con el resto de las páginas.
- Redis con TTL de 30 días para incidentes -- varios widgets del
  dashboard documentan explícitamente ese límite en vez de ocultarlo.
- Modo `basic` de autenticación = un único operador compartido, sin
  cuentas individuales -- por eso "Editar perfil" no existe como tal
  (ver Evidence on Hand) y reset de contraseña/2FA quedaron
  explícitamente pospendientes hasta que exista un modelo de usuarios
  real.

## Brand Commitments

- Nombre: **SOC L1** / **SOC L1 Core**. Logo: un ícono tipo radar/sonar
  (`api/static/assets/soar-shield.svg`).
- Paleta de marca: identidad de **Gilera** (negro/blanco como acento
  interactivo invertido por tema, rojo `#EC1C24` de su isotipo reservado
  como acento "amenaza" fuera de los controles para no competir con el
  rojo de error/crítico), pedida explícitamente por el usuario para toda
  la app -- ver DESIGN.md para el detalle completo y el porqué.
- Tono: plano y factual, nunca celebratorio ni de venta. Explícitamente
  rechazado durante la sesión: copy motivacional al estilo "¡Seguí así!"
  o metáforas de "logro" sobre métricas de seguridad (más incidentes
  nunca es "bueno").

## Evidence on Hand

- Deploy de referencia real: lab en `192.168.1.57:8100` (CT400,
  Proxmox), con datos reales de un Wazuh+AD de laboratorio -- no son
  datos de demo fabricados, son alertas reales de ese entorno.
- No hay testimonios, logos de clientes, casos de estudio ni cifras de
  negocio en ningún lado del producto, y no deben inventarse: es una
  herramienta operativa interna, no tiene una cara de marketing.
- No hay modelo de cuentas individuales todavía (modo `basic`
  compartido) -- cualquier feature que asuma "el usuario de Juan vs. el
  de María" es prematura hasta que eso exista.

## Product Principles

1. **Lo que se ve es lo que hay.** Ningún control se ve interactivo si
   no hace nada (si algo no está conectado todavía, se marca
   deshabilitado y se explica por qué, nunca se deja parecer que
   funciona). Ningún dato se inventa para rellenar un gráfico o evitar
   un estado vacío.
2. **Automatizar lo seguro, nunca lo irreversible sin humano.** La
   automatización le gana tiempo al analista en lo rutinario; lo
   destructivo siempre pasa por una persona, sin excepción configurable.
3. **Agnóstico de vendor por diseño.** Cualquier feature nueva que
   asuma "solo hay Wazuh" o "solo hay un conector" es una regresión de
   arquitectura, no un atajo válido.
4. **Explicable, no una caja negra.** Risk score, narrativa y plan de
   respuesta siempre muestran el *porqué*, no solo el resultado.
5. **Sobrio, no clínico-frío ni corporativo-celebratorio.** El tono
   factual es la elección correcta para una herramienta de respuesta a
   incidentes; no se ablanda para parecerse a un dashboard de ventas.

## Accessibility & Inclusion

Estándar WCAG AA como piso explícito (confirmado durante una auditoría
formal con Impeccable en esta misma sesión, que encontró y corrigió
fallas reales de contraste en modo oscuro). No hay un requerimiento de
accesibilidad más allá de AA confirmado por el usuario todavía.
