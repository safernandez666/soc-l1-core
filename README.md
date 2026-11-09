# SOC L1 Core

<!-- README-I18N:START -->

**Español** | [English](./README.en.md)

<!-- README-I18N:END -->

**SOC L1 Core** es un SOAR vendor-agnóstico que automatiza el trabajo de un analista de nivel 1: recibe las alertas de Wazuh, arma un incidente, lo enriquece, lo analiza con IA, propone un plan de respuesta y ejecuta las acciones aprobadas. Se configura 100% desde la interfaz y se instala en cualquier empresa.

## Índice

- [Qué hace](#qué-hace)
- [Cómo funciona](#cómo-funciona)
- [Requisitos](#requisitos)
- [Instalación](#instalación)
- [Conectar Wazuh](#conectar-wazuh)
- [Configuración por UI](#configuración-por-ui)
- [Uso diario](#uso-diario)
- [Acciones de respuesta](#acciones-de-respuesta)
- [Perfiles y acceso](#perfiles-y-acceso)
- [Operación](#operación)
- [Arquitectura](#arquitectura)

## Qué hace

- **Ingesta** las alertas de un manager de Wazuh por webhook y las convierte en incidentes.
- **Prioriza** cada incidente con un score de riesgo, ajustable por reglas de contexto (listas, horario, grupos del directorio).
- **Enriquece** al usuario y la IP involucrados contra Active Directory / Entra ID y servicios de reputación.
- **Analiza con IA**: redacta una narrativa en castellano, estima su confianza, etiqueta técnicas MITRE ATT&CK y propone un plan de acción.
- **Responde** con acciones de contención, siempre bajo guardrails y con simulación por defecto.
- **Se opera desde un panel** con dashboard, cola de incidentes, aprobaciones y configuración.

## Cómo funciona

El núcleo es un pipeline de cuatro agentes sobre RabbitMQ:

```
Wazuh → Conector → [ Triage → Enriquecimiento → Narrador → Ejecutor ]
```

1. **Triage** crea el incidente, le pone el score y aplica listas y ajustes de riesgo.
2. **Enriquecimiento** resuelve el usuario y la IP con los plugins habilitados.
3. **Narrador** redacta el análisis con IA, etiqueta MITRE y arma el plan; acá se evalúan los guardrails.
4. **Ejecutor** aplica las acciones aprobadas (o las simula con `DRY_RUN`).

Los incidentes y alertas viven en Redis; toda la configuración (plugins, guardrails, autenticación, IA) vive en Postgres y se relee en vivo, sin reiniciar.

## Requisitos

Una máquina Linux con Docker 24+ y Docker Compose v2 (`docker compose version`). 2 vCPU / 4 GB RAM alcanzan para empezar. La plataforma no necesita internet para correr; solo para construir o descargar la imagen.

## Instalación

```bash
git clone <repo> soc-l1-core && cd soc-l1-core   # o descomprimir el .tar.gz entregado
cp .env.example .env
nano .env
```

Mínimo para arrancar (el resto puede quedar vacío):

| Variable | Para qué |
|---|---|
| `RABBITMQ_PASSWORD`, `POSTGRES_PASSWORD` | Infraestructura interna (inventá valores largos; no se usan desde afuera). |
| `UI_AUTH_USERNAME`, `UI_AUTH_PASSWORD` | La cuenta local que entra al panel (y de emergencia cuando hay SSO). |
| `WAZUH_WEBHOOK_SECRET` | Secreto con el que el manager de Wazuh firma cada alerta. |

Levantar:

```bash
docker compose up -d --build
```

El panel queda en `http://<host>:8100` y el conector de Wazuh escucha en `:8101`.

## Conectar Wazuh

En el manager de Wazuh, agregá una integración `custom` que haga `POST` del JSON de la alerta a `http://<host>:8101/webhook/wazuh` con el header `X-Wazuh-Signature` (HMAC-SHA256 del cuerpo usando `WAZUH_WEBHOOK_SECRET`). El bloque `<integration>` en `/var/ossec/etc/ossec.conf` admite un `<level>` que define desde qué nivel de regla se reenvían las alertas.

Para que el conector reciba desde otro host, `CONNECTOR_BIND` debe quedar en `0.0.0.0` (el valor por defecto).

## Configuración por UI

Todo se configura desde el panel; no hace falta tocar archivos salvo el `.env` inicial.

- **Marketplace**: habilitá y configurá los plugins (Wazuh, Active Directory, Microsoft Entra ID, reputación de IPs, Fortinet, EDR, notificaciones y ticketera Zammad). Cada uno tiene su botón **Probar** antes de guardar. Lo que no habilites simplemente no se usa: por ejemplo, si no hay ticketera, nunca se planifica un ticket.
- **Autenticación**: elegí cómo entra la gente a la consola — cuenta local, SSO por OpenID Connect (Entra ID, Okta, ADFS) o LDAP contra el controlador de dominio — y mapeá los grupos a perfiles. En modo SSO el proveedor de identidad maneja contraseña, reset y segundo factor.
- **Análisis con IA**: cargá la clave del proveedor del modelo (OpenAI o un gateway compatible) que usa el narrador. Sin clave, el narrador trabaja en modo heurístico.
- **Guardrails**: definí las reglas de protección, las listas de cuentas/IPs y los ajustes de riesgo (ver abajo).

## Uso diario

- **Dashboard**: estado de la plataforma, **indicadores operativos** (confianza de la IA, acciones ejecutadas, guardrails aplicados, tiempo a primera acción, tasa de rechazo), **antigüedad del backlog** (hace cuánto esperan los incidentes abiertos), incidentes recientes, actividad por equipo (heatmap), usuarios e IPs más afectados, cobertura MITRE y origen de los ataques. El menú lateral se puede colapsar a solo íconos.
- **Quick wins**: una página propia con mejoras priorizadas (con IA) según las fuentes que tenés conectadas y los datos de hoy. Se recalcula sola al sumar una fuente o configurar algo, y cada mejora te lleva a dónde resolverla.
- **Incidentes**: la cola de trabajo. Cada incidente abre un detalle con el score, la narrativa, el plan y los controles aplicados. Desde ahí podés **aprobar** o **rechazar** acciones, **contener** o **resolver** el incidente, o **rechazarlo**.
- **Guardrails**: reglas que, por encima del piso de seguridad fijo, pueden **bloquear** una acción, **exigir aprobación** o **escalar la prioridad**. Incluye:
  - **Listas de protección**: grupos de cuentas o de IPs/CIDR, estáticas o sincronizadas de un grupo del directorio (AD/Entra).
  - **Ajustes de riesgo**: suben o bajan el score según el contexto (por ejemplo, un administrador en VPN fuera de hora es esperado y baja el puntaje).
  - **Horario laboral y scoring**: la ventana de horario laboral, la **zona horaria** en que se evalúa y cuánto suma el recargo por actividad fuera de hora. Se edita desde la UI y se aplica en caliente, sin reiniciar.
- **MITRE ATT&CK**: la matriz completa con lo que tu plataforma cubre resaltado, más un asesor que prioriza las brechas.
- **Ayuda**: el manual de uso dentro del panel (qué es, primeros pasos, configuración, acciones de respuesta, perfiles y preguntas frecuentes), siempre accesible desde el menú.

## Acciones de respuesta

El ejecutor puede, según los plugins habilitados:

- `block_ip` — bloquear una IP (Fortinet o Wazuh).
- `isolate_host` — aislar un equipo (Wazuh active-response o un EDR por API).
- `disable_user` / `reset_password` — deshabilitar la cuenta o forzar reautenticación (Active Directory o Entra ID).
- `notify` — notificar por el canal configurado.
- `create_ticket` — abrir un ticket.

Dos reglas de seguridad valen siempre: una acción destructiva **nunca** se auto-aprueba (requiere un humano), y con `DRY_RUN=true` (el valor por defecto) las acciones se **simulan**: nada bloquea ni deshabilita hasta cambiarlo.

## Perfiles y acceso

Tres perfiles deciden qué puede hacer cada quien:

- **Administrador**: opera incidentes y cambia toda la configuración.
- **Analista**: ve todo el panel y aprueba o rechaza acciones; no cambia la configuración.
- **Auditor**: ve todo el panel; no ejecuta acciones ni cambia nada.

La cuenta local (`UI_AUTH_USERNAME`) funciona siempre como acceso de emergencia, incluso con SSO activo.

## Operación

```bash
docker compose logs -f agents          # pipeline (triage → enrichment → narrator → executor)
docker compose logs -f soar-api        # API / panel
docker compose restart agents          # reiniciar un servicio
```

Actualizar a una versión nueva:

```bash
git pull                                # o descomprimir la versión nueva encima
docker compose up -d --build
```

La imagen copia el código adentro, así que **todo cambio requiere `up -d --build`**; no alcanza con reiniciar.

## Arquitectura

El diagrama interactivo de la arquitectura está en [`.archify/architecture-soc-l1-core-20261108-1500/soc-l1-core.html`](./.archify/architecture-soc-l1-core-20261108-1500/soc-l1-core.html). La guía de instalación de una página está en [`INSTALL.md`](./INSTALL.md).
