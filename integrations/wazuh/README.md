# Conectar Wazuh a SOC L1 Core

SOC L1 Core no lee nada de Wazuh por su cuenta: es el **manager de Wazuh el
que le envía** cada alerta (push) a través de una integración `custom`.
Hasta que ese bloque exista en `ossec.conf`, el panel queda en cero aunque
los contenedores estén sanos.

## Qué hace falta

| Dónde | Qué |
|---|---|
| Host de SOC L1 Core | el servicio `wazuh-connector` escuchando en `CONNECTOR_PORT` (default 8001) y `WAZUH_WEBHOOK_SECRET` definido en `.env` |
| Manager de Wazuh | los dos archivos de esta carpeta en `/var/ossec/integrations/` y un bloque `<integration>` en `/var/ossec/etc/ossec.conf` con el mismo secreto |
| Red | el manager tiene que llegar por TCP al puerto del conector (`CONNECTOR_BIND=0.0.0.0`, que es el default) |

Cada alerta viaja firmada: HMAC-SHA256 del cuerpo con el secreto, en el
header `X-Wazuh-Signature`. El conector rechaza (401) lo que no coincide, así
que el puerto puede exponerse al manager sin que cualquiera pueda inyectar
alertas.

## Instalación en el manager (3 pasos)

```bash
# 1. Copiar los scripts (desde este repo, al manager)
scp integrations/wazuh/custom-soc-l1-core integrations/wazuh/custom-soc-l1-core.py root@<manager>:/var/ossec/integrations/
ssh root@<manager> 'chown root:wazuh /var/ossec/integrations/custom-soc-l1-core* && chmod 750 /var/ossec/integrations/custom-soc-l1-core*'
```

```xml
<!-- 2. Agregar DENTRO de <ossec_config> en /var/ossec/etc/ossec.conf -->
<integration>
  <name>custom-soc-l1-core</name>
  <hook_url>http://<host-soc-l1>:8001/webhook/wazuh</hook_url>
  <api_key>EL_MISMO_VALOR_QUE_WAZUH_WEBHOOK_SECRET</api_key>
  <alert_format>json</alert_format>
  <level>7</level>
</integration>
```

```bash
# 3. Aplicar
systemctl restart wazuh-manager
```

`<level>7</level>` es el umbral: solo las alertas de nivel 7 o más se envían
(nivel 1-15 de Wazuh). Bajarlo a 3-5 trae muchísimo ruido; subirlo a 10 deja
afuera cosas que un L1 debería ver. 7 es un buen punto de partida. También se
puede acotar con `<group>` o `<rule_id>` en el mismo bloque, según la
documentación de Wazuh.

El script usa el Python embebido del manager (`framework/python`), que ya
trae `requests`; no hay que instalar nada.

## Verificar

```bash
# En el manager: cada envío queda registrado
tail -f /var/ossec/logs/integrations.log
#   custom-soc-l1-core: posted alert -> 202 {"status":"accepted",...}

# En el host de SOC L1 Core
docker compose logs -f wazuh-connector     # alertas recibidas / firmas rechazadas
docker compose logs -f agents              # triage -> enrichment -> narrator -> executor
```

Un `401` en el conector es secreto distinto entre `.env` y `<api_key>`. Un
`No route to host` / `Connection refused` en `integrations.log` es red o
puerto (el conector escucha en `CONNECTOR_PORT`, no en el puerto del panel).

## Después de conectar

- Habilitar el plugin **Wazuh** en el marketplace del panel y cargar la API
  del manager y el indexer (o dejarlos en `.env`): eso agrega enriquecimiento
  y las acciones `block_ip` / `isolate_host`.
- Mientras `DRY_RUN=true` las acciones se simulan; cambiarlo recién cuando el
  cliente valide el plan de respuesta.
- Si el manager o los agentes corren en contenedores LXC, el rootcheck de
  Wazuh reporta `/dev/.lxc/*` como "possible hidden file" en cada escaneo:
  una regla local hija de la 510 con `<match>/dev/.lxc</match>` y nivel 0 lo
  silencia en el origen.
