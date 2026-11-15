# Conectar Wazuh a SOC L1 Core

SOC L1 Core no lee nada de Wazuh por su cuenta: es el **manager de Wazuh el
que le envía** cada alerta (push) a través de una integración `custom`.
Hasta que ese bloque exista en `ossec.conf`, el panel queda en cero aunque
los contenedores estén sanos.

**Atajo:** `../../scripts/setup-wazuh.sh` hace todo lo de esta página de
forma interactiva (genera el secreto, copia el conector, agrega el bloque
`<integration>`, instala los packs que elijas), pidiendo confirmación antes
de cada paso que toca el manager. Lo de abajo es el procedimiento manual,
útil si preferís hacerlo paso a paso o el script no corre en tu entorno.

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

## Reglas y decoders listos para usar

`rules/` y `decoders/` traen packs probados en despliegues reales, sin nada
específico de ninguna empresa. Cada pack usa un rango de ids propio (todos
dentro de 100000-120000, el espacio reservado a reglas locales) y no
colisiona con los demás, así que se pueden instalar todos juntos.

| Pack | Ids | Qué detecta | Necesita |
|---|---|---|---|
| `fortigate-vpn` | 100200-100230 | logins VPN SSL fallidos/exitosos, fuerza bruta, orígenes inusuales en FortiGate | syslog del FortiGate (decoder `fortigate` de Wazuh) |
| `fortigate-ips` | 100240-100241 | ataques IPS de severidad alta/crítica desde origen externo, excluyendo ruido conocido del motor | IPS de FortiGate con sensor armado (syslog, decoder `fortigate`) |
| `mysql` | 100300-100311 | conexiones, queries sensibles y errores en el general log de MySQL | `decoders/mysql-decoder.xml` + el general log como localfile |
| `proxysql` | 100500-100520 | queries bloqueadas por firewall de ProxySQL, patrones de abuso | query log de ProxySQL como localfile |
| `kong` | 100600-100641 | errores, abusos y tasas anómalas en el API gateway Kong | `decoders/kong-decoder.xml` + syslog de Kong |
| `f5-apm` | 100700-100770 | autenticación y sesiones en F5 BIG-IP APM/ASM | `decoders/f5-apm-decoder.xml` + syslog con `program_name` `f5apm` |
| `lxc-rootcheck-noise` | 100900 | silencia el falso positivo de rootcheck sobre `/dev/.lxc/*` | solo si manager/agentes corren en LXC |
| `suricata-fp` | 100901 | silencia 4 falsos positivos conocidos del tier informativo de Suricata/ET | Suricata con el ruleset Emerging Threats |
| `entra-id` | 101000-101017 | auditoría de usuarios y privilegios de Entra ID (Microsoft Graph, `directoryAudits`) | el conector de Entra ID enviando JSON con tag `entra-id` |
| `ad-password` | 101100-101102 | cambio/reset de contraseña en cuentas administradoras del AD | eventos 4723/4724 de los DCs vía agente Windows |
| `linux` | 101200-101210 | login SSH exitoso como root/desde IP pública/tras fuerza bruta, cambios en archivos de identidad (FIM) | grupo de agentes `linux_server` (ver `agent-groups/linux_server/agent.conf`) |

Instalación en el manager (desde el clon del repo, como root):

```bash
./integrations/wazuh/install-ruleset.sh                       # todos
./integrations/wazuh/install-ruleset.sh fortigate-vpn ad-password lxc-rootcheck-noise
DRY=1 ./integrations/wazuh/install-ruleset.sh                 # ver qué haría
```

El script copia a `/var/ossec/etc/{rules,decoders}`, valida con
`wazuh-analysisd -t` y reinicia el manager solo si la validación pasa.
Una regla local con el mismo id que otra ya cargada rompe la validación:
si el manager ya tiene reglas propias, revisar sus ids contra la tabla.

El pack `linux` necesita además el grupo de agentes `linux_server`
(`agent-groups/linux_server/agent.conf`, FIM de archivos de identidad):

```bash
mkdir -p /var/ossec/etc/shared/linux_server
cp integrations/wazuh/agent-groups/linux_server/agent.conf /var/ossec/etc/shared/linux_server/
chown root:wazuh /var/ossec/etc/shared/linux_server/agent.conf
systemctl restart wazuh-manager
# en cada servidor Linux, al instalar el agente:
#   WAZUH_AGENT_GROUP='linux_server' bash agent-installer.sh ...
```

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
