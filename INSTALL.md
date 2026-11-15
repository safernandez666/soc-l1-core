# Instalar SOC L1 Core

Una máquina Linux con Docker 24+ y Docker Compose v2 (`docker compose version`).
2 vCPU / 4 GB RAM alcanzan para empezar. La plataforma no necesita internet para
correr; solo para construir o descargar la imagen.

## 1. Obtener el código y configurar

```bash
git clone <repo> soc-l1-core && cd soc-l1-core   # o descomprimir el .tar.gz entregado
cp .env.example .env
nano .env
```

Mínimo para arrancar (el resto puede quedar vacío):

| Variable | Para qué |
|---|---|
| `RABBITMQ_PASSWORD`, `POSTGRES_PASSWORD` | infraestructura interna (inventá valores largos; no se usan desde afuera) |
| `UI_AUTH_USERNAME`, `UI_AUTH_PASSWORD` | el operador que entra al panel |
| `WAZUH_WEBHOOK_SECRET` | secreto con el que el manager de Wazuh firma cada alerta que envía |

Los plugins (Wazuh API/indexer, Active Directory) se configuran en el mismo
archivo cuando la empresa los provea. Con `DRY_RUN=true` (el default) las
acciones de respuesta se simulan: nada bloquea ni deshabilita hasta cambiarlo.

## 2. Levantar

```bash
docker compose up -d --build
docker compose ps            # los seis servicios en "healthy"/"running"
curl http://localhost:8000/health
```

Panel: `http://<host>:8000` (usuario y contraseña de `.env`).
Webhook para Wazuh: `http://<host>:8001/webhook/wazuh`.

Si en vez de construir se entregó la imagen como archivo:
`docker load -i soc-l1-core-0.1.0.tar` y luego `docker compose up -d` (sin `--build`).

## 3. Conectar Wazuh

Nada llega solo: es el manager de Wazuh el que envía (push) cada alerta al
conector. Hasta que exista esa integración, el panel queda en cero aunque
los contenedores estén sanos.

Camino rápido, con confirmación antes de cada paso que toca el manager:

```bash
./scripts/setup-wazuh.sh
```

A mano: los dos archivos de `integrations/wazuh/` van a
`/var/ossec/integrations/` del manager, y un bloque `<integration>` en su
`ossec.conf` apunta a `http://<host>:8001/webhook/wazuh` con el mismo
`WAZUH_WEBHOOK_SECRET` en `<api_key>` (firma HMAC-SHA256 en
`X-Wazuh-Signature`, nivel mínimo 7). Pasos, bloque exacto y cómo verificar:
`integrations/wazuh/README.md`. Para que el conector reciba desde otro host,
`CONNECTOR_BIND` debe quedar en `0.0.0.0` (default).

## 4. Operación

```bash
docker compose logs -f agents          # pipeline (triage → enrichment → narrator → executor)
docker compose logs -f soar-api        # API / panel
docker compose restart agents          # reiniciar un servicio
```

Actualizar a una versión nueva:

```bash
git pull                                # o descomprimir la versión nueva encima
docker compose up -d --build            # reconstruye la imagen y reemplaza solo lo que cambió
```

Datos persistentes (volúmenes Docker): `rabbitmq_data`, `redis_data`
(incidentes y alertas, retención 30 días), `postgres_data` (auditoría).
Backup: `docker run --rm -v soc-l1-core_postgres_data:/data -v $PWD:/backup alpine tar czf /backup/postgres.tgz /data`
(igual para los otros dos).

## 5. Recomendaciones para producción

- Poner la API detrás de un reverse proxy con HTTPS (nginx, Caddy, Traefik) y
  setear `API_PUBLIC_URL=https://...` y `API_BIND=127.0.0.1`.
- Usar `AUTH_MODE=oidc` con el proveedor de identidad de la empresa en vez
  del operador compartido.
- Los esquemas de PostgreSQL (`migrations/`) se aplican solos la primera vez
  que se crea el volumen. Una migración futura va a requerir aplicarla a mano
  o un runner (pendiente).

## Desarrollo

Solo la infraestructura en Docker, con puertos en `localhost`, y los procesos
desde el venv:

```bash
docker compose -f docker-compose.dev.yml up -d
.venv/bin/uvicorn api.main:app --reload
```
