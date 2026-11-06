#!/bin/sh
# Punto de entrada de la imagen soc-l1-core: el primer argumento elige qué
# proceso de la plataforma correr. Cualquier otra cosa se ejecuta tal cual
# (útil para `docker compose run --rm soar-api pytest` o un shell).
set -e

case "${1:-api}" in
  api)
    exec uvicorn api.main:app --host 0.0.0.0 --port 8000
    ;;
  wazuh-connector)
    exec uvicorn plugins.wazuh.connector:app --host 0.0.0.0 --port 8001
    ;;
  agents)
    exec python -m agents.runner
    ;;
  *)
    exec "$@"
    ;;
esac
