# SOC L1 Core -- una sola imagen para los tres procesos de la plataforma.
#
#   docker run soc-l1-core api               # uvicorn api.main:app        (puerto 8000)
#   docker run soc-l1-core agents            # python -m agents.runner     (sin puerto)
#   docker run soc-l1-core wazuh-connector   # uvicorn plugins.wazuh.connector:app (8001)
#
# Ver docker/entrypoint.sh. Todo el código vive en /app para que las rutas
# que el código resuelve relativas al checkout (api/main.py -> ../plugins y
# ./static, api/mitre.py -> ../data, agents/runner.py -> Path("plugins")
# desde el cwd) sigan funcionando sin cambios.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# 1) Dependencias solas, leídas de pyproject.toml, en una capa propia: un
#    cambio de código no vuelve a bajar nada de PyPI.
COPY pyproject.toml ./
RUN python - <<'PY' > /tmp/requirements.txt && pip install -r /tmp/requirements.txt && rm /tmp/requirements.txt
import tomllib
print("\n".join(tomllib.load(open("pyproject.toml", "rb"))["project"]["dependencies"]))
PY

# 2) Código. api/ no es un paquete setuptools (se sirve desde el cwd), por
#    eso se copia aparte; data/ trae la matriz MITRE que api/mitre.py lee.
COPY core ./core
COPY plugins ./plugins
COPY agents ./agents
COPY api ./api
COPY data ./data
RUN pip install --no-deps . && rm -rf build *.egg-info

COPY docker/entrypoint.sh /usr/local/bin/soc-l1-entrypoint
RUN chmod +x /usr/local/bin/soc-l1-entrypoint \
    && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin soc \
    && chown -R soc:soc /app

USER soc

EXPOSE 8000 8001

ENTRYPOINT ["soc-l1-entrypoint"]
CMD ["api"]
