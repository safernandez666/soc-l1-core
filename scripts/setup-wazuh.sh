#!/bin/sh
# Asistente interactivo para conectar un manager de Wazuh a este SOC L1 Core.
# Corré esto en el HOST donde corre (o va a correr) el docker compose de
# SOC L1 Core -- no en el manager de Wazuh. Sólo necesita acceso SSH al
# manager (una cuenta que pueda escribir en /var/ossec y reiniciar el
# servicio, típicamente root).
#
#   ./scripts/setup-wazuh.sh
#
# Hace, en este orden, con una confirmación antes de cada paso que toca el
# manager remoto o reinicia un servicio:
#   1. Asegura WAZUH_WEBHOOK_SECRET en .env (lo genera si falta).
#   2. Copia el conector (integrations/wazuh/custom-soc-l1-core*) al manager.
#   3. Agrega el bloque <integration> en ossec.conf (con backup; no duplica
#      si ya existe un bloque con el mismo <name>).
#   4. Valida con wazuh-analysisd -t y recién ahí reinicia el manager.
#   5. Instala los packs de reglas/decoders que elijas (integrations/wazuh/
#      install-ruleset.sh), con la misma validación antes de reiniciar.
#   6. Verifica que el webhook de este host responda.
#
# Todo paso es editable a mano después; este script no es la única forma de
# hacerlo (ver integrations/wazuh/README.md para el procedimiento manual).
set -eu

HERE="$(cd "$(dirname "$0")/.." && pwd)"
ENV_FILE="$HERE/.env"
WAZUH_DIR="$HERE/integrations/wazuh"

ask() {  # ask "pregunta" "default" -> imprime la respuesta (o el default)
  prompt="$1"
  default="${2:-}"
  if [ -n "$default" ]; then
    printf '%s [%s]: ' "$prompt" "$default" >&2
  else
    printf '%s: ' "$prompt" >&2
  fi
  read -r reply || reply=""
  if [ -z "$reply" ]; then
    printf '%s' "$default"
  else
    printf '%s' "$reply"
  fi
}

confirm() {  # confirm "pregunta" -> 0 si contestan s/S/y/Y, 1 si no
  printf '%s [s/N]: ' "$1" >&2
  read -r reply || reply=""
  case "$reply" in
    s|S|y|Y|si|Si|SI|yes|Yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

die() { echo "ERROR: $1" >&2; exit 1; }

command -v ssh >/dev/null 2>&1 || die "No encuentro ssh en PATH."
command -v scp >/dev/null 2>&1 || die "No encuentro scp en PATH."

echo "== Conectar Wazuh a SOC L1 Core =="
echo

# ---------------------------------------------------------------------------
# 1. .env y WAZUH_WEBHOOK_SECRET
# ---------------------------------------------------------------------------

if [ ! -f "$ENV_FILE" ]; then
  if [ -f "$HERE/.env.example" ]; then
    cp "$HERE/.env.example" "$ENV_FILE"
    echo "No existía .env: lo creé desde .env.example. Completá el resto (passwords,"
    echo "usuario del panel, etc.) antes de levantar docker compose -- este script"
    echo "sólo se ocupa de la parte de Wazuh."
    echo
  else
    die ".env.example no existe; corré esto desde la raíz del repo."
  fi
fi

get_env() {  # get_env NOMBRE -> valor actual en .env (vacío si no está o está comentado)
  grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -n1 | cut -d= -f2- || true
}

set_env() {  # set_env NOMBRE VALOR -> upsert en .env
  name="$1"; value="$2"
  if grep -qE "^$name=" "$ENV_FILE" 2>/dev/null; then
    tmp="$(mktemp)"
    awk -v n="$name" -v v="$value" -F= 'BEGIN{OFS="="} $1==n{$0=n"="v} {print}' "$ENV_FILE" > "$tmp"
    mv "$tmp" "$ENV_FILE"
  else
    printf '%s=%s\n' "$name" "$value" >> "$ENV_FILE"
  fi
}

WEBHOOK_SECRET="$(get_env WAZUH_WEBHOOK_SECRET)"
if [ -n "$WEBHOOK_SECRET" ]; then
  echo "WAZUH_WEBHOOK_SECRET ya está en .env; lo reuso (no lo imprimo acá)."
else
  if command -v openssl >/dev/null 2>&1; then
    WEBHOOK_SECRET="$(openssl rand -hex 32)"
  else
    WEBHOOK_SECRET="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  fi
  set_env WAZUH_WEBHOOK_SECRET "$WEBHOOK_SECRET"
  echo "Generé un WAZUH_WEBHOOK_SECRET nuevo y lo guardé en .env."
fi
echo

# ---------------------------------------------------------------------------
# 2. Datos del manager y de este host
# ---------------------------------------------------------------------------

CONNECTOR_PORT="$(get_env CONNECTOR_PORT)"
CONNECTOR_PORT="${CONNECTOR_PORT:-8001}"

SOC_HOST="$(ask 'IP u hostname de ESTE host, tal como el manager de Wazuh lo va a ver' "$(hostname -I 2>/dev/null | awk '{print $1}')")"
[ -n "$SOC_HOST" ] || die "Hace falta la IP/hostname de este host para armar el hook_url."

WEBHOOK_LEVEL="$(ask 'Nivel mínimo de regla Wazuh a reenviar (1-15; 7 es un buen punto de partida)' "7")"

MANAGER_HOST="$(ask 'IP u hostname del manager de Wazuh' '')"
[ -n "$MANAGER_HOST" ] || die "Hace falta el host del manager."
MANAGER_USER="$(ask 'Usuario SSH en el manager' 'root')"
MANAGER_PORT="$(ask 'Puerto SSH del manager' '22')"
SSH="ssh -p $MANAGER_PORT ${MANAGER_USER}@${MANAGER_HOST}"
SCP="scp -P $MANAGER_PORT"

echo
echo "Probando conexión SSH a ${MANAGER_USER}@${MANAGER_HOST}:${MANAGER_PORT}..."
if ! $SSH -o BatchMode=yes -o ConnectTimeout=8 'echo ok' >/dev/null 2>&1; then
  die "No pude conectar por SSH sin contraseña. Copiá tu clave pública (ssh-copy-id) o revisá host/usuario/puerto, y volvé a correr este script."
fi
echo "SSH OK."
echo

OSSEC_PATH="$($SSH 'echo ${OSSEC_PATH:-/var/ossec}' 2>/dev/null || echo /var/ossec)"
if ! $SSH "[ -d '$OSSEC_PATH/etc' ]" 2>/dev/null; then
  die "No encuentro un manager de Wazuh en $OSSEC_PATH en ese host."
fi
echo "Manager de Wazuh detectado en $OSSEC_PATH."
echo

# ---------------------------------------------------------------------------
# 3. Copiar el conector custom
# ---------------------------------------------------------------------------

HOOK_URL="http://${SOC_HOST}:${CONNECTOR_PORT}/webhook/wazuh"
echo "Se va a copiar integrations/wazuh/custom-soc-l1-core(.py) a"
echo "  $MANAGER_HOST:$OSSEC_PATH/integrations/"
echo "y a dejarlo con permisos root:wazuh 750."
if confirm "¿Copiar el conector al manager ahora?"; then
  $SCP "$WAZUH_DIR/custom-soc-l1-core" "$WAZUH_DIR/custom-soc-l1-core.py" \
    "${MANAGER_USER}@${MANAGER_HOST}:${OSSEC_PATH}/integrations/"
  $SSH "chown root:wazuh ${OSSEC_PATH}/integrations/custom-soc-l1-core* && chmod 750 ${OSSEC_PATH}/integrations/custom-soc-l1-core*"
  echo "Conector copiado."
else
  echo "Omitido -- copialo a mano después (ver integrations/wazuh/README.md)."
fi
echo

# ---------------------------------------------------------------------------
# 4. Bloque <integration> en ossec.conf
# ---------------------------------------------------------------------------

OSSEC_CONF="${OSSEC_PATH}/etc/ossec.conf"
if $SSH "grep -q '<name>custom-soc-l1-core</name>' '$OSSEC_CONF'" 2>/dev/null; then
  echo "ossec.conf ya tiene un bloque <integration> custom-soc-l1-core -- no toco nada."
  echo "Si cambiaste el secreto o la URL, editalo a mano (o borrá el bloque y volvé a correr esto)."
else
  echo "Bloque a insertar en $OSSEC_CONF (dentro de <ossec_config>):"
  cat <<EOF

  <integration>
    <name>custom-soc-l1-core</name>
    <hook_url>${HOOK_URL}</hook_url>
    <api_key>${WEBHOOK_SECRET}</api_key>
    <alert_format>json</alert_format>
    <level>${WEBHOOK_LEVEL}</level>
  </integration>

EOF
  if confirm "¿Agregar este bloque en el manager y reiniciar wazuh-manager si valida?"; then
    $SSH "command -v python3 >/dev/null 2>&1" || die "No encuentro python3 en el manager (hace falta para editar ossec.conf de forma segura)."
    STAMP="$(date +%Y%m%d%H%M%S)"
    $SSH "cp '$OSSEC_CONF' '$OSSEC_CONF.bak-$STAMP'"
    echo "Backup: $OSSEC_CONF.bak-$STAMP"
    $SSH "python3 - '$OSSEC_CONF' <<'PY'
import sys
path = sys.argv[1]
block = '''  <integration>
    <name>custom-soc-l1-core</name>
    <hook_url>${HOOK_URL}</hook_url>
    <api_key>${WEBHOOK_SECRET}</api_key>
    <alert_format>json</alert_format>
    <level>${WEBHOOK_LEVEL}</level>
  </integration>
'''
with open(path) as f:
    content = f.read()
marker = '</ossec_config>'
idx = content.rfind(marker)
if idx == -1:
    raise SystemExit('No encontré </ossec_config> en ' + path)
content = content[:idx] + block + content[idx:]
with open(path, 'w') as f:
    f.write(content)
PY"
    echo "Bloque insertado. Validando el ruleset..."
    if $SSH "'$OSSEC_PATH/bin/wazuh-analysisd' -t"; then
      echo "Validación OK. Reiniciando wazuh-manager..."
      $SSH "command -v systemctl >/dev/null 2>&1 && systemctl restart wazuh-manager || '$OSSEC_PATH/bin/wazuh-control' restart"
      echo "Manager reiniciado."
    else
      echo "La validación FALLÓ -- restauro el backup y no reinicio nada." >&2
      $SSH "cp '$OSSEC_CONF.bak-$STAMP' '$OSSEC_CONF'"
      die "ossec.conf no validaba; se restauró el backup. Revisá el error de arriba."
    fi
  else
    echo "Omitido -- agregalo a mano (ver el bloque impreso arriba, o integrations/wazuh/README.md)."
  fi
fi
echo

# ---------------------------------------------------------------------------
# 5. Packs de reglas/decoders
# ---------------------------------------------------------------------------

PACKS="$(find "$WAZUH_DIR/rules" -maxdepth 1 -name '*-rules.xml' -print | sed 's/.*\///; s/-rules\.xml$//' | tr '\n' ' ')"
echo "Packs de reglas disponibles: $PACKS"
CHOSEN="$(ask 'Cuáles instalar (separados por espacio, vacío = todos, "-" = ninguno)' 'todos')"

if [ "$CHOSEN" = "-" ]; then
  echo "Omitiendo instalación de reglas."
else
  INSTALL_ALL=0
  [ "$CHOSEN" = "todos" ] && { CHOSEN=""; INSTALL_ALL=1; }
  echo
  echo "Se va a copiar integrations/wazuh/ completo a un directorio temporal del"
  echo "manager y correr ./install-ruleset.sh ${CHOSEN:-"(todos los packs)"} ahí,"
  echo "que valida con wazuh-analysisd -t antes de reiniciar el manager."
  if confirm "¿Instalar esos packs ahora?"; then
    REMOTE_TMP="$($SSH 'mktemp -d /tmp/soc-l1-wazuh.XXXXXX')"
    $SCP -r "$WAZUH_DIR/rules" "$WAZUH_DIR/decoders" "$WAZUH_DIR/install-ruleset.sh" \
      "${MANAGER_USER}@${MANAGER_HOST}:${REMOTE_TMP}/"
    $SSH "chmod +x '${REMOTE_TMP}/install-ruleset.sh' && cd '${REMOTE_TMP}' && OSSEC_PATH='$OSSEC_PATH' ./install-ruleset.sh $CHOSEN"
    $SSH "rm -rf '${REMOTE_TMP}'"
    echo "Packs instalados."

    case " $CHOSEN " in
      *" linux "*) NEEDS_LINUX_GROUP=1 ;;
      *) NEEDS_LINUX_GROUP=0 ;;
    esac
    [ "$INSTALL_ALL" = "1" ] && NEEDS_LINUX_GROUP=1
    if [ "$NEEDS_LINUX_GROUP" = "1" ]; then
        if confirm "El pack 'linux' necesita el grupo de agentes linux_server (FIM). ¿Instalarlo también?"; then
          $SSH "mkdir -p ${OSSEC_PATH}/etc/shared/linux_server"
          $SCP "$WAZUH_DIR/agent-groups/linux_server/agent.conf" \
            "${MANAGER_USER}@${MANAGER_HOST}:${OSSEC_PATH}/etc/shared/linux_server/agent.conf"
          $SSH "chown root:wazuh ${OSSEC_PATH}/etc/shared/linux_server/agent.conf && command -v systemctl >/dev/null 2>&1 && systemctl restart wazuh-manager || '${OSSEC_PATH}/bin/wazuh-control' restart"
          echo "Grupo linux_server instalado. En cada servidor Linux, al instalar el agente:"
          echo "  WAZUH_AGENT_GROUP='linux_server' bash agent-installer.sh ..."
        fi
    fi
  else
    echo "Omitido -- podés correrlo después a mano: integrations/wazuh/install-ruleset.sh"
  fi
fi
echo

# ---------------------------------------------------------------------------
# 6. Verificación local
# ---------------------------------------------------------------------------

echo "== Resumen =="
echo "hook_url:  $HOOK_URL"
echo "nivel:     $WEBHOOK_LEVEL"
echo "secreto:   guardado en .env (WAZUH_WEBHOOK_SECRET)"
echo
if command -v curl >/dev/null 2>&1; then
  if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${CONNECTOR_PORT}/health" 2>/dev/null | grep -q '^200$'; then
    echo "El conector ya responde en este host (puerto $CONNECTOR_PORT)."
  else
    echo "El conector todavía no responde en el puerto $CONNECTOR_PORT -- si no levantaste"
    echo "docker compose todavía, hacelo ahora: docker compose up -d --build"
  fi
fi
echo
echo "Para confirmar que las alertas llegan:"
echo "  en el manager:  tail -f $OSSEC_PATH/logs/integrations.log"
echo "  acá:            docker compose logs -f wazuh-connector"
echo "  acá:            docker compose logs -f agents"
