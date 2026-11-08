#!/bin/sh
# Instala en ESTE manager de Wazuh los packs de reglas y decoders de
# integrations/wazuh/ (todos, o solo los nombrados), valida el ruleset con
# wazuh-analysisd -t y, si pasa, reinicia el manager. Idempotente: volver a
# correrlo reemplaza los archivos por los del repo.
#
#   ./install-ruleset.sh                 # todos los packs
#   ./install-ruleset.sh fortigate-vpn ad-password lxc-rootcheck-noise
#   DRY=1 ./install-ruleset.sh           # muestra qué haría, no toca nada
#
# Correr como root en el manager, desde el clon del repo.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
OSSEC="${OSSEC_PATH:-/var/ossec}"
RULES_DST="$OSSEC/etc/rules"
DECODERS_DST="$OSSEC/etc/decoders"
DRY="${DRY:-0}"

if [ ! -d "$OSSEC/etc" ]; then
  echo "No encuentro un manager de Wazuh en $OSSEC (usar OSSEC_PATH=...)" >&2
  exit 1
fi

if [ "$#" -gt 0 ]; then
  PACKS="$*"
else
  PACKS="$(ls "$HERE/rules" | sed 's/-rules\.xml$//' | tr '\n' ' ')"
fi

copy() {  # copy <src> <dst>
  if [ "$DRY" = "1" ]; then echo "  (dry) $1 -> $2"; return; fi
  cp "$1" "$2"
  chown root:wazuh "$2"
  chmod 0660 "$2"
  echo "  $(basename "$2")"
}

echo "Packs: $PACKS"
for pack in $PACKS; do
  rules="$HERE/rules/$pack-rules.xml"
  decoder="$HERE/decoders/$pack-decoder.xml"
  if [ ! -f "$rules" ]; then
    echo "No existe el pack '$pack' ($rules)" >&2
    exit 1
  fi
  copy "$rules" "$RULES_DST/$pack-rules.xml"
  [ -f "$decoder" ] && copy "$decoder" "$DECODERS_DST/$pack-decoder.xml"
done

[ "$DRY" = "1" ] && exit 0

echo "Validando el ruleset..."
if ! "$OSSEC/bin/wazuh-analysisd" -t; then
  echo "El ruleset no valida: revisá el error de arriba. El manager NO se reinició." >&2
  exit 1
fi

echo "Reiniciando el manager..."
if command -v systemctl >/dev/null 2>&1; then
  systemctl restart wazuh-manager
else
  "$OSSEC/bin/wazuh-control" restart
fi
echo "Listo. Reglas en $RULES_DST, decoders en $DECODERS_DST."
