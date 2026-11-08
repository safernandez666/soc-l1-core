# Custom Wazuh integration: forward the alert's RAW bytes to soc-l1-core's
# Wazuh connector webhook, HMAC-SHA256-signed exactly as
# plugins/wazuh/connector.py verifies it (hex digest of the raw body,
# header X-Wazuh-Signature). The shared secret travels in the standard
# <api_key> integration field.
import hashlib
import hmac
import os
import sys

try:
    import requests
except Exception:
    print("No module 'requests' found. Install: pip install requests")
    sys.exit(1)

ALERT_INDEX = 1
APIKEY_INDEX = 2
HOOK_INDEX = 3

pwd = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
LOG_FILE = f'{pwd}/logs/integrations.log'


def debug(msg):
    with open(LOG_FILE, 'a') as f:
        f.write(f'{msg}\n')


def main(args):
    if len(args) < 4:
        debug('# ERROR: custom-soc-l1-core wrong arguments')
        sys.exit(2)

    alert_file = args[ALERT_INDEX]
    secret = args[APIKEY_INDEX]
    hook_url = args[HOOK_INDEX]

    try:
        with open(alert_file, 'rb') as f:
            body = f.read()
    except Exception as e:
        debug(f'# ERROR: custom-soc-l1-core could not read alert file: {e}')
        sys.exit(6)

    signature = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    headers = {
        'Content-Type': 'application/json',
        'X-Wazuh-Signature': signature,
    }

    try:
        resp = requests.post(hook_url, data=body, headers=headers, timeout=10)
        debug(f'custom-soc-l1-core: posted alert -> {resp.status_code} {resp.text[:200]}')
    except Exception as e:
        debug(f'# ERROR: custom-soc-l1-core request failed: {e}')
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv)
