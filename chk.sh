#!/bin/bash
# Gate helper: health | issue | wazuh | wazuh-denied — prints one success token per check.
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
set -a; . "$D/.env"; set +a
PORT="${STEPCA_PORT:-18089}"
case "${1:-}" in
  health)
     s=$(curl -sk -m5 https://127.0.0.1:${PORT}/health 2>/dev/null)
     echo "$s" | grep -q '"ok"' && echo HEALTH_OK || echo "HEALTH_FAIL $s" ;;
  issue)
     # Issue a fresh short-lived (30m) workload cert and verify its chain to the root.
     out=$(podman exec iamlab-stepca sh -c '
       n=gate-$(date +%s).iam.lab
       step ca certificate "$n" /tmp/g.crt /tmp/g.key \
         --provisioner admin --provisioner-password-file /home/step/secrets/password \
         --ca-url https://127.0.0.1:9000 --root /home/step/certs/root_ca.crt \
         --not-after 30m --force >/dev/null 2>&1 \
       && step certificate verify /tmp/g.crt --roots /home/step/certs/root_ca.crt >/dev/null 2>&1 \
       && echo OK' 2>/dev/null)
     [ "$out" = OK ] && echo ISSUE_OK || echo ISSUE_FAIL ;;
  wazuh|wazuh-denied)
     # Confirms the rule fired on the Wazuh manager. Point these at your manager's alerts.json
     # over whatever transport reaches it, e.g.:
     #   export WAZUH_GREP='ssh wazuh-manager "grep -c \"step-ca workload PKI\" /var/ossec/logs/alerts/alerts.json"'
     #   export WAZUH_GREP_DENIED='ssh wazuh-manager "grep -c \"refused a signing request\" /var/ossec/logs/alerts/alerts.json"'
     case "$1" in wazuh) cmd="${WAZUH_GREP:-echo 0}";; *) cmd="${WAZUH_GREP_DENIED:-echo 0}";; esac
     a=$(eval "$cmd" 2>/dev/null)
     [ "${a:-0}" -ge 1 ] 2>/dev/null && echo WAZUH_OK || echo "WAZUH_NONE count=${a:-0}" ;;
  *) echo "usage: chk.sh health|issue|wazuh|wazuh-denied"; exit 2 ;;
esac
