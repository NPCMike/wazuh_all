#!/bin/bash
# Sync custom rules and manager config from the project directory to /var/ossec/
# Run on the Wazuh Manager machine (192.168.68.132) with sudo.
#
# Usage: sudo bash wazuh/manager/deploy.sh

set -e

RULES_SRC="$(dirname "$0")/../rules"
RULES_DST="/var/ossec/etc/rules"

echo "[1/3] Copying custom rules to ${RULES_DST}..."
cp "${RULES_SRC}"/*.xml "${RULES_DST}/"
echo "  Copied: $(ls "${RULES_SRC}"/*.xml | xargs -n1 basename | tr '\n' ' ')"

echo "[2/3] Validating rules..."
if /var/ossec/bin/wazuh-analysisd -t 2>&1 | grep -E "ERROR|CRITICAL"; then
    echo "FAIL: Rule validation failed. Fix errors above before restarting."
    exit 1
fi
echo "  Validation passed."

echo "[3/3] Restarting wazuh-manager..."
systemctl restart wazuh-manager
systemctl is-active wazuh-manager

echo "Done. Rules deployed and manager restarted."
