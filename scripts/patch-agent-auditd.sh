#!/bin/bash
# Run on edgex-host (192.168.68.129) as edgex user with sudo.
# Adds auditd + docker watch rules + updates ossec.conf to collect audit.log.
# Use when wazuh-agent is already installed (patch, not full reinstall).
#
# From Wazuh Manager:
#   scp wazuh/scripts/patch-agent-auditd.sh edgex@192.168.68.129:~
#   ssh edgex@192.168.68.129
#   sudo bash ~/patch-agent-auditd.sh

set -e

echo "[1/4] Installing auditd..."
apt-get install -y auditd

echo "[2/4] Writing auditd watch rules for docker binary and socket..."
cat > /etc/audit/rules.d/docker-watch.rules << 'AUDRULES'
-a always,exit -F path=/usr/bin/docker -F perm=x -F auid>=1000 -F auid!=4294967295 -k docker_exec
-w /var/run/docker.sock -p rwxa -k docker_sock
AUDRULES

augenrules --load
systemctl enable auditd
systemctl restart auditd

echo "[3/4] Adding audit.log collection to wazuh-agent ossec.conf..."
OSSEC_CONF="/var/ossec/etc/ossec.conf"

# Only add if not already present
if ! grep -q "audit.log" "${OSSEC_CONF}"; then
  # Remove only the LAST </ossec_config> to avoid breaking files with multiple blocks
  tac "${OSSEC_CONF}" | sed '0,|</ossec_config>|s||<!-- removed -->|' | tac | \
    sed 's|<!-- removed -->||' > /tmp/ossec_patched.conf
  cp /tmp/ossec_patched.conf "${OSSEC_CONF}"
  cat >> "${OSSEC_CONF}" << 'EOF'

  <!-- auditd: catches docker exec -u 0 without sudo (docker group abuse) -->
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>

</ossec_config>
EOF
else
  echo "  audit.log already configured, skipping."
fi

echo "[4/4] Restarting wazuh-agent..."
systemctl restart wazuh-agent
systemctl is-active wazuh-agent

echo ""
echo "Done. Test with: docker exec -u 0 -it edgex-core-data /bin/sh"
echo "Then check on Manager: sudo tail -f /var/ossec/logs/alerts/alerts.log | grep -E '100301|100303|docker'"
