#!/bin/bash
# Install and configure Wazuh Agent on the EdgeX host (192.168.68.129)
# Run on the EdgeX host as the `edgex` user (has sudo, already in docker group).
# The edgex user is the attack target: SSH brute force -> docker group -> ROOT-equivalent path.
#
# From the Wazuh Manager:
#   scp wazuh/agent/install-agent.sh edgex@192.168.68.129:~
#   ssh edgex@192.168.68.129
#   sudo bash ~/install-agent.sh

set -e

WAZUH_MANAGER_IP="192.168.68.132"
WAZUH_AGENT_NAME="edgex-host"

echo "[1/6] Adding Wazuh repository..."
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring \
    --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && \
    chmod 644 /usr/share/keyrings/wazuh.gpg

echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list

apt-get update -q

echo "[2/6] Installing wazuh-agent and auditd..."
WAZUH_MANAGER="${WAZUH_MANAGER_IP}" \
WAZUH_AGENT_NAME="${WAZUH_AGENT_NAME}" \
apt-get install -y wazuh-agent auditd

echo "[3/6] Installing auditd rules for docker binary monitoring..."
# Watch /usr/bin/docker executions (catches docker exec -u 0 without sudo)
cat > /etc/audit/rules.d/docker-watch.rules << 'AUDRULES'
-a always,exit -F path=/usr/bin/docker -F perm=x -F auid>=1000 -F auid!=4294967295 -k docker_exec
-w /var/run/docker.sock -p rwxa -k docker_sock
AUDRULES

augenrules --load
systemctl enable auditd
systemctl restart auditd

echo "[4/6] Injecting log collection config into ossec.conf..."
OSSEC_CONF="/var/ossec/etc/ossec.conf"

# Remove closing tag, append our config, then re-add closing tag
sed -i 's|</ossec_config>||' "${OSSEC_CONF}"

cat >> "${OSSEC_CONF}" << 'EOF'

  <!-- EdgeX host log sources -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/auth.log</location>
  </localfile>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/syslog</location>
  </localfile>

  <!-- auditd logs: catches docker exec -u 0 without sudo -->
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>

  <!-- File Integrity Monitoring -->
  <syscheck>
    <directories check_all="yes" report_changes="yes" realtime="yes">/etc/ssh</directories>
    <directories check_all="yes" report_changes="yes" realtime="yes">/etc/docker</directories>
  </syscheck>

</ossec_config>
EOF

echo "[5/6] Enabling and starting wazuh-agent..."
systemctl daemon-reload
systemctl enable wazuh-agent
systemctl start wazuh-agent

echo "[6/6] Done. Verify agent status:"
systemctl is-active wazuh-agent
echo ""
echo "Check registration on Manager (192.168.68.132):"
echo "  sudo /var/ossec/bin/agent_control -l"
