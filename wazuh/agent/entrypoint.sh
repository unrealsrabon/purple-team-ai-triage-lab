#!/usr/bin/env bash
set -euo pipefail

MANAGER_HOST="${WAZUH_MANAGER:-wazuh.manager}"
AGENT_NAME="${WAZUH_AGENT_NAME:-linux-endpoint-01}"

# Ensure log files exist so Wazuh logcollector monitors them immediately
touch /var/log/auth.log /var/log/syslog /var/log/soc-sim.log
chmod 644 /var/log/auth.log /var/log/syslog /var/log/soc-sim.log

# Configure manager address in ossec.conf
sed -i "s|<address>.*</address>|<address>${MANAGER_HOST}</address>|g" /var/ossec/etc/ossec.conf

# Add dedicated localfile block for auth.log, syslog, and soc-sim.log if not already present
if ! grep -q "/var/log/soc-sim.log" /var/ossec/etc/ossec.conf; then
  sed -i 's|</ossec_config>|  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/soc-sim.log</location>\n  </localfile>\n  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/auth.log</location>\n  </localfile>\n</ossec_config>|' /var/ossec/etc/ossec.conf
fi

# Enroll agent with manager if not already registered
if [ ! -s /var/ossec/etc/client.keys ]; then
  echo "[*] Enrolling agent '${AGENT_NAME}' with manager '${MANAGER_HOST}'..."
  /var/ossec/bin/agent-auth -m "${MANAGER_HOST}" -A "${AGENT_NAME}"
fi

echo "[*] Starting Wazuh agent..."
/var/ossec/bin/wazuh-control start

# Keep container alive and tail agent log for visibility
echo "[*] Wazuh agent running."
exec tail -f /var/ossec/logs/ossec.log
