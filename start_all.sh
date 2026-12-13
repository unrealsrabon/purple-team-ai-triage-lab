#!/usr/bin/env bash
set -euo pipefail

echo "[1/5] Setting vm.max_map_count=262144 for Wazuh Indexer..."
sudo sysctl -w vm.max_map_count=262144

echo "[2/5] Starting Wazuh single-node stack + isolated Linux agent..."
docker compose -f /workspaces/workspace/wazuh/wazuh-docker/single-node/docker-compose.yml up -d
docker start linux-endpoint-01 >/dev/null 2>&1 || docker compose -f /workspaces/workspace/wazuh/agent/docker-compose.yml up -d

echo "[3/5] Starting local Ollama server (127.0.0.1:11434)..."
if ! pgrep -x ollama >/dev/null 2>&1; then
  nohup ollama serve >/tmp/ollama.log 2>&1 &
  sleep 2
fi

echo "[4/5] Starting live Wazuh-to-AI auto-triage listener..."
if ! pgrep -f "agent/listener.py" >/dev/null 2>&1; then
  nohup /workspaces/workspace/agent/.venv/bin/python -u /workspaces/workspace/agent/listener.py >/tmp/soc_listener.log 2>&1 &
fi

echo "[5/5] Starting Wazuh + AI SOC Copilot proxy on port 8443..."
if ! pgrep -f "agent.copilot_widget:app" >/dev/null 2>&1; then
  nohup /workspaces/workspace/agent/.venv/bin/uvicorn agent.copilot_widget:app --host 0.0.0.0 --port 8443 >/tmp/soc_copilot.log 2>&1 &
fi

echo ""
echo "[+] All services started!"
echo "    - Pure Wazuh Dashboard (port 443, HTTPS)"
echo "    - Wazuh + AI SOC Copilot (port 8443, HTTP)"
echo "    - Logs: /tmp/ollama.log, /tmp/soc_listener.log, /tmp/soc_copilot.log"
