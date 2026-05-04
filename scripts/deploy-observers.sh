#!/bin/bash
# Deploy Node Exporter and cAdvisor on edgex-host (192.168.68.129).
# Run from Wazuh manager after SSH key is set up.
# Usage: bash scripts/deploy-observers.sh

set -e

EDGEX_HOST="${EDGEX_HOST_IP:-192.168.68.129}"
EDGEX_USER="${EDGEX_SSH_USER:-edgex}"
EDGEX_KEY="${EDGEX_SSH_KEY:-$HOME/.ssh/edgex_pipeline_rsa}"

SSH_OPTS="-i ${EDGEX_KEY} -o StrictHostKeyChecking=no -o BatchMode=yes"

echo "[edgex-observers] deploying to ${EDGEX_USER}@${EDGEX_HOST}"

ssh ${SSH_OPTS} "${EDGEX_USER}@${EDGEX_HOST}" bash << 'REMOTE'
set -e

# Node Exporter — host metrics on :9100
if ! docker ps --format '{{.Names}}' | grep -q "^node-exporter$"; then
  echo "  starting node-exporter"
  docker run -d \
    --name node-exporter \
    --restart unless-stopped \
    --net="host" \
    --pid="host" \
    -v "/:/host:ro,rslave" \
    prom/node-exporter:latest \
    --path.rootfs=/host
else
  echo "  node-exporter already running"
fi

# cAdvisor — container metrics on :8080
if ! docker ps --format '{{.Names}}' | grep -q "^cadvisor$"; then
  echo "  starting cadvisor"
  docker run -d \
    --name cadvisor \
    --restart unless-stopped \
    --privileged \
    -p 8080:8080 \
    -v /:/rootfs:ro \
    -v /var/run:/var/run:ro \
    -v /sys:/sys:ro \
    -v /var/lib/docker/:/var/lib/docker:ro \
    -v /dev/disk/:/dev/disk:ro \
    gcr.io/cadvisor/cadvisor:latest
else
  echo "  cadvisor already running"
fi

echo "  waiting for services..."
sleep 3

echo "  node-exporter: $(curl -s -o /dev/null -w '%{http_code}' http://localhost:9100/metrics)"
echo "  cadvisor:      $(curl -s -o /dev/null -w '%{http_code}' http://localhost:8080/metrics)"
REMOTE

echo "[edgex-observers] done — Prometheus can now scrape ${EDGEX_HOST}:9100 and ${EDGEX_HOST}:8080"
