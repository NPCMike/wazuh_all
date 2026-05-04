#!/bin/bash
# Generate an SSH key for the pipeline and copy it to edgex-host.
# Run once from the Wazuh manager. Requires the edgex password interactively.
# Usage: bash scripts/setup-pipeline-ssh.sh

set -e

EDGEX_HOST="${EDGEX_HOST_IP:-192.168.68.129}"
EDGEX_USER="${EDGEX_SSH_USER:-edgex}"
KEY_PATH="${EDGEX_SSH_KEY:-$HOME/.ssh/edgex_pipeline_rsa}"

if [ ! -f "${KEY_PATH}" ]; then
  echo "[setup-ssh] generating key at ${KEY_PATH}"
  ssh-keygen -t rsa -b 4096 -f "${KEY_PATH}" -N "" -C "edgex-pipeline@wazuh-manager"
else
  echo "[setup-ssh] key already exists at ${KEY_PATH}"
fi

echo "[setup-ssh] copying public key to ${EDGEX_USER}@${EDGEX_HOST}"
echo "[setup-ssh] you will be prompted for the edgex password once"
ssh-copy-id -i "${KEY_PATH}.pub" "${EDGEX_USER}@${EDGEX_HOST}"

echo "[setup-ssh] verifying key-based auth"
ssh -i "${KEY_PATH}" -o BatchMode=yes -o StrictHostKeyChecking=no \
  "${EDGEX_USER}@${EDGEX_HOST}" "echo ssh_ok"

echo "[setup-ssh] done — add to .env:"
echo "  EDGEX_SSH_KEY=${KEY_PATH}"
echo "  EDGEX_SSH_USER=${EDGEX_USER}"
