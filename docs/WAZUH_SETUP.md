# Wazuh Setup

## Environment

| Role | IP | OS |
|------|----|----|
| Wazuh Manager (this machine) | 192.168.68.132 | Ubuntu 26.04 LTS |
| EdgeX Host / Wazuh Agent | 192.168.68.129 | — |

## Credentials

Stored in `.env` (git-ignored). Load with:

```bash
source .env
```

Dashboard: `https://192.168.68.132:443`
User: `admin`

## Installation

Installed with the official Wazuh installation assistant (single-node, all-in-one):

```bash
curl -sO https://packages.wazuh.com/4.12/wazuh-install.sh
sudo bash wazuh-install.sh -a
```

Installs:
- `wazuh-manager` — receives agent logs, runs detection rules
- `wazuh-indexer` — OpenSearch-based alert storage
- `wazuh-dashboard` — web UI on port 443

## Services

```bash
sudo systemctl status wazuh-manager
sudo systemctl status wazuh-indexer
sudo systemctl status wazuh-dashboard
```

## Custom Detection Rules

Rules live in `wazuh/rules/` and are deployed to `/var/ossec/etc/rules/`.

| File | Rule IDs | Detects |
|------|----------|---------|
| `ssh_bruteforce.xml` | 100100–100102 | Repeated SSH failures, brute force against admin |
| `ssh_compromise.xml` | 100200–100203 | Successful login after brute force, full attack chain alert |
| `docker_abuse.xml` | 100300–100302 | Docker command via sudo, docker exec/stop on edgex-* containers |

Rule 100203 in `ssh_compromise.xml` is the full attack chain correlation rule:

```text
IF admin SSH compromise (100201) fires
AND docker command appears in logs
THEN CRITICAL: SSH -> Docker -> ROOT path confirmed
```

### Deploy rules after changes

```bash
sudo bash wazuh/manager/deploy.sh
```

This copies rules, validates, and restarts the manager.

## Agent Setup (EdgeX Host)

Copy and run on the EdgeX host (192.168.68.129).
The SSH user is `edgex`. This account is already in the `docker` group (`sudo usermod -aG docker $USER` has been run), making it the attack target — SSH brute force against `edgex` directly leads to Docker control-plane access.

```bash
scp wazuh/agent/install-agent.sh edgex@192.168.68.129:~
ssh edgex@192.168.68.129
sudo bash ~/install-agent.sh
```

The script installs `wazuh-agent`, sets Manager IP to `192.168.68.132`, and configures log collection for:
- `/var/log/auth.log`
- `/var/log/syslog`
- Docker daemon journal
- FIM on `/etc/ssh`, `/etc/docker`, `/var/run/docker.sock`

### Verify agent registration on Manager

```bash
sudo /var/ossec/bin/agent_control -l
```

## Verified Status (2026-04-30)

Agent registration confirmed via `/var/ossec/etc/client.keys`:

```
001 edgex-host any <key>
```

Active connection confirmed via `/var/ossec/var/run/wazuh-remoted.state`:

```
tcp_sessions='1'
evt_count='3648'
recv_bytes='1416782'
```

The agent is actively forwarding events. SSH events originating from `192.168.68.129` are visible in `alerts.log`, confirming log collection is working end-to-end.

### Known non-critical issue

`wazuh-db` logs a repeated warning:

```
ERROR: There was an error assigning the groups to agent '001'
WARNING: The groups were empty right after the set for agent '001'
```

This is a cosmetic bug in Wazuh 4.x when no explicit group is assigned to an agent. Detection rules, log collection, and alerting are unaffected. No action required.

## Alert Logs

Wazuh alert JSON (used by LLM pipeline later):

```bash
sudo tail -f /var/ossec/logs/alerts/alerts.json
```

Or query via Wazuh Indexer API:

```bash
curl -k -u admin:${WAZUH_ADMIN_PASSWORD} \
  https://localhost:9200/wazuh-alerts-*/_search?pretty \
  -H 'Content-Type: application/json' \
  -d '{"query":{"match_all":{}},"size":5,"sort":[{"@timestamp":{"order":"desc"}}]}'
```
