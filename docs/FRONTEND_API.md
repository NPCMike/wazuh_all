# Frontend API Reference

All data sources for the EdgeX Security Research frontend UI.

---

## Verification Status (2026-04-30)

Live test results. All tests run from Wazuh manager (192.168.68.132).

| # | Service | URL | Status | Notes |
|---|---------|-----|--------|-------|
| 1 | Prometheus | `http://192.168.68.132:9090` | ✅ | All 3 scrape targets `health: up` |
| 2 | Grafana | `http://192.168.68.132:3000` | ✅ | v13.0.1, database ok |
| 3 | Wazuh Indexer | `https://192.168.68.132:9200` | ✅ | 5,712 alerts indexed, latest 2026-04-30 |
| 4 | Wazuh REST API | `https://192.168.68.132:55000` | ❌ | Separate credentials not yet in `.env` — see §4 |
| 5 | EdgeX Core Data | `http://localhost:59880` (tunnel) | ✅ | SSH tunnel verified, ping responded |
| 6 | cAdvisor | `http://192.168.68.129:8080` | ✅ | 20 EdgeX containers visible |
| 7 | node_exporter (EdgeX host) | `http://192.168.68.129:9100` | ✅ | Scraped by Prometheus every 15s |
| 8 | node_exporter (Wazuh manager) | `http://192.168.68.132:9100` | ✅ | Scraped by Prometheus every 15s |

### Prometheus scrape targets (verified)

```
job: edgex-host-node     → 192.168.68.129:9100  health: up  (host metrics)
job: edgex-containers    → 192.168.68.129:8080  health: up  (container metrics)
job: wazuh-manager-node  → 192.168.68.132:9100  health: up  (observer host metrics)
```

---

## Network Map

```
192.168.68.129  EdgeX Host   — EdgeX API, node_exporter :9100, cAdvisor :8080
192.168.68.132  Wazuh Manager — Prometheus :9090, Grafana :3000,
                                Wazuh Dashboard :443, Wazuh API :55000,
                                Wazuh Indexer :9200, node_exporter :9100
```

---

## 1. Prometheus — Performance Metrics

**Base URL:** `http://192.168.68.132:9090`  
No authentication required.

### Instant query
```
GET /api/v1/query?query=<PromQL>&time=<unix_timestamp>
```

### Range query (for time-series charts)
```
GET /api/v1/query_range?query=<PromQL>&start=<unix>&end=<unix>&step=<seconds>
```

### Key PromQL expressions for EdgeX efficiency analysis

| Metric | PromQL |
|--------|--------|
| Container CPU usage rate (per container) | `rate(container_cpu_usage_seconds_total{name=~"edgex-.*"}[2m])` |
| Container memory (bytes) | `container_memory_usage_bytes{name=~"edgex-.*"}` |
| Network receive rate (bytes/s) | `rate(container_network_receive_bytes_total{name=~"edgex-.*"}[2m])` |
| Network transmit rate (bytes/s) | `rate(container_network_transmit_bytes_total{name=~"edgex-.*"}[2m])` |
| Container alive check | `container_last_seen{name=~"edgex-.*"} > time() - 60` |
| Container restart time | `container_start_time_seconds{name=~"edgex-.*"}` |
| Host CPU usage (EdgeX host) | `1 - avg by(host)(rate(node_cpu_seconds_total{mode="idle",job="edgex-host-node"}[2m]))` |
| Host memory used | `node_memory_MemTotal_bytes{job="edgex-host-node"} - node_memory_MemAvailable_bytes{job="edgex-host-node"}` |
| Host memory total | `node_memory_MemTotal_bytes{job="edgex-host-node"}` |
| Wazuh Manager CPU | `1 - avg by(host)(rate(node_cpu_seconds_total{mode="idle",job="wazuh-manager-node"}[2m]))` |
| Wazuh Manager memory used | `node_memory_MemTotal_bytes{job="wazuh-manager-node"} - node_memory_MemAvailable_bytes{job="wazuh-manager-node"}` |

### Response format
```json
{
  "status": "success",
  "data": {
    "resultType": "vector",
    "result": [
      {
        "metric": { "name": "edgex-core-data", "job": "edgex-containers" },
        "value": [1746000000, "27254784"]
      }
    ]
  }
}
```

For `query_range`, `"value"` becomes `"values": [[timestamp, "val"], ...]`.

### List all available metrics
```
GET /api/v1/label/__name__/values
```

### List active scrape targets and health
```
GET /api/v1/targets
```

---

## 2. Grafana — Dashboard Embed and REST API

**Base URL:** `http://192.168.68.132:3000`  
Credentials: `admin` / `edgex-lab`

### Embed a dashboard panel (iframe)
```
http://192.168.68.132:3000/d/<dashboard-uid>/edgex-security-monitoring
  ?orgId=1&from=now-1h&to=now&kiosk&theme=dark
```

To embed a single panel, append `&viewPanel=<panel_id>`.

### REST API — get dashboard JSON
```
GET /api/dashboards/home
Authorization: Basic YWRtaW46ZWRnZXgtbGFi
```

### REST API — search dashboards
```
GET /api/search?query=edgex
Authorization: Basic YWRtaW46ZWRnZXgtbGFi
```

### REST API — annotations (attack run markers)
```
GET /api/annotations?from=<epoch_ms>&to=<epoch_ms>
Authorization: Basic YWRtaW46ZWRnZXgtbGFi
```

### Create annotation (mark experiment run start/end)
```
POST /api/annotations
Content-Type: application/json
Authorization: Basic YWRtaW46ZWRnZXgtbGFi

{
  "time": 1746000000000,
  "timeEnd": 1746003600000,
  "tags": ["attack", "RUN-001"],
  "text": "SSH brute force + docker exec scenario"
}
```

---

## 3. Wazuh Indexer (OpenSearch) — Security Alerts

**Base URL:** `https://192.168.68.132:9200`  
Credentials: `admin` / `<WAZUH_ADMIN_PASSWORD from .env>`  
TLS: self-signed, use `verify=false` / `-k`.

### Latest alerts (newest first)
```
GET /wazuh-alerts-*/_search
Content-Type: application/json
Authorization: Basic <base64(admin:password)>

{
  "query": { "match_all": {} },
  "size": 20,
  "sort": [{ "@timestamp": { "order": "desc" } }]
}
```

### Filter by time range
```json
{
  "query": {
    "range": {
      "@timestamp": {
        "gte": "2026-04-30T16:00:00Z",
        "lte": "2026-04-30T17:00:00Z"
      }
    }
  },
  "sort": [{ "@timestamp": { "order": "asc" } }],
  "size": 200
}
```

### Filter by rule level (≥ HIGH = level 10)
```json
{
  "query": {
    "range": { "rule.level": { "gte": 10 } }
  },
  "sort": [{ "@timestamp": { "order": "desc" } }],
  "size": 50
}
```

### Filter by agent (EdgeX host only)
```json
{
  "query": {
    "term": { "agent.name": "edgex-host" }
  }
}
```

### Key alert fields

| Field | Type | Example |
|-------|------|---------|
| `@timestamp` | ISO 8601 | `"2026-04-30T16:52:34.500+0000"` |
| `rule.id` | string | `"100102"` |
| `rule.level` | int | `12` |
| `rule.description` | string | `"SSH brute force against edgex..."` |
| `rule.groups` | string[] | `["ssh_bruteforce","high_risk"]` |
| `rule.mitre.id` | string[] | `["T1110.001"]` |
| `agent.name` | string | `"edgex-host"` |
| `agent.ip` | string | `"192.168.68.129"` |
| `data.srcip` | string | `"192.168.68.130"` |
| `full_log` | string | raw syslog line |

---

## 4. Wazuh REST API — Agent and Rule Management

**Base URL:** `https://192.168.68.132:55000`  
Auth: JWT. Get a token first, then use as Bearer.

> **Note — separate credentials from Indexer:**  
> The Wazuh API (:55000) uses its own user database, independent from the Indexer `admin` account.  
> The default API user is `wazuh-wui`. Get its password by running on the Wazuh manager:
> ```bash
> sudo tar -xOf /home/wazuh/wazuh-install-files.tar wazuh-passwords.txt | grep -A1 "wazuh-wui"
> ```
> Store the result in `.env` as `WAZUH_API_USER=wazuh-wui` and `WAZUH_API_PASSWORD=<value>`.

### Get JWT token
```
GET /security/user/authenticate
Authorization: Basic <base64(wazuh-wui:password)>
```
Response: `{ "data": { "token": "<JWT>" } }`

### List agents
```
GET /agents
Authorization: Bearer <JWT>
```

### Get agent status (is edgex-host connected?)
```
GET /agents?name=edgex-host
Authorization: Bearer <JWT>
```

### Get alert summary counts
```
GET /overview/agents
Authorization: Bearer <JWT>
```

---

## 5. EdgeX API — OT Sensor and Device Data

EdgeX core services are bound to `127.0.0.1` on the EdgeX host and are **not directly reachable from the Wazuh manager**. Access options:

**Option A — SSH tunnel (lab only)**

SSH key exists at `~/.ssh/edgex_pipeline_rsa` and port 22 is reachable. Verified 2026-04-30.

```bash
ssh -i ~/.ssh/edgex_pipeline_rsa \
    -L 59880:127.0.0.1:59880 \
    -L 59881:127.0.0.1:59881 \
    -L 59882:127.0.0.1:59882 \
    -N edgex@192.168.68.129
```
Then query as `http://localhost:5988x/...` from the machine running the tunnel.

**Option B — Nginx gateway on EdgeX host** (already exposed at `:8443`)  
Requires a JWT from the EdgeX proxy-auth service.

### Core Data — read sensor events
```
GET http://localhost:59880/api/v3/event/all?limit=20&offset=0
```

### Core Metadata — list device profiles
```
GET http://localhost:59881/api/v3/deviceprofile/all?limit=20
```

### Core Metadata — list devices
```
GET http://localhost:59881/api/v3/device/all?limit=20
```

### Core Command — list device commands
```
GET http://localhost:59882/api/v3/device/all?limit=20
```

### Common response envelope
```json
{
  "apiVersion": "v3",
  "statusCode": 200,
  "totalCount": 42,
  "events": [ ... ]
}
```

---

## 6. LLM Pipeline — Incident Reports

Reports are written to `/home/wazuh/wazuh/llm-pipeline/output/` as local files.  
To serve them to the frontend, either:
- Expose the directory via a static file server (e.g. `python3 -m http.server 8888 --directory output/`)
- Or read them in the pipeline backend and expose via a thin REST endpoint

### Output file naming
```
output/<run_id>_report.md    — Markdown incident report (LLM or structured)
output/<run_id>_chain.json   — Attack chain with all steps as structured JSON
```

### chain JSON schema (key fields)
```json
{
  "run_id": "RUN-001",
  "start_time": "2026-04-30T16:50:33+00:00",
  "end_time":   "2026-04-30T16:54:36+00:00",
  "attacker_ip":  "192.168.68.130",
  "target_user":  "edgex",
  "target_host":  "edgex-host",
  "max_severity": 15,
  "detection_gaps": ["Rule 100201 did not fire — parallel brute-force race condition"],
  "steps": [
    {
      "step": 1,
      "label": "SSH brute force",
      "mitre_ids": ["T1110.001"],
      "event": {
        "event_id": "...",
        "timestamp": "2026-04-30T16:52:34+00:00",
        "action": "ssh_fail",
        "severity": 12,
        "actor": "192.168.68.130"
      }
    }
  ]
}
```

### Trigger pipeline via CLI (from Wazuh manager)
```bash
cd /home/wazuh/wazuh/llm-pipeline
python3 pipeline.py --run-id RUN-002 --no-mock --hours 1
python3 pipeline.py --run-id RUN-002 --no-mock --hours 1 --use-llm
```

---

## 7. cAdvisor Raw Metrics (EdgeX Host)

**Base URL:** `http://192.168.68.129:8080`  
No authentication.

Useful for direct scraping from a frontend that talks Prometheus text format, or for debugging:

```
GET /metrics          — full Prometheus text format (~1140 EdgeX metric lines)
GET /api/v1.3/containers  — JSON container info tree
```

---

## CORS Note

Prometheus, Grafana, and cAdvisor do not set permissive CORS headers by default.  
For a browser-based frontend hitting these directly, either:
- Proxy all requests through a backend (recommended)
- Or launch Grafana with `GF_SERVER_ENABLE_CORS=true` (add to docker-compose.yml env)

---

## Quick Reference

| Data | URL | Auth | Status |
|------|-----|------|--------|
| Metrics instant query | `http://192.168.68.132:9090/api/v1/query` | none | ✅ |
| Metrics range query | `http://192.168.68.132:9090/api/v1/query_range` | none | ✅ |
| Scrape target health | `http://192.168.68.132:9090/api/v1/targets` | none | ✅ |
| Grafana dashboard | `http://192.168.68.132:3000` | admin / edgex-lab | ✅ |
| Security alerts | `https://192.168.68.132:9200/wazuh-alerts-*/_search` | Basic admin / `.env` | ✅ |
| Wazuh agent status | `https://192.168.68.132:55000/agents` | Bearer JWT (wazuh-wui) | ❌ needs password |
| EdgeX sensor data | `http://localhost:59880/api/v3/event/all` | SSH tunnel (`edgex_pipeline_rsa`) | ✅ |
| Incident report JSON | `llm-pipeline/output/<run_id>_chain.json` | local file | ✅ |
| cAdvisor raw metrics | `http://192.168.68.129:8080/metrics` | none | ✅ |
| node_exporter EdgeX host | `http://192.168.68.129:9100/metrics` | none | ✅ |
| node_exporter Wazuh manager | `http://192.168.68.132:9100/metrics` | none | ✅ |

### Unresolved: Wazuh REST API password

Run the following to retrieve the `wazuh-wui` password and add it to `.env`:

```bash
sudo tar -xOf /home/wazuh/wazuh-install-files.tar wazuh-passwords.txt | grep -A1 "wazuh-wui"
```

Then append to `.env`:
```
WAZUH_API_USER=wazuh-wui
WAZUH_API_PASSWORD=<value from above>
```
