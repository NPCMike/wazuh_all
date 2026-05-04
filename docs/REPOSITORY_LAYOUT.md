# Repository Layout

This repository keeps the official EdgeX compose files intact and adds a research project layer around them.

## Existing Upstream Files

```text
docker-compose.yml
compose-builder/
README.md
Makefile
```

Only `docker-compose.yml` is kept for runtime use. Do not directly edit generated compose files for permanent changes. If EdgeX compose behavior must change later, prefer:

- a documented override file, or
- changes under `compose-builder/` followed by regeneration.

## Added Research Structure

```text
docs/
  INDEX.md
  PROJECT_PLAN.md
  ARCHITECTURE.md
  DEPLOYMENT_EDGE_HOST.md
  ENDPOINTS.md
  LOGGING_WAZUH.md
  EXPERIMENTS.md
  REPOSITORY_LAYOUT.md

diagrams/
  source diagrams and exported images

monitoring/
  docker-compose.monitoring.yml
  prometheus/
    Prometheus scrape configuration
  grafana/
    Grafana dashboards and provisioning

lab/
  attack-scenarios/
    repeatable experiment runbooks and scripts
  host-setup/
    EdgeX host setup notes and scripts

wazuh/
  agent/
    Wazuh agent notes and config snippets
  manager/
    Wazuh manager notes and custom rules
  rules/
    custom SSH, Docker, and EdgeX correlation rules

llm-pipeline/
  parser/
    raw Wazuh/Docker/EdgeX log parsing
  normalizer/
    normalized event schema and transforms
  correlator/
    event correlation logic
  emb3d-mapper/
    EMB3D mapping rules and tables
  rag/
    retrieval pipeline for EMB3D context
  reporter/
    local LLM report templates and output formats

scripts/
  helper scripts for lab setup, collection, and verification
```

## Implementation Rule

Keep these concerns separate:

```text
EdgeX runtime:
  official compose files

Host endpoint experiment:
  lab/ and scripts/

Detection:
  wazuh/

Performance monitoring:
  monitoring/

AI analysis:
  llm-pipeline/

Documentation:
  docs/
```

This makes the project easier to explain in a paper and easier to reproduce in a lab.
