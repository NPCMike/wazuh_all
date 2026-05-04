# EdgeX Security Research Project

This project uses the official EdgeX Foundry secure Docker Compose stack as the OT/IoT target baseline. The research focus is not an intentionally vulnerable EdgeX image. The controlled weakness is placed on the EdgeX host endpoint:

- SSH password authentication can be brute-forced in the lab.
- The compromised `admin` user belongs to the `docker` group, which is treated as a ROOT-equivalent privilege path.
- Host, SSH, Docker, and EdgeX container logs are collected.
- A Wazuh Manager on 192.168.68.132 centralizes the evidence.
- Later pipeline stages map incidents to EMB3D and generate LLM-assisted reports.

## Document Map

- [Project Plan](PROJECT_PLAN.md): project goal, scope, phases, deliverables.
- [Architecture](ARCHITECTURE.md): system layers and architecture diagrams.
- [EdgeX Host Deployment](DEPLOYMENT_EDGE_HOST.md): how to run the secure EdgeX baseline and prepare the host endpoint.
- [Endpoints](ENDPOINTS.md): exposed ports, localhost-only services, and planned trust boundaries.
- [Logging and Wazuh](LOGGING_WAZUH.md): logs to collect now and Wazuh integration plan.
- [Experiment Flow](EXPERIMENTS.md): repeatable SSH/Docker/EdgeX attack and detection scenarios.
- [Repository Layout](REPOSITORY_LAYOUT.md): where future implementation files should live.
- [Docker group ROOT path](../lab/host-setup/docker-group-root-path.md): lab-only record of the `SSH -> docker -> ROOT` privilege path.
- [Wazuh Setup](WAZUH_SETUP.md): Manager installation, credentials, custom rules, and Agent deployment.

## Current Baseline

Use the official secure compose file:

```bash
make run
```

Equivalent direct command:

```bash
docker compose -p edgex -f docker-compose.yml up -d
```

Only `docker-compose.yml` is kept for runtime use. The goal is to keep EdgeX in its secure default configuration and study host-level misconfiguration risk.
