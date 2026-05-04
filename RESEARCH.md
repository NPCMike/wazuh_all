# EdgeX Host Security Research

This repository is based on the official EdgeX Foundry Docker Compose project. The upstream files remain intact. This research layer documents and organizes an EdgeX host security experiment.

Start here:

- [Project docs index](docs/INDEX.md)
- [Architecture](docs/ARCHITECTURE.md)
- [EdgeX host deployment](docs/DEPLOYMENT_EDGE_HOST.md)
- [Logging and Wazuh plan](docs/LOGGING_WAZUH.md)
- [Experiment flow](docs/EXPERIMENTS.md)

## Baseline

Run the official secure EdgeX compose stack:

```bash
make run
```

Equivalent:

```bash
docker compose -p edgex -f docker-compose.yml up -d
```

The project keeps only `docker-compose.yml` for runtime use. EdgeX stays secure by default; the controlled weakness is placed on the EdgeX host endpoint.

## Project Direction

```text
Kali attacker
  -> SSH brute force
  -> EdgeX host admin account
  -> Docker control-plane access through docker group membership
  -> SSH -> docker -> ROOT host impact path
  -> EdgeX Docker runtime access or tampering
  -> host/Docker/EdgeX logs
  -> Wazuh
  -> performance metrics to Prometheus/Grafana
  -> correlation
  -> EMB3D mapping
  -> local LLM report
```

## Runtime Separation

```text
docker-compose.yml
  EdgeX target runtime only

monitoring/
  Prometheus / Grafana / cAdvisor / Node Exporter

wazuh/
  Wazuh agent, manager notes, and security rules
```

EdgeX is the system under test. Performance monitoring and Wazuh are observer layers. They may run on the same lab machine at first, but they should not be mixed into the EdgeX compose file.

## Added Research Directories

```text
docs/          architecture and project documentation
diagrams/      architecture diagram sources and exports
monitoring/    performance monitoring stack and dashboard work
lab/           attack scenarios and host setup notes
wazuh/         agent, manager, and custom rule work
llm-pipeline/  parser, normalizer, correlator, EMB3D, RAG, reporter
scripts/       helper scripts for lab setup and verification
```
