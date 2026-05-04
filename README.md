# EdgeX Host Security Research Baseline

This repository keeps a single runtime Docker Compose file for the project:

```text
docker-compose.yml
```

It is the official secure EdgeX Foundry compose baseline. The research does not start from a non-secure EdgeX stack. The controlled weakness is placed on the EdgeX host endpoint:

```text
SSH brute force
  -> admin account compromise
  -> Docker control-plane access through docker group membership
  -> SSH -> docker -> ROOT host impact path
  -> EdgeX container runtime access or tampering
  -> logs collected by Wazuh
  -> EMB3D mapping
  -> local LLM report
```

## Start Here

- [Research overview](RESEARCH.md)
- [Documentation index](docs/INDEX.md)
- [Architecture](docs/ARCHITECTURE.md)
- [EdgeX host deployment](docs/DEPLOYMENT_EDGE_HOST.md)
- [Logging and Wazuh plan](docs/LOGGING_WAZUH.md)
- [Experiment flow](docs/EXPERIMENTS.md)

## Run EdgeX

Start:

```bash
make run
```

Equivalent:

```bash
docker compose -p edgex -f docker-compose.yml up -d
```

Stop:

```bash
make down
```

Clean containers, networks, and volumes:

```bash
make clean
```

Pull images:

```bash
make pull
```

Generate an API gateway token:

```bash
make get-token
```

## Project Layout

```text
docker-compose.yml  secure EdgeX runtime baseline
compose-builder/    retained upstream helper files
docs/               project documentation
diagrams/           architecture diagram sources and exports
monitoring/         performance monitoring stack and dashboard work
lab/                host setup and experiment runbooks
wazuh/              Wazuh agent, manager, and rule work
llm-pipeline/       parser, normalizer, correlator, EMB3D, RAG, reporter
scripts/            helper scripts
```

## Compose Policy

Only `docker-compose.yml` is kept for runtime use.

If another runtime variant becomes necessary later, document why it is needed before adding it back.
