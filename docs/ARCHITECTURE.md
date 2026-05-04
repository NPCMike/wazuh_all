# Architecture

## Design Decision

The EdgeX stack stays on the official secure baseline. The controlled risk is the host endpoint configuration:

- SSH is the external attack surface.
- The `admin` user is a lab account.
- The `admin` user belongs to the `docker` group.
- Docker access is treated as a ROOT-equivalent control-plane path.
- The lab-only setup records the risk-producing action, such as `sudo usermod -aG docker $USER`.

This separates product security from host misconfiguration risk.

Monitoring and detection are also separated from the EdgeX runtime:

- `docker-compose.yml` runs only the secure EdgeX target baseline.
- Performance monitoring is a sidecar/observer stack, not part of the EdgeX compose file.
- Wazuh is the security monitoring stack, not part of the EdgeX compose file.
- These components may run on the same VM in a small lab, but their compose files, configs, and responsibilities stay separate.

## High-Level Architecture

```mermaid
flowchart LR
    Kali[Kali Attacker] -->|SSH brute force :22| Host[EdgeX Host VM]
    Host --> SSHD[sshd]
    SSHD --> Admin[admin user]
    Admin --> DockerGroup[docker group]
    DockerGroup --> Docker[Docker Engine / docker.sock]
    Docker --> Root[ROOT-equivalent host impact path]
    Docker --> EdgeX[Official EdgeX Secure Compose]

    EdgeX --> CoreData[Core Data]
    EdgeX --> CoreMeta[Core Metadata]
    EdgeX --> CoreCommand[Core Command]
    EdgeX --> MQTT[Mosquitto MessageBus]
    EdgeX --> UI[UI / Nginx Gateway]
    EdgeX --> Secret[Secret Store]

    Host --> Logs[Host and Runtime Logs]
    Docker --> Logs
    EdgeX --> Logs

    Host --> NodeExporter[Node Exporter]
    Docker --> CAdvisor[cAdvisor]
    NodeExporter --> Prometheus[Prometheus]
    CAdvisor --> Prometheus
    Prometheus --> Grafana[Grafana Dashboard]

    Logs --> Agent[Wazuh Agent]
    Agent --> Manager[Wazuh Manager VM]
    Manager --> Correlator[Correlation Engine]
    Correlator --> Mapper[EMB3D Mapper]
    Mapper --> RAG[RAG Retriever]
    RAG --> LLM[Local LLM Analyst]
    LLM --> Report[Security Report / Dashboard / Mitigation]
```

## Layered Architecture

```text
Layer 0: Attack / Experiment Layer
  Kali attacker
  SSH brute-force tool
  Ground-truth labels
  Scenario runner

Layer 1: EdgeX Host Endpoint Layer
  Ubuntu/Debian host
  sshd
  admin user
  docker group membership
  Docker Engine
  ROOT-equivalent Docker control-plane path

Layer 2: EdgeX Secure Runtime Layer
  Official docker-compose.yml
  Core Data
  Core Metadata
  Core Command
  Mosquitto MessageBus
  Secret Store
  Nginx / UI

Layer 3: Telemetry Collection Layer
  auth.log
  syslog / journalctl
  sudo logs
  Docker daemon logs
  Docker events
  EdgeX container logs
  Node Exporter host metrics
  cAdvisor container metrics

Layer 4A: Performance Monitoring Layer
  Prometheus
  Grafana
  host CPU / memory / disk / network
  container CPU / memory / network / restart status
  EdgeX service availability checks

Layer 4B: Security Detection and Correlation Layer
  Wazuh Agent
  Wazuh Manager
  SSH brute-force rules
  successful-login-after-bruteforce rule
  docker group / docker command / ROOT-equivalent access rule
  EdgeX container impact rule

Layer 5: Knowledge and AI Analysis Layer
  Event normalizer
  Correlation engine
  EMB3D mapper
  RAG retriever
  Local LLM analyst
  Report and mitigation dashboard
```

## Runtime Separation

Keep runtime, performance monitoring, and security monitoring as separate stacks:

```text
docker-compose.yml
  EdgeX secure runtime target only

monitoring/docker-compose.monitoring.yml
  Prometheus
  Grafana
  cAdvisor
  Node Exporter

wazuh/
  Wazuh agent configuration
  Wazuh manager deployment notes
  custom security rules
```

This is a project boundary, not necessarily a physical boundary. In a small lab, EdgeX, Node Exporter, cAdvisor, and Wazuh Agent may run on the same EdgeX Host VM. Prometheus/Grafana and Wazuh Manager should be treated as observer systems and can be moved to separate VMs later.

## Monitoring Responsibilities

```text
EdgeX runtime:
  target system under test
  official secure compose baseline

Performance monitoring:
  CPU usage
  memory usage
  disk I/O
  network traffic
  container health and restart count
  EdgeX service availability

Security monitoring:
  SSH brute force
  successful login after brute force
  sudo activity
  SSH -> Docker -> ROOT-equivalent privilege path
  docker command execution
  EdgeX container tampering
```

## Main Security Story

The experiment demonstrates how a host endpoint weakness can threaten an otherwise secure EdgeX deployment:

```text
Secure EdgeX baseline + weak SSH password + docker group membership
  -> host compromise
  -> Docker control-plane access
  -> ROOT-equivalent host impact path
  -> EdgeX runtime visibility, tampering, or impact
  -> Wazuh evidence
  -> EMB3D mapping
  -> LLM-assisted analyst report
```

## Trust Boundaries

```text
External / attacker network:
  SSH :22 only during the lab

Host local boundary:
  EdgeX API ports bound to 127.0.0.1
  Docker socket local to the host, but accessible by docker group members as a ROOT-equivalent path

Docker network boundary:
  EdgeX service-to-service traffic
  MQTT message bus
  Secret store and service registry

Security monitoring boundary:
  Wazuh agent sends evidence to Wazuh manager

Performance monitoring boundary:
  exporters expose metrics to Prometheus
  Grafana reads from Prometheus
```

## Recommended Diagram for Paper or Slides

Use a left-to-right flow:

```text
Kali / Scenario Runner
  -> SSH Endpoint
  -> EdgeX Host
  -> Docker Control Plane
  -> ROOT-equivalent Host Impact
  -> EdgeX Secure Compose
  -> Logs / Security Events -> Wazuh
  -> Metrics -> Prometheus / Grafana
  -> Correlation
  -> EMB3D + RAG
  -> Local LLM Report
  -> Mitigation / Evaluation
```
