# Project Plan

## Title

LLM-Assisted EdgeX Foundry Host Security Analysis with EMB3D-Based Threat Mapping

Chinese title:

結合 EMB3D 威脅映射與本地 LLM 的 EdgeX Foundry 主機安全分析架構

## Research Goal

Build a reproducible EdgeX security analysis testbed where EdgeX itself runs from the official secure Docker Compose baseline, while host-level endpoint weaknesses are used as the attack surface.

The main scenario is:

```text
Kali attacker
  -> SSH brute force
  -> EdgeX host admin account compromise
  -> Docker control-plane access through docker group membership
  -> ROOT-equivalent host impact path
  -> EdgeX container inspection, tampering, or impact
  -> log collection
  -> Wazuh detection
  -> EMB3D mapping
  -> LLM-assisted security report
```

## Scope

In scope:

- Official `edgexfoundry/edgex-compose` secure baseline.
- EdgeX host SSH endpoint configuration for controlled brute-force testing.
- `admin` user membership in the `docker` group as a ROOT-equivalent privilege risk.
- Documentation of the lab-only setup step: `sudo usermod -aG docker $USER`.
- Full log collection from SSH, system, Docker, and EdgeX containers.
- Future Wazuh manager/agent integration.
- Future event normalization, correlation, EMB3D mapping, RAG, and local LLM reporting pipeline.

Out of scope for the current baseline:

- Intentionally vulnerable EdgeX images.
- Disabling EdgeX security mode.
- Public exposure of EdgeX internal service ports.
- Automatic remediation without human review.

## Research Questions

1. Can host-level SSH brute force activity be detected early from authentication logs?
2. Can Wazuh correlate successful SSH login after brute force with Docker control-plane usage?
3. How does membership in the `docker` group create a ROOT-equivalent path from SSH compromise?
4. Can normalized security events be mapped to EMB3D threats and mitigations?
5. Can a local LLM produce useful analyst-facing reports from Wazuh alerts, Docker events, and EMB3D context?

## Phases

### Phase 1: Secure EdgeX Baseline

- Clone official `edgex-compose`.
- Run `docker-compose.yml`.
- Confirm EdgeX containers are healthy.
- Confirm key service ports are bound to localhost unless intentionally exposed.

### Phase 2: Endpoint Weakness Setup

- Enable SSH on the EdgeX host VM.
- Create the lab `admin` user.
- Add `admin` to the `docker` group using `sudo usermod -aG docker $USER` or an equivalent explicit lab setup step.
- Keep this configuration documented as a lab-only weakness.

### Phase 3: Logging Baseline

- Collect `/var/log/auth.log`.
- Collect system logs through `journalctl`.
- Collect Docker daemon logs and Docker events.
- Collect EdgeX container logs.
- Preserve timestamps for correlation.

### Phase 4: Wazuh Integration

- Deploy a separate Wazuh manager VM.
- Install Wazuh agent on the EdgeX host.
- Forward SSH, sudo, Docker, system, and EdgeX logs.
- Add detection rules for brute force, post-compromise login, and Docker abuse.

### Phase 5: AI Analysis Pipeline

- Normalize alerts and logs into a structured security event.
- Correlate SSH brute force, successful login, Docker command execution, ROOT-equivalent access, and EdgeX impact.
- Map correlated incidents to EMB3D concepts.
- Retrieve EMB3D context through RAG.
- Generate LLM-assisted reports and mitigation recommendations.

## Expected Deliverables

- Secure EdgeX host deployment notes.
- Network and endpoint architecture diagram.
- Wazuh log collection plan.
- Attack scenario runbooks.
- Detection/correlation rule list.
- Normalized event schema.
- EMB3D mapping table.
- LLM report template.
- Evaluation metrics dashboard plan.

## Evaluation Metrics

- SSH brute force detection latency.
- Successful compromise detection latency.
- Docker abuse detection accuracy.
- False positive and false negative rate.
- EdgeX service health before and after compromise.
- Wazuh alert completeness.
- EMB3D mapping correctness.
- LLM report usefulness and mitigation correctness.
