# Experiment Flow

## Scenario 1: SSH Brute Force Only

Purpose:

```text
Detect repeated failed SSH login attempts against the EdgeX host.
```

Expected evidence:

```text
auth.log failed password entries
source IP
target username
failure count
Wazuh brute-force alert
```

Success condition:

```text
Wazuh raises an SSH brute-force alert with the correct source IP and username.
```

## Scenario 2: Successful Login After Brute Force

Purpose:

```text
Detect successful login after repeated failed attempts.
```

Expected evidence:

```text
failed SSH attempts
accepted SSH password
new session opened
source IP matches brute-force source
```

Success condition:

```text
Correlation identifies a successful compromise after brute force.
```

## Scenario 3: Docker Group Abuse

Purpose:

```text
Show that the compromised admin account can access Docker control-plane functions, creating a ROOT-equivalent host impact path.
```

Expected evidence:

```text
admin executes docker ps
admin executes docker logs edgex-core-data
admin executes docker exec against an EdgeX container
admin can reach /var/run/docker.sock through docker group membership
Docker daemon logs or audit logs show command activity
```

Success condition:

```text
Wazuh or the correlation layer links SSH compromise to Docker command execution and the SSH -> Docker -> ROOT-equivalent path.
```

## Scenario 4: EdgeX Runtime Impact

Purpose:

```text
Demonstrate potential impact against EdgeX containers after ROOT-equivalent Docker access.
```

Examples:

```text
docker logs edgex-core-data
docker exec edgex-core-data ...
docker restart edgex-core-data
```

Use restart/stop actions only in an isolated lab with VM snapshots.

Success condition:

```text
EdgeX impact is visible in Docker events, container logs, and service health checks.
```

## Scenario 5: AI-Assisted Incident Report

Purpose:

```text
Convert Wazuh alerts and Docker evidence into a normalized event, map it to EMB3D, and generate a local LLM report.
```

Expected input:

```text
Wazuh alert JSON
Docker event summary
EdgeX service status
Ground-truth label
```

Expected output:

```text
incident summary
attack chain
affected assets
EMB3D mapping
mitigation recommendation
evidence table
confidence score
```

## Run Record Template

```text
Run ID:
Date:
Scenario:
Attacker IP:
Target IP:
Target username:
Start time:
End time:
Ground truth:
Commands used:
Expected alerts:
Observed alerts:
Docker events:
EdgeX health before:
EdgeX health after:
Notes:
```

## Completed Runs

### RUN-001 — 2026-04-30 (Scenario 1 + 2)

Full record: [lab/attack-scenarios/scenario-1-2-run-001.md](../lab/attack-scenarios/scenario-1-2-run-001.md)

```
Attacker:  192.168.68.130 (Kali)
Target:    192.168.68.129 (edgex-host), user edgex
Tool:      hydra -l edgex -P rockyou.txt ssh://192.168.68.129
Result:    Password found: edgex:edgex (3 seconds, 6 parallel tasks)
```

Rules fired:

| Rule | Level | Result |
|------|-------|--------|
| 100102 | 12 | ✅ SSH brute force against edgex, src 192.168.68.130 |
| 100202 | 10 | ✅ New session opened for edgex user |
| 100201 | 15 | ❌ Race condition — parallel hydra succeeded before failure threshold |

Key finding: parallel brute force (6 tasks, 6 passwords) caused the successful login to be logged before enough failures accumulated for rule 100102. Rule 100201 (post-brute-force success correlation) did not fire. Detection gap documented. Re-run with `hydra -t 1` planned to verify serial brute force path.
