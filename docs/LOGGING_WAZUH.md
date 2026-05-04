# Logging and Wazuh Plan

## Goal

Record enough evidence to reconstruct the attack chain:

```text
SSH brute force
  -> successful login
  -> sudo or shell activity
  -> Docker command execution
  -> ROOT-equivalent host impact path
  -> EdgeX container access, tampering, or impact
  -> Wazuh alert
  -> correlated incident
```

## Logs to Preserve Now

Host authentication:

```text
/var/log/auth.log
journalctl -u ssh
journalctl -u sshd
```

System and privilege activity:

```text
/var/log/syslog
journalctl
sudo logs from auth.log
```

Docker runtime:

```text
journalctl -u docker
docker events
docker logs <container>
```

EdgeX container logs:

```text
edgex-core-data
edgex-core-metadata
edgex-core-command
edgex-core-keeper
edgex-mqtt-broker
edgex-nginx
edgex-secret-store
edgex-ui-go
```

## Wazuh Agent Collection Targets

When Wazuh is added, the EdgeX host should forward:

```text
/var/log/auth.log
/var/log/syslog
Docker daemon logs
Docker container logs
auditd logs, if enabled
```

Recommended optional host telemetry:

```text
process execution
listening ports
user/group changes
file integrity monitoring for Docker and SSH config
```

## Detection Rules to Build

SSH brute force:

```text
Multiple failed SSH logins from same source IP
Multiple failed SSH logins against admin account
Successful login after repeated failures
```

Privilege and Docker risk:

```text
admin user belongs to docker group
lab setup command: sudo usermod -aG docker $USER
docker command executed by admin
access to /var/run/docker.sock
ROOT-equivalent Docker control-plane access
docker exec against EdgeX containers
docker stop/restart/remove against EdgeX containers
```

EdgeX runtime impact:

```text
EdgeX container restart
EdgeX service unavailable
Core Data latency increase
Core Data log error spike
MQTT broker connection anomaly
```

## Correlation Logic

Initial correlation rule:

```text
IF
  SSH brute force detected
AND
  successful SSH login from same source IP
AND
  docker command executed by compromised user
THEN
  Incident: SSH compromise led to ROOT-equivalent Docker control-plane access on EdgeX host
```

Extended correlation rule:

```text
IF
  SSH compromise led to Docker access
AND
  docker exec/stop/restart targets edgex-* container
AND
  EdgeX service health changes
THEN
  Incident: SSH-to-Docker-to-ROOT path impacted EdgeX runtime
```

## Normalized Event Example

```json
{
  "source": "wazuh",
  "event_type": "ssh_bruteforce_to_docker_abuse",
  "src_ip": "192.168.56.20",
  "dst_host": "edgex-host",
  "username": "admin",
  "auth_result": "success_after_failures",
  "privilege_path": "ssh_to_docker_to_root",
  "docker_action": "docker_exec",
  "target_container": "edgex-core-data",
  "impact": "root_equivalent_docker_control_plane_access",
  "confidence": "high"
}
```

## Evidence Retention

For each experiment run, save:

```text
run ID
start time
end time
attacker IP
target IP
attack command summary
ground-truth result
Wazuh alert IDs
relevant Docker event timestamps
EdgeX health status before and after
```
