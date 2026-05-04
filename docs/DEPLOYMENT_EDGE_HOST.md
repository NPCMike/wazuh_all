# EdgeX Host Deployment

## Baseline

Use the official secure compose file in this repository:

```bash
make run
```

Equivalent:

```bash
docker compose -p edgex -f docker-compose.yml up -d
```

Stop services:

```bash
make down
```

Clean services and volumes:

```bash
make clean
```

No non-security compose variant is kept in this project. The main host-level endpoint risk study uses only the secure baseline.

## Host Assumptions

Recommended lab host:

```text
OS: Ubuntu Server or Debian
Role: EdgeX Host VM
Network: reachable from Kali on SSH :22
Docker: installed
Docker Compose: compose V2
Wazuh: agent installed later
```

## Lab User Model

Create a dedicated lab user:

```text
username: admin
groups: sudo, docker
ssh login: password enabled for the experiment
```

The risk-producing setup step is:

```bash
sudo usermod -aG docker $USER
```

For the lab account, run the equivalent operation against `admin` if `$USER` is not `admin`.

This is intentionally risky and must be documented as lab-only.

Security interpretation:

```text
admin in docker group ~= ROOT-equivalent control over Docker and host-impacting runtime paths
```

The experiment should show that once the SSH account is compromised, Docker group membership gives the attacker a direct path from SSH to Docker control-plane access and then to ROOT-equivalent host impact. EdgeX container inspection or tampering is one visible consequence of that path.

Detailed lab notes for this setup are kept in [Docker group ROOT path](../lab/host-setup/docker-group-root-path.md).

## EdgeX Runtime Checkpoints

After startup, verify:

```bash
docker compose -p edgex -f docker-compose.yml ps
```

Expected important containers:

```text
edgex-core-data
edgex-core-metadata
edgex-core-command
edgex-core-keeper
edgex-mqtt-broker
edgex-secret-store
edgex-nginx
edgex-ui-go
edgex-device-virtual
edgex-device-rest
```

## Network Exposure Principle

Expose SSH as the lab attack entry point. Keep EdgeX service ports local unless a specific experiment requires otherwise.

Recommended:

```text
0.0.0.0:22       SSH lab entry
127.0.0.1:1883  MQTT broker
127.0.0.1:59880 Core Data
127.0.0.1:59881 Core Metadata
127.0.0.1:59882 Core Command
127.0.0.1:59890 Core Keeper
0.0.0.0:8443 or controlled management subnet only for gateway access
```

## Lab Safety Notes

- Use an isolated lab network.
- Do not reuse real passwords.
- Do not expose the lab SSH endpoint to the public Internet.
- Snapshot the VM before experiments.
- Keep attack timestamps and ground-truth notes.
- Restore the VM after destructive experiments.
