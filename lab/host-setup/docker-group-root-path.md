# Docker Group ROOT Path

## Purpose

This lab records the host-side configuration that creates the main privilege path:

```text
SSH -> docker -> ROOT
```

The EdgeX stack remains the official secure Docker Compose baseline. The weakness is the host account being allowed to control Docker after SSH compromise.

## Risk-Producing Setup Step

The relevant setup action is:

```bash
sudo usermod -aG docker $USER
```

For the dedicated lab account, use the target username explicitly if `$USER` is not the lab user:

```bash
sudo usermod -aG docker admin
```

The user must start a new login session before the new group membership is active.

## Security Interpretation

Membership in the `docker` group is treated as ROOT-equivalent for this experiment. A user who can access the Docker socket can control containers, mount host paths, inspect secrets or runtime state, and potentially reach host root depending on the Docker action used.

The attack path is therefore:

```text
1. SSH brute force succeeds against the lab account.
2. The compromised user can run Docker commands without sudo.
3. Docker control-plane access provides a ROOT-equivalent host impact path.
4. EdgeX containers can be inspected, restarted, modified, or otherwise affected.
```

## Verification Commands

Run these from the EdgeX host as the lab user:

```bash
id
groups
docker ps
docker info
docker logs edgex-core-data
```

Expected evidence:

```text
The lab user appears in the docker group.
docker ps works without sudo.
Docker daemon logs or audit logs show Docker command activity from the compromised session.
EdgeX container access is visible through Docker commands.
```

## Evidence To Preserve

For each run, preserve:

```text
id and groups output for the lab user
SSH successful login timestamp
source IP of the SSH session
docker command history or audit evidence
journalctl -u docker output around the experiment window
docker events output around the experiment window
affected EdgeX container name
```

## Lab Safety

Use this only in an isolated lab VM. Do not grant real users Docker group membership on production systems as a convenience shortcut.
