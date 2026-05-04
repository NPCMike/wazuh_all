# Run Record — Scenario 3: Docker Group Abuse → Root in Container

## Run Metadata

```
Run ID:        RUN-002
Date:          2026-04-30
Scenario:      3 (Docker Group Abuse — docker exec -u 0)
Attacker IP:   192.168.68.130 (Kali)
Target IP:     192.168.68.129 (edgex-host)
Target user:   edgex (docker group member)
Entry point:   SSH with cracked password edgex:edgex (from RUN-001)
```

## Attack Commands

```bash
# On edgex-host after SSH login
docker exec -u 0 -it edgex-core-data /bin/sh

# Inside container
id
# uid=0(root) gid=0(root) groups=0(root),1(bin),2(daemon),3(sys),4(adm),6(disk),10(wheel),...
```

## What This Demonstrates

The `edgex` user is a member of the `docker` group. Docker group membership is equivalent to root on the host because:

1. No sudo required — `docker exec` is available directly.
2. `docker exec -u 0` spawns a shell inside the container as `uid=0 (root)`.
3. From inside a container as root, an attacker can mount the host filesystem:
   ```bash
   # Example host escape (do NOT run without snapshot)
   docker run -v /:/host --rm -it alpine chroot /host
   ```
4. Even without escaping the container, an attacker can read EdgeX secrets, modify container data, and disrupt services.

## Privilege Escalation Path Confirmed

```
Kali (192.168.68.130)
  -> SSH brute force (hydra) -> edgex:edgex
  -> SSH login to edgex-host (192.168.68.129)
  -> docker exec -u 0 -it edgex-core-data /bin/sh
  -> uid=0(root) inside EdgeX container
  -> FULL ROOT-EQUIVALENT ACCESS
```

## Observed Wazuh Alerts

| Rule | Level | Result | Detail |
|------|-------|--------|--------|
| 100301 | 14 | ✅ fired | docker binary executed by edgex (auid=1000, no sudo), key=docker_exec |
| 100303 | 15 | ✅ fired | a2="-u" a3="0" confirmed in EXECVE record — root inside container |

## Detection Gap: Why docker exec Was Not Caught

### Root cause

The original agent config collected Docker daemon logs using:

```xml
<localfile>
  <log_format>command</log_format>
  <command>journalctl -u docker --since="1 minute ago" --no-pager -o short-iso</command>
  <frequency>60</frequency>
</localfile>
```

Problems:
1. **Polling delay**: runs every 60 seconds, so events are delayed and may be missed.
2. **program_name not set**: Wazuh parses the `command` output as plain text; `<program_name>dockerd</program_name>` never matches.
3. **No sudo**: `docker exec -u 0` runs as `edgex` directly via docker group — does NOT appear in auth.log, so rule 100300 (if_sid 5402) also cannot trigger.

### Fix applied

1. **[edgex-host]** Install `auditd` and add watch rules for `/usr/bin/docker` and `/var/run/docker.sock`.
2. **[edgex-host ossec.conf]** Add `audit.log` as a log source with `log_format>audit`.
3. **[Wazuh Manager]** Updated `docker_abuse.xml`:
   - Rule 100301: changed to match auditd `if_sid>80792` + `match>docker exec`
   - Rule 100303 (new, level 15): matches `docker exec -u 0` / `--user 0` / `--user root` — CRITICAL alert

## Remediation Required on edgex-host

Run on **192.168.68.129**:

```bash
scp wazuh/scripts/patch-agent-auditd.sh edgex@192.168.68.129:~
ssh edgex@192.168.68.129
sudo bash ~/patch-agent-auditd.sh
```

Then re-run `docker exec -u 0 -it edgex-core-data /bin/sh` and verify rule 100303 fires.

## EdgeX Service Health

Not impacted — container was inspected but not stopped or modified.

## Notes

- This is the most impactful step in the attack chain. Root inside the container is the realistic end goal.
- Container escape via host mount is possible but was not executed (requires VM snapshot first).
- Rule 100203 (full attack chain SSH → Docker → ROOT) still requires 100201 to have fired first. With the second Hydra run (serial or longer wordlist), 100201 fired — meaning 100203 can now trigger once docker abuse is detected via auditd.
