# Run Record — Scenario 1 & 2: SSH Brute Force + Successful Login

## Run Metadata

```
Run ID:        RUN-001
Date:          2026-04-30
Scenarios:     1 (SSH Brute Force Detection) + 2 (Successful Login After Brute Force)
Attacker IP:   192.168.68.130 (Kali)
Target IP:     192.168.68.129 (edgex-host)
Target user:   edgex
Start time:    16:52:33 UTC
End time:      16:52:36 UTC
Duration:      ~3 seconds
Tool:          Hydra v9.6
Ground truth:  Brute force succeeded — password found (edgex:edgex)
```

## Attack Command

```bash
hydra -l edgex -P ./rockyou.txt ssh://192.168.68.129
```

Wordlist (6 entries):
```
0000000000
root
admin
ubuntu
edgex
11111111
```

Hydra ran 6 parallel tasks. Password `edgex` was found in 1 valid attempt.

## Hydra Output

```
[22][ssh] host: 192.168.68.129  login: edgex  password: edgex
1 of 1 target successfully completed, 1 valid password found
Hydra finished at 2026-04-30 12:52:36
```

## Observed Wazuh Alerts

| Rule ID | Level | Description | Fired |
|---------|-------|-------------|-------|
| 5760 | 5 | sshd: authentication failed | ✅ Multiple times |
| 100102 | 12 | SSH brute force against edgex account from 192.168.68.130 — target is docker group member | ✅ |
| 100202 | 10 | New session opened for edgex user — monitor for Docker group abuse | ✅ |
| 100200 | 14 | SSH compromise: successful login after brute force | ❌ did not fire |
| 100201 | 15 | SSH compromise: edgex logged in after brute force — ROOT-equivalent risk | ❌ did not fire |
| 100203 | 15 | CRITICAL: Full attack chain — SSH -> Docker -> ROOT | ❌ not yet (requires Scenario 3) |

## Alert Timestamps (UTC)

```
16:52:33  Accepted password for edgex from 192.168.68.130:38490  → Rule 100202
16:52:35  Failed password for edgex from 192.168.68.130 (×4+)   → Rule 5760, 100102
16:52:36  Rule 100102 fires (brute force threshold reached)
```

## Finding: Race Condition Between Parallel Brute Force and Success

Hydra ran 6 tasks in parallel against a 6-word wordlist. The correct password (`edgex`) was the 5th entry, but because all 6 attempts were launched simultaneously, the successful authentication (`Accepted password`) was logged at **16:52:33** — **before** enough failures had accumulated to trigger rule 100102 at **16:52:36**.

This created a timing gap where:
- The successful login (`100202`) fired first
- The brute force alert (`100102`) fired 2–3 seconds later
- Rule `100201` (which requires `100102` to have fired **before** the success event, same source IP) **did not trigger**

This is a real detection gap: a fast parallel brute force can succeed before the correlation window captures enough failures. It is a valid research finding for the EMB3D/LLM pipeline.

## Success Conditions

| Condition | Result |
|-----------|--------|
| Wazuh raises SSH brute-force alert with correct source IP | ✅ Rule 100102, src 192.168.68.130 |
| Wazuh raises alert for successful login | ✅ Rule 100202 |
| Correlation of success after brute force (100200/100201) | ❌ Race condition — see Finding above |

## Partial Success Assessment

Scenario 1 pass: brute force detected (Rule 100102).
Scenario 2 partial: session opened alert fired (100202) but post-brute-force correlation rules (100200, 100201) did not fire due to parallel attack speed.

## Recommended Follow-up

- Lower `frequency` threshold on rule 100102 (currently 4 in 60s) to capture smaller burst windows.
- Consider a time-window correlation rule that looks backwards: if a successful login follows any failures from the same IP within 5 minutes, fire regardless of order.
- Re-run with `hydra -t 1` (serial, not parallel) to reproduce a slower brute force and verify 100201 triggers correctly.

## Docker Events

Not applicable — Scenario 3 not yet executed.

## EdgeX Health

Not checked for this run (Scenario 3–4 not yet executed).
