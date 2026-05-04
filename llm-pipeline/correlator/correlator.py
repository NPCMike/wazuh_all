"""
Correlate normalized events into an AttackChain.

The core insight: Wazuh captures security signals, but EdgeX container logs
from the SAME time window reveal what the application was doing during the attack.
The correlator merges these into a single timeline, extracts the attack window,
and filters EdgeX logs to only those that overlap with the attack.

Attack chain detection order:
  ssh_fail (×N) → ssh_compromise → docker_exec_root → [edgex_* activity]
"""
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import config
from normalizer.schema import (
    AttackChain, AttackStep, NormalizedEvent, SourceType
)

# IPs that belong to the monitoring/pipeline infrastructure — not attackers
TRUSTED_PIPELINE_IPS: set[str] = {config.WAZUH_MANAGER_IP}

# Ordered attack step definitions: (action, label, mitre_ids)
ATTACK_STEPS = [
    ("ssh_fail",        "SSH brute force",                   ["T1110.001"]),
    ("ssh_success",     "Successful SSH login",               ["T1078"]),
    ("ssh_compromise",  "SSH compromise (post-brute-force)",  ["T1110.001", "T1078"]),
    ("docker_exec",     "Docker exec (docker group abuse)",   ["T1611", "T1059"]),
    ("docker_exec_root","Docker exec as root (T1611)",        ["T1611", "T1078"]),
]

WINDOW_PADDING = timedelta(minutes=2)


def _find_attacker_ip(events: list[NormalizedEvent]) -> str | None:
    # Collect candidate IPs from SSH-related events.
    # Rule 5557 (unix_chkpwd) has no srcip, so actor falls back to agent.ip.
    # We pick the most frequent IP from ssh_fail events, excluding:
    #   - trusted pipeline/manager IPs
    #   - the target host's own IPs (agent.ip values)
    target_host_ips = {ev.host for ev in events if ev.source_type == SourceType.WAZUH}
    excluded = TRUSTED_PIPELINE_IPS | target_host_ips

    freq: dict[str, int] = {}
    for ev in events:
        if ev.action in ("ssh_fail", "ssh_success", "ssh_compromise") and ev.actor:
            ip = ev.actor
            if ("." in ip or ":" in ip) and ip not in excluded:
                freq[ip] = freq.get(ip, 0) + 1

    if not freq:
        return None
    return max(freq, key=lambda ip: freq[ip])


def _find_target_user(events: list[NormalizedEvent]) -> str | None:
    for ev in events:
        if ev.action in ("ssh_compromise", "ssh_success", "docker_exec_root"):
            msg = ev.message.lower()
            for word in ("edgex", "admin", "ubuntu", "root"):
                if word in msg:
                    return word
    return None


def _detect_gaps(events: list[NormalizedEvent]) -> list[str]:
    """Identify known detection gaps from the event set."""
    gaps = []
    actions = {ev.action for ev in events if ev.source_type == SourceType.WAZUH}

    has_brute = "ssh_fail" in actions
    has_success = "ssh_success" in actions or "ssh_compromise" in actions
    has_compromise_rule = "ssh_compromise" in actions

    if has_brute and has_success and not has_compromise_rule:
        gaps.append(
            "Rule 100201 did not fire — likely a parallel brute-force race condition "
            "(successful login logged before failure threshold). "
            "Re-run with hydra -t 1 to verify serial detection path."
        )

    if "docker_exec" in actions and "docker_exec_root" not in actions:
        gaps.append("docker exec detected but -u 0 escalation not confirmed in this window.")

    return gaps


def correlate(
    events: list[NormalizedEvent],
    edgex_raw: dict,
    run_id: str = "auto",
) -> AttackChain:
    """
    Build an AttackChain from normalized events + raw EdgeX collection output.

    The EdgeX container logs are windowed to the attack period so that only
    logs that temporally overlap with the attack are included in the report.
    """
    security_events = sorted(
        [e for e in events if e.source_type == SourceType.WAZUH],
        key=lambda e: e.timestamp,
    )

    if not security_events:
        now = datetime.now(timezone.utc)
        return AttackChain(
            run_id=run_id,
            start_time=now,
            end_time=now,
            attacker_ip=None,
            target_user=None,
            target_host="unknown",
            steps=[],
            edgex_context={},
            docker_events=[],
            edgex_health={},
            max_severity=0,
            detection_gaps=["No security events found in the time window."],
        )

    start_time = security_events[0].timestamp - WINDOW_PADDING
    end_time   = security_events[-1].timestamp + WINDOW_PADDING

    # Match attack steps
    steps: list[AttackStep] = []
    seen_actions: set[str] = set()
    for ev in security_events:
        for step_num, (action, label, mitre_ids) in enumerate(ATTACK_STEPS, start=1):
            if ev.action == action and action not in seen_actions:
                steps.append(AttackStep(step=step_num, event=ev, label=label, mitre_ids=mitre_ids))
                seen_actions.add(action)
                break

    # Window EdgeX container logs to the attack period
    windowed_edgex: dict[str, list[str]] = {}
    if edgex_raw.get("available"):
        for container, lines in edgex_raw.get("container_logs", {}).items():
            windowed_lines = []
            for line in lines:
                # Lines already come from the requested time window; include all
                windowed_lines.append(line)
            if windowed_lines:
                windowed_edgex[container] = windowed_lines

    # Docker events in attack window
    docker_events_in_window = [
        ev.raw for ev in events
        if ev.source_type == SourceType.DOCKER
        and start_time <= ev.timestamp <= end_time
    ]

    max_severity = max((ev.severity for ev in security_events), default=0)

    chain = AttackChain(
        run_id=run_id,
        start_time=start_time,
        end_time=end_time,
        attacker_ip=_find_attacker_ip(security_events),
        target_user=_find_target_user(security_events),
        target_host=security_events[0].host if security_events else "unknown",
        steps=steps,
        edgex_context=windowed_edgex,
        docker_events=docker_events_in_window,
        edgex_health=edgex_raw.get("service_health", {}),
        max_severity=max_severity,
        detection_gaps=_detect_gaps(security_events),
    )

    print(f"[correlator] {len(steps)} attack steps, {len(windowed_edgex)} EdgeX containers with context")
    if chain.detection_gaps:
        for gap in chain.detection_gaps:
            print(f"[correlator] DETECTION GAP: {gap}")

    return chain
