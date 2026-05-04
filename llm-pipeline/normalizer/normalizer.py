"""Convert raw collected data into NormalizedEvent objects."""
import hashlib
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from normalizer.schema import NormalizedEvent, SourceType


def _eid(source: str, ts: datetime, suffix: str = "") -> str:
    raw = f"{source}-{ts.isoformat()}-{suffix}"
    return hashlib.md5(raw.encode()).hexdigest()[:12]


# ── Wazuh alerts ──────────────────────────────────────────────────────────────

def _action_from_wazuh(alert: dict) -> str:
    rule = alert.get("rule", {})
    groups = rule.get("groups", [])
    description = rule.get("description", "").lower()
    rule_id = str(rule.get("id", ""))

    if "authentication_failed" in groups or "ssh" in groups and "fail" in description:
        return "ssh_fail"
    if "authentication_success" in groups and "brute" not in description:
        return "ssh_success"
    if "100201" == rule_id:
        return "ssh_compromise"
    if "docker_abuse" in groups:
        if "exec" in description and "-u" in alert.get("full_log", ""):
            return "docker_exec_root"
        return "docker_exec"
    if "rootcheck" in groups:
        return "rootcheck_alert"
    return "wazuh_alert"


def normalize_wazuh_alert(alert: dict) -> NormalizedEvent:
    ts_str = alert.get("timestamp", "").replace("Z", "+00:00")
    if len(ts_str) > 19 and ts_str[-5] in "+-" and ":" not in ts_str[-5:]:
        ts_str = ts_str[:-2] + ":" + ts_str[-2:]
    try:
        ts = datetime.fromisoformat(ts_str)
    except ValueError:
        ts = datetime.now(timezone.utc)

    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    data = alert.get("data", {})

    # Actor: source IP from network data, or username from audit data
    actor = (
        data.get("srcip")
        or data.get("audit", {}).get("auid")
        or agent.get("ip")
    )

    # Resource: target container from execve args
    resource = None
    execve = data.get("audit", {}).get("execve", {})
    argc_raw = execve.get("argc", 0)
    argc = int(argc_raw) if argc_raw else 8
    args = [execve.get(f"a{i}", "") for i in range(argc)]
    args = [a for a in args if a]
    if "exec" in args and len(args) > 4:
        resource = args[args.index("exec") + (2 if "-u" in args else 1)] if "exec" in args else None

    mitre = rule.get("mitre", {})
    mitre_ids = mitre.get("id", []) if isinstance(mitre.get("id"), list) else []

    return NormalizedEvent(
        event_id=_eid("wazuh", ts, rule.get("id", "")),
        timestamp=ts,
        source="wazuh",
        source_type=SourceType.WAZUH,
        severity=rule.get("level", 0),
        host=agent.get("name", agent.get("ip", "unknown")),
        actor=actor,
        action=_action_from_wazuh(alert),
        resource=resource,
        rule_id=str(rule.get("id", "")),
        mitre_ids=mitre_ids,
        tags=rule.get("groups", []),
        message=rule.get("description", ""),
        raw=alert,
    )


# ── EdgeX container logs ──────────────────────────────────────────────────────

_EDGEX_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?[+-]\d{2}:?\d{2}?)\s+"
)
_EDGEX_LEVEL_RE = re.compile(r'level=(\w+)|"level"\s*:\s*"(\w+)"', re.IGNORECASE)
_EDGEX_MSG_RE   = re.compile(r'msg="([^"]+)"|"msg"\s*:\s*"([^"]+)"')
_EDGEX_METHOD_RE = re.compile(r'"(GET|POST|PUT|DELETE|PATCH)\s+(/[^\s"]+)"')


def _edgex_severity(level_str: str) -> int:
    return {"DEBUG": 1, "INFO": 3, "WARN": 5, "WARNING": 5, "ERROR": 8, "FATAL": 12}.get(
        level_str.upper(), 3
    )


def normalize_edgex_log_line(container: str, host: str, line: str) -> NormalizedEvent | None:
    """Parse one EdgeX container log line into a NormalizedEvent."""
    ts_match = _EDGEX_TS_RE.match(line)
    if not ts_match:
        return None
    ts_raw = ts_match.group(1).replace("Z", "+00:00")
    try:
        ts = datetime.fromisoformat(ts_raw)
    except ValueError:
        return None

    level_match = _EDGEX_LEVEL_RE.search(line)
    level_str = (level_match.group(1) or level_match.group(2)) if level_match else "INFO"
    severity = _edgex_severity(level_str)

    msg_match = _EDGEX_MSG_RE.search(line)
    message = msg_match.group(1) or msg_match.group(2) if msg_match else line[ts_match.end():].strip()[:200]

    method_match = _EDGEX_METHOD_RE.search(line)
    action = f"edgex_{method_match.group(1).lower()}" if method_match else "edgex_log"
    resource = method_match.group(2) if method_match else None

    return NormalizedEvent(
        event_id=_eid(container, ts, message[:20]),
        timestamp=ts,
        source=container,
        source_type=SourceType.EDGEX,
        severity=severity,
        host=host,
        actor=None,
        action=action,
        resource=resource,
        rule_id=None,
        mitre_ids=[],
        tags=[container, "edgex"],
        message=message,
        raw={"container": container, "line": line},
    )


# ── Docker events ─────────────────────────────────────────────────────────────

def normalize_docker_event(event: dict, host: str) -> NormalizedEvent:
    actor_attrs = event.get("Actor", {}).get("Attributes", {})
    container_name = actor_attrs.get("name", event.get("id", "")[:12])
    action = event.get("Action", "unknown")

    ts_ns = event.get("timeNano") or event.get("time")
    if ts_ns and len(str(ts_ns)) > 10:
        ts = datetime.fromtimestamp(ts_ns / 1e9, tz=timezone.utc)
    elif ts_ns:
        ts = datetime.fromtimestamp(int(ts_ns), tz=timezone.utc)
    else:
        ts = datetime.now(timezone.utc)

    severity = 7 if action in ("exec_create", "exec_start", "kill", "stop", "die") else 3

    return NormalizedEvent(
        event_id=_eid("docker", ts, container_name + action),
        timestamp=ts,
        source="docker-daemon",
        source_type=SourceType.DOCKER,
        severity=severity,
        host=host,
        actor=None,
        action=f"docker_{action.replace('_', '-')}",
        resource=container_name,
        rule_id=None,
        mitre_ids=[],
        tags=["docker", action],
        message=f"docker {action} on {container_name}",
        raw=event,
    )


# ── Batch normalizer ──────────────────────────────────────────────────────────

def normalize_all(
    wazuh_alerts: list[dict],
    edgex_data: dict,
    target_host: str,
) -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []

    for alert in wazuh_alerts:
        events.append(normalize_wazuh_alert(alert))

    if edgex_data.get("available"):
        for container, lines in edgex_data.get("container_logs", {}).items():
            for line in lines:
                ev = normalize_edgex_log_line(container, target_host, line)
                if ev:
                    events.append(ev)

        for docker_ev in edgex_data.get("docker_events", []):
            events.append(normalize_docker_event(docker_ev, target_host))

    events.sort(key=lambda e: e.timestamp)
    print(f"[normalizer] {len(events)} normalized events total")
    return events
