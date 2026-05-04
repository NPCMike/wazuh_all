"""Unified event schema for the pipeline.

All events from Wazuh, EdgeX containers, and Docker daemon are normalized
into NormalizedEvent before correlation. This allows the correlator to work
on a single timeline regardless of source.
"""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class SourceType(str, Enum):
    WAZUH = "wazuh"
    EDGEX = "edgex"
    DOCKER = "docker"
    HOST = "host"


class Severity(int, Enum):
    INFO = 3
    LOW = 5
    MEDIUM = 7
    HIGH = 10
    CRITICAL = 13


@dataclass
class NormalizedEvent:
    event_id: str
    timestamp: datetime
    source: str                        # container name, "wazuh", "docker-daemon"
    source_type: SourceType
    severity: int                      # 0–15, Wazuh level scale
    host: str
    actor: str | None                  # IP, username, or container name
    action: str                        # ssh_fail, ssh_success, docker_exec, edgex_api_read…
    resource: str | None               # target container, endpoint, file
    rule_id: str | None
    mitre_ids: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    message: str = ""
    raw: dict = field(default_factory=dict)

    @property
    def is_security_event(self) -> bool:
        return self.source_type == SourceType.WAZUH and self.severity >= Severity.LOW

    @property
    def is_critical(self) -> bool:
        return self.severity >= Severity.CRITICAL


@dataclass
class AttackStep:
    step: int
    event: NormalizedEvent
    label: str        # human-readable: "SSH brute force", "Successful login", …
    mitre_ids: list[str] = field(default_factory=list)


@dataclass
class AttackChain:
    """
    Fully correlated attack timeline with application-layer context.

    steps         — ordered security events from Wazuh
    edgex_context — EdgeX log lines from the attack time window, keyed by container
    docker_events — Docker daemon events during the attack
    edgex_health  — Service health at collection time
    """
    run_id: str
    start_time: datetime
    end_time: datetime
    attacker_ip: str | None
    target_user: str | None
    target_host: str
    steps: list[AttackStep]
    edgex_context: dict[str, list[str]]
    docker_events: list[dict]
    edgex_health: dict[str, dict]
    max_severity: int
    detection_gaps: list[str]
