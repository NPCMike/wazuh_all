"""
Map attack steps to EMB3D threat model entries.

EMB3D (Embedded and Mobile Threat Database) is a threat framework
for OT/ICS/IoT embedded systems. This module maps MITRE ATT&CK technique
IDs (already embedded in Wazuh rules) to the closest EMB3D threat entries
for the edge/OT context.

Uses official EMB3D STIX 2.0.1 data from https://emb3d.mitre.org
"""
from dataclasses import dataclass, field
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from normalizer.schema import AttackChain, AttackStep


@dataclass
class EMB3DEntry:
    threat_id: str
    name: str
    category: str               # Network, Software, Physical, …
    asset_type: str             # "OT Host", "Container", "Service", …
    cwe_ids: list[str]
    mitre_attack_ids: list[str]
    description: str
    impact: str
    mitigations: list[str]
    property_ids: list[str] = field(default_factory=list)  # PID-xxx device properties


@dataclass
class EMB3DMapping:
    step: AttackStep
    entries: list[EMB3DEntry]


# ── Load official EMB3D data ─────────────────────────────────────────────────

def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _mitre_ids_from_mapping(threat_id: str, mitre_mapping: dict) -> list[str]:
    """Return MITRE ATT&CK IDs linked to an EMB3D threat in processed data."""
    matches: list[str] = []
    for mitre_id, linked_threats in mitre_mapping.items():
        for linked in _as_list(linked_threats):
            linked_id = linked.get("threat_id") if isinstance(linked, dict) else linked
            if linked_id == threat_id:
                matches.append(mitre_id)
                break
    return matches


def _infer_category(name: str, explicit: str | None = None) -> str:
    if explicit:
        return explicit

    name_lower = name.lower()
    if any(k in name_lower for k in ["network", "ssh", "remote", "protocol"]):
        return "Network"
    if any(k in name_lower for k in ["software", "boot", "firmware", "container", "docker"]):
        return "Software"
    if any(k in name_lower for k in ["physical", "side channel", "power", "electromagnetic"]):
        return "Physical"
    return "Unknown"


def _mitigation_names(raw_mitigations: list) -> list[str]:
    names: list[str] = []
    for mitigation in raw_mitigations:
        if isinstance(mitigation, dict):
            mid = mitigation.get("id", "")
            name = mitigation.get("name", "")
            if name:
                names.append(f"{mid}: {name}" if mid else name)
        elif mitigation:
            names.append(str(mitigation))
    return names


def _entry_from_processed_threat(threat_id: str, threat: dict, mitre_mapping: dict) -> EMB3DEntry:
    name = threat.get("name", "")
    mitre_ids = _as_list(threat.get("mitre_ids") or threat.get("mitre_attack_ids"))
    if not mitre_ids:
        mitre_ids = _mitre_ids_from_mapping(threat_id, mitre_mapping)

    return EMB3DEntry(
        threat_id=threat_id,
        name=name,
        category=_infer_category(name, threat.get("category")),
        asset_type=threat.get("asset_type", "OT/IoT Device"),
        cwe_ids=_as_list(threat.get("cwe_ids")),
        mitre_attack_ids=mitre_ids,
        description=threat.get("description", "")[:500],
        impact=threat.get("impact") or "See EMB3D threat description",
        mitigations=_mitigation_names(_as_list(threat.get("mitigations"))),
        property_ids=_as_list(threat.get("property_ids")),
    )


def _load_emb3d_data() -> list[EMB3DEntry]:
    """Load and process official EMB3D STIX data."""
    data_dir = Path(__file__).parent.parent / "data"
    processed_file = data_dir / "emb3d_processed.json"
    
    entries = []
    
    if processed_file.exists():
        try:
            with open(processed_file, 'r') as f:
                data = json.load(f)

            mitre_mapping = data.get("mitre_mapping", {})

            # Downloader format: {"threats": {"TID": {...}}, "mitre_mapping": ...}
            threats = data.get("threats", {})
            if isinstance(threats, dict):
                for threat_id, threat in threats.items():
                    entries.append(_entry_from_processed_threat(threat_id, threat, mitre_mapping))
            elif isinstance(threats, list):
                for threat in threats:
                    threat_id = threat.get("id")
                    if threat_id:
                        entries.append(_entry_from_processed_threat(threat_id, threat, mitre_mapping))
            
            print(f"[emb3d-mapper] Loaded {len(entries)} official EMB3D entries")
            return entries
            
        except Exception as e:
            print(f"[emb3d-mapper] Warning: Could not load processed data: {e}")
    
    return []


# ── Static EMB3D threat database (OT/EdgeX context) ───────────────────────────
# Fallback for common OT threats when official data is unavailable

_DB: list[EMB3DEntry] = [
    EMB3DEntry(
        threat_id="EMB3D-NET-001",
        name="Remote Service Exploitation via SSH Brute Force",
        category="Network",
        asset_type="OT Host / Edge Device",
        cwe_ids=["CWE-521", "CWE-307"],
        mitre_attack_ids=["T1110", "T1110.001"],
        description=(
            "An attacker repeatedly attempts credentials against an exposed SSH service "
            "on an OT edge device. Weak or default credentials allow eventual success. "
            "Common in EdgeX-style IoT gateway hosts where SSH is used for management."
        ),
        impact=(
            "Initial access to the OT host. If the user belongs to privileged groups "
            "(e.g., docker), this directly enables control-plane takeover."
        ),
        mitigations=[
            "Enforce account lockout or fail2ban after N failures",
            "Disable password authentication — use SSH keys only",
            "Restrict SSH to management VLAN",
            "Deploy Wazuh brute-force detection rules (rule 100102)",
        ],
    ),
    EMB3DEntry(
        threat_id="EMB3D-NET-002",
        name="Valid Credential Abuse After Brute Force",
        category="Network",
        asset_type="OT Host",
        cwe_ids=["CWE-269", "CWE-250"],
        mitre_attack_ids=["T1078", "T1078.003"],
        description=(
            "Following successful credential brute force, the attacker authenticates "
            "using stolen credentials and establishes an interactive session. "
            "On an OT host, a valid user session may provide direct access to device "
            "management interfaces, Docker daemons, or industrial control software."
        ),
        impact=(
            "Authenticated session on the OT host. The attacker can enumerate "
            "services, run commands, and pivot to connected OT systems."
        ),
        mitigations=[
            "Multi-factor authentication for remote access",
            "Session timeout and audit logging",
            "Alert on post-brute-force successful logins (rule 100201)",
            "Principle of least privilege for user accounts",
        ],
    ),
    EMB3DEntry(
        threat_id="EMB3D-SW-001",
        name="Container Privilege Escalation via Docker Group Membership",
        category="Software",
        asset_type="Container / OT Runtime",
        cwe_ids=["CWE-250", "CWE-269", "CWE-284"],
        mitre_attack_ids=["T1611", "T1059"],
        description=(
            "An attacker with access to a user account in the 'docker' group can "
            "execute arbitrary containers or exec into running ones with root privileges "
            "without requiring sudo. In EdgeX deployments, this enables direct access "
            "to core services (core-data, core-metadata, core-command) as uid=0. "
            "Docker group membership is treated as equivalent to root on the host."
        ),
        impact=(
            "Root-equivalent access inside OT containers. The attacker can read "
            "sensor data, modify device configurations, disrupt services, and potentially "
            "escape to the host filesystem via volume mounts."
        ),
        mitigations=[
            "Remove all non-service users from the docker group",
            "Use rootless Docker or Podman",
            "Require sudo for docker commands (configure sudoers)",
            "Deploy auditd rules to monitor docker binary execution",
            "Alert on docker exec with -u 0/root (rule 100303)",
        ],
    ),
    EMB3DEntry(
        threat_id="EMB3D-SW-002",
        name="OT Service Data Exfiltration via Container Access",
        category="Software",
        asset_type="EdgeX Core Service",
        cwe_ids=["CWE-284", "CWE-200"],
        mitre_attack_ids=["T1005", "T1530"],
        description=(
            "After gaining root access inside an EdgeX container, an attacker can "
            "query the EdgeX REST API locally, read sensor readings, device metadata, "
            "configuration, and secrets. This represents data exfiltration from the "
            "OT/IoT data layer without requiring network credentials."
        ),
        impact=(
            "Access to all sensor readings, device configurations, and potentially "
            "secret store tokens. Enables reconnaissance of the OT environment."
        ),
        mitigations=[
            "Network policies limiting inter-container communication",
            "Secrets management with Vault (already in EdgeX secure mode)",
            "Monitor EdgeX API access patterns for anomalies",
            "Container-level audit logging",
        ],
    ),
    EMB3DEntry(
        threat_id="EMB3D-SW-003",
        name="OT Service Disruption via Container Manipulation",
        category="Software",
        asset_type="EdgeX Container",
        cwe_ids=["CWE-400", "CWE-693"],
        mitre_attack_ids=["T1489", "T1499"],
        description=(
            "An attacker with Docker access can stop, restart, or destroy EdgeX "
            "containers, disrupting OT data collection, device management, and "
            "control functions. In a production OT environment, this could cause "
            "loss of visibility into physical processes."
        ),
        impact=(
            "Loss of OT service availability. Sensor data gaps, device unreachable "
            "states, and potential physical process impact if the EdgeX stack "
            "controls actuators."
        ),
        mitigations=[
            "Container restart policies and watchdog monitoring",
            "Separate Docker daemon for OT containers",
            "Immutable container configuration",
            "Alert on docker stop/restart against edgex containers (rule 100302)",
        ],
    ),
]

# Try to load official data, fall back to static DB
_EMB3D_OFFICIAL: list[EMB3DEntry] = _load_emb3d_data()
_DB_COMBINED = _EMB3D_OFFICIAL + _DB if _EMB3D_OFFICIAL else _DB

# Index by MITRE ATT&CK technique ID
_BY_MITRE: dict[str, list[EMB3DEntry]] = {}
for entry in _DB_COMBINED:
    for mid in entry.mitre_attack_ids:
        _BY_MITRE.setdefault(mid, []).append(entry)
        # Also index by base technique (T1110 covers T1110.001)
        base = mid.split(".")[0]
        if base != mid:
            _BY_MITRE.setdefault(base, []).append(entry)


def map_step(step: AttackStep) -> EMB3DMapping:
    matched: list[EMB3DEntry] = []
    seen_ids: set[str] = set()

    for mid in step.mitre_ids:
        for entry in _BY_MITRE.get(mid, []):
            if entry.threat_id not in seen_ids:
                matched.append(entry)
                seen_ids.add(entry.threat_id)

    # Action-level fallback
    if not matched:
        action = step.event.action
        if "ssh_fail" in action or "brute" in action:
            matched = [_DB[0]]
        elif "ssh" in action:
            matched = [_DB[1]]
        elif "docker" in action:
            matched = [_DB[2]]

    return EMB3DMapping(step=step, entries=matched)


def map_chain(chain: AttackChain) -> list[EMB3DMapping]:
    mappings = [map_step(step) for step in chain.steps]
    print(f"[emb3d-mapper] {sum(len(m.entries) for m in mappings)} EMB3D entries mapped across {len(mappings)} steps")
    return mappings
