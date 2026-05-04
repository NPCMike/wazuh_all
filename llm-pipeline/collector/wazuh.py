"""Collect Wazuh security alerts.

Primary source: local alerts.json on the Wazuh manager.
Fallback: Wazuh REST API (https://<manager>:55000).
"""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import config


def _parse_ts(ts_str: str) -> datetime:
    """Parse Wazuh timestamp into an aware UTC datetime."""
    ts_str = ts_str.replace("Z", "+00:00")
    # Wazuh format: 2026-04-30T16:52:33.899+0000 (no colon in offset)
    if len(ts_str) > 19 and ts_str[-5] in "+-" and ":" not in ts_str[-5:]:
        ts_str = ts_str[:-2] + ":" + ts_str[-2:]
    return datetime.fromisoformat(ts_str)


def collect_from_file(
    since: datetime | None = None,
    until: datetime | None = None,
    alerts_file: Path | None = None,
    rule_ids: list[str] | None = None,
    min_level: int = 3,
    agent_name: str | None = None,
) -> list[dict]:
    """
    Read alerts from /var/ossec/logs/alerts/alerts.json.
    Returns alerts inside the time window, filtered by level and optionally rule_id/agent.

    min_level defaults to 3 so that ssh_success events (rule 5715, level 3) are included.
    agent_name filters to a specific Wazuh agent (e.g. "edgex-host") to exclude manager
    self-monitoring noise.
    """
    path = alerts_file or config.PIPELINE_ALERTS_FILE
    if not path.exists():
        print(f"[wazuh-collector] alerts file not found: {path}", file=sys.stderr)
        return []

    now = datetime.now(timezone.utc)
    since = since or (now - timedelta(hours=2))
    until = until or now

    alerts = []
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue

            ts_str = alert.get("timestamp", "")
            if not ts_str:
                continue
            try:
                ts = _parse_ts(ts_str)
            except ValueError:
                continue

            if ts < since or ts > until:
                continue

            level = alert.get("rule", {}).get("level", 0)
            if level < min_level:
                continue

            if rule_ids:
                rid = str(alert.get("rule", {}).get("id", ""))
                if rid not in rule_ids:
                    continue

            if agent_name:
                name = alert.get("agent", {}).get("name", "")
                if name != agent_name:
                    continue

            alerts.append(alert)

    print(f"[wazuh-collector] {len(alerts)} alerts from file ({since.isoformat()} → {until.isoformat()})")
    return alerts


def collect_via_api(
    since: datetime | None = None,
    until: datetime | None = None,
    min_level: int = 5,
) -> list[dict]:
    """Fetch alerts from the Wazuh REST API (requires requests)."""
    try:
        import requests
        requests.packages.urllib3.disable_warnings()
    except ImportError:
        print("[wazuh-collector] requests not available, skipping API collection", file=sys.stderr)
        return []

    base = f"https://{config.WAZUH_MANAGER_IP}:55000"
    now = datetime.now(timezone.utc)
    since = since or (now - timedelta(hours=2))

    try:
        auth = requests.post(
            f"{base}/security/user/authenticate",
            auth=(config.WAZUH_ADMIN_USER, config.WAZUH_ADMIN_PASS),
            verify=False,
            timeout=10,
        )
        auth.raise_for_status()
        token = auth.json()["data"]["token"]
    except Exception as e:
        print(f"[wazuh-collector] API auth failed: {e}", file=sys.stderr)
        return []

    headers = {"Authorization": f"Bearer {token}"}
    params = {
        "limit": 500,
        "sort": "+timestamp",
        "q": f"rule.level>={min_level}",
    }

    try:
        resp = requests.get(
            f"{base}/security/events",
            headers=headers,
            params=params,
            verify=False,
            timeout=30,
        )
        resp.raise_for_status()
        items = resp.json().get("data", {}).get("items", [])
        print(f"[wazuh-collector] {len(items)} alerts from API")
        return items
    except Exception as e:
        print(f"[wazuh-collector] API query failed: {e}", file=sys.stderr)
        return []
