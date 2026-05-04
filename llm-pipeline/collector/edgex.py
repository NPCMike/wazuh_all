"""Collect EdgeX application logs and service health via SSH to edgex-host.

This is the key differentiator: while Wazuh captures security events,
this collector captures what EdgeX services were doing DURING the attack window.
That application-layer context is what enables semantic analysis.
"""
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import config


class EdgeXCollector:
    def __init__(
        self,
        host: str | None = None,
        user: str | None = None,
        key_file: str | None = None,
    ):
        self.host = host or config.EDGEX_HOST_IP
        self.user = user or config.EDGEX_SSH_USER
        self.key_file = key_file or config.EDGEX_SSH_KEY

    def _ssh(self, command: str, timeout: int = 30) -> tuple[str, str, int]:
        """Run a command on edgex-host via SSH. Returns (stdout, stderr, returncode)."""
        args = [
            "ssh",
            "-i", self.key_file,
            "-o", "StrictHostKeyChecking=no",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            f"{self.user}@{self.host}",
            command,
        ]
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode

    def is_reachable(self) -> bool:
        """Check if edgex-host SSH is available with the configured key."""
        _, _, rc = self._ssh("echo ok")
        if rc != 0:
            print(
                f"[edgex-collector] SSH to {self.user}@{self.host} failed. "
                f"Run: bash scripts/setup-pipeline-ssh.sh",
                file=sys.stderr,
            )
        return rc == 0

    def collect_container_logs(
        self,
        containers: list[str] | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> dict[str, list[str]]:
        """
        Fetch docker logs for each EdgeX container from within the attack time window.
        Returns dict: container_name → list of log lines.

        This is the semantic context layer: by aligning these logs with Wazuh alert
        timestamps, the correlator can answer "what was EdgeX doing when the attacker
        ran docker exec?".
        """
        containers = containers or config.EDGEX_CONTAINERS
        now = datetime.now(timezone.utc)
        since = since or (now - timedelta(hours=2))

        # docker --since accepts Unix timestamp
        since_ts = int(since.timestamp())
        until_ts = int((until or now).timestamp())

        results: dict[str, list[str]] = {}
        for cname in containers:
            cmd = (
                f"docker logs {cname} --timestamps "
                f"--since {since_ts} --until {until_ts} 2>&1 || true"
            )
            stdout, _, rc = self._ssh(cmd)
            lines = [l for l in stdout.splitlines() if l.strip()]
            results[cname] = lines
            if lines:
                print(f"[edgex-collector] {cname}: {len(lines)} log lines")

        return results

    def collect_docker_events(
        self,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[dict]:
        """
        Fetch Docker daemon events from the attack window.
        Returns list of parsed Docker event dicts.
        """
        now = datetime.now(timezone.utc)
        since = since or (now - timedelta(hours=2))
        since_ts = int(since.timestamp())
        until_ts = int((until or now).timestamp())

        cmd = (
            f"docker events --format '{{{{json .}}}}' "
            f"--since {since_ts} --until {until_ts} 2>&1 || true"
        )
        stdout, _, _ = self._ssh(cmd, timeout=15)

        events = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue

        print(f"[edgex-collector] {len(events)} docker events")
        return events

    def collect_service_health(self) -> dict[str, dict]:
        """
        Call EdgeX REST /api/v3/ping on each core service via SSH exec + curl.
        Returns dict: service_name → {"status": "up"|"down", "response": ...}

        EdgeX ports are bound to 127.0.0.1 on edgex-host, so SSH exec is the
        only way to reach them from the manager.
        """
        results: dict[str, dict] = {}
        for svc, port in config.EDGEX_SERVICES.items():
            cmd = f"curl -s -m 3 http://localhost:{port}/api/v3/ping 2>&1 || echo 'unreachable'"
            stdout, _, _ = self._ssh(cmd)
            text = stdout.strip()
            try:
                payload = json.loads(text)
                status = "up" if payload.get("apiVersion") else "unknown"
            except json.JSONDecodeError:
                status = "down" if "unreachable" in text else "unknown"
                payload = {"raw": text}
            results[svc] = {"status": status, "response": payload}
            print(f"[edgex-collector] {svc}: {status}")

        return results

    def collect_all(
        self,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> dict:
        """Run all collectors and return a combined payload."""
        if not self.is_reachable():
            return {
                "available": False,
                "container_logs": {},
                "docker_events": [],
                "service_health": {},
            }

        return {
            "available": True,
            "container_logs": self.collect_container_logs(since=since, until=until),
            "docker_events": self.collect_docker_events(since=since, until=until),
            "service_health": self.collect_service_health(),
        }
