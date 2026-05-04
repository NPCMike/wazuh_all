#!/usr/bin/env python3
"""
LLM Pipeline Main Entry Point

Orchestrates the full security analysis pipeline:
  1. Collect Wazuh alerts
  2. Collect EdgeX logs (if SSH available)
  3. Normalize events
  4. Correlate into AttackChain
  5. Map to EMB3D threats
  6. Retrieve RAG context
  7. Generate report (LLM or structured)

Usage:
    python pipeline.py --run-id RUN-001
    python pipeline.py --run-id RUN-001 --use-llm
    python pipeline.py --run-id RUN-001 --since 2026-04-30T16:00:00 --until 2026-04-30T17:00:00
"""
import argparse
import json
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

# Add parent to path for imports
sys.path.insert(0, str(Path(__file__).parent))

import config
from collector import wazuh as wazuh_collector
from collector import edgex as edgex_collector
from normalizer import normalizer
from normalizer.schema import SourceType
from correlator import correlator
from emb3d_mapper import emb3d_mapper
from rag import retriever
from reporter import reporter, prompt_builder


def load_mock_alerts() -> list[dict]:
    """
    Load mock Wazuh alerts for testing when real Wazuh is unavailable.
    Based on scenario-1-2-run-001.md and scenario-3-run-001.md
    """
    base_time = datetime(2026, 4, 30, 16, 52, 33, tzinfo=timezone.utc)
    
    alerts = [
        # SSH brute force attempts (multiple failed logins)
        {
            "timestamp": "2026-04-30T16:52:33.899+0000",
            "rule": {"id": "5760", "level": 5, "description": "sshd: authentication failed", "groups": ["authentication_failed", "sshd"]},
            "agent": {"name": "edgex-host", "ip": "192.168.68.129"},
            "data": {"srcip": "192.168.68.130", "dstip": "192.168.68.129"},
            "full_log": "Failed password for invalid user edgex from 192.168.68.130 port 22 ssh2",
        },
        {
            "timestamp": "2026-04-30T16:52:34.012+0000",
            "rule": {"id": "5760", "level": 5, "description": "sshd: authentication failed", "groups": ["authentication_failed", "sshd"]},
            "agent": {"name": "edgex-host", "ip": "192.168.68.129"},
            "data": {"srcip": "192.168.68.130", "dstip": "192.168.68.129"},
            "full_log": "Failed password for invalid user edgex from 192.168.68.130 port 22 ssh2",
        },
        {
            "timestamp": "2026-04-30T16:52:34.123+0000",
            "rule": {"id": "5760", "level": 5, "description": "sshd: authentication failed", "groups": ["authentication_failed", "sshd"]},
            "agent": {"name": "edgex-host", "ip": "192.168.68.129"},
            "data": {"srcip": "192.168.68.130", "dstip": "192.168.68.129"},
            "full_log": "Failed password for invalid user edgex from 192.168.68.130 port 22 ssh2",
        },
        # SSH brute force detected by Wazuh
        {
            "timestamp": "2026-04-30T16:52:34.500+0000",
            "rule": {"id": "100102", "level": 12, "description": "SSH brute force against edgex account from 192.168.68.130 — target is docker group member", "groups": ["ssh_bruteforce"], "mitre": {"id": ["T1110.001"]}},
            "agent": {"name": "edgex-host", "ip": "192.168.68.129"},
            "data": {"srcip": "192.168.68.130", "dstip": "192.168.68.129"},
            "full_log": "SSH brute force attack detected from 192.168.68.130 against edgex account",
        },
        # Successful SSH login
        {
            "timestamp": "2026-04-30T16:52:35.100+0000",
            "rule": {"id": "5715", "level": 3, "description": "sshd: authentication success", "groups": ["authentication_success", "sshd"]},
            "agent": {"name": "edgex-host", "ip": "192.168.68.129"},
            "data": {"srcip": "192.168.68.130", "dstip": "192.168.68.129"},
            "full_log": "Accepted password for edgex from 192.168.68.130 port 22 ssh2",
        },
        # SSH session opened
        {
            "timestamp": "2026-04-30T16:52:35.200+0000",
            "rule": {"id": "5716", "level": 3, "description": "sshd: session opened", "groups": ["session", "sshd"]},
            "agent": {"name": "edgex-host", "ip": "192.168.68.129"},
            "data": {"srcip": "192.168.68.130"},
            "full_log": "session opened for user edgex by (uid=0)",
        },
        # Docker exec detected (Scenario 3)
        {
            "timestamp": "2026-04-30T16:52:36.000+0000",
            "rule": {"id": "100301", "level": 14, "description": "Docker exec via docker group - privilege escalation path", "groups": ["docker_abuse"], "mitre": {"id": ["T1611", "T1059"]}},
            "agent": {"name": "edgex-host", "ip": "192.168.68.129"},
            "data": {
                "srcip": "192.168.68.130",
                "audit": {
                    "auid": "edgex",
                    "execve": {"a0": "docker", "a1": "exec", "a2": "-u", "a3": "0", "a4": "-it", "a5": "edgex-core-data", "a6": "/bin/sh", "argc": 7}
                }
            },
            "full_log": "docker exec -u 0 -it edgex-core-data /bin/sh executed by edgex user",
        },
        # Docker exec as root confirmed
        {
            "timestamp": "2026-04-30T16:52:36.500+0000",
            "rule": {"id": "100303", "level": 15, "description": "docker exec -u 0 (root) confirmed inside EdgeX container", "groups": ["docker_abuse", "root_privilege"], "mitre": {"id": ["T1611", "T1078"]}},
            "agent": {"name": "edgex-host", "ip": "192.168.68.129"},
            "data": {
                "srcip": "192.168.68.130",
                "audit": {
                    "auid": "edgex",
                    "execve": {"a0": "id", "argc": 1}
                }
            },
            "full_log": "uid=0(root) gid=0(root) groups=0(root) inside edgex-core-data container",
        },
    ]
    
    return alerts


def run_pipeline(
    run_id: str = "manual",
    since: datetime | None = None,
    until: datetime | None = None,
    use_llm: bool = False,
    mock_data: bool = True,
    output_dir: Path | None = None,
    agent_name: str | None = None,
) -> dict:
    """
    Execute the full LLM pipeline.
    
    Returns a dict with:
      - chain: AttackChain object
      - emb3d_mappings: list of EMB3DMapping
      - rag_snippets: list of RAG context strings
      - report: generated report string
    """
    output_dir = output_dir or config.PIPELINE_OUTPUT_DIR
    output_dir.mkdir(parents=True, exist_ok=True)
    
    now = datetime.now(timezone.utc)
    since = since or (now - timedelta(hours=2))
    until = until or now
    # For real data, default agent_name to edgex-host to exclude manager self-events
    if not mock_data and agent_name is None:
        agent_name = "edgex-host"
    
    print(f"[pipeline] Starting pipeline for run_id={run_id}")
    print(f"[pipeline] Time window: {since} → {until}")
    
    # ── Step 1: Collect Wazuh alerts ──
    print("[pipeline] Step 1: Collecting Wazuh alerts...")
    if mock_data:
        alerts = load_mock_alerts()
        print(f"[pipeline]   Using {len(alerts)} mock alerts (test mode)")
    else:
        alerts = wazuh_collector.collect_from_file(since=since, until=until, agent_name=agent_name)
        print(f"[pipeline]   Collected {len(alerts)} alerts from Wazuh (agent={agent_name or 'all'})")
    
    if not alerts:
        print("[pipeline] WARNING: No alerts collected!", file=sys.stderr)
        alerts = []
    
    # ── Step 2: Collect EdgeX logs (if available) ──
    print("[pipeline] Step 2: Collecting EdgeX logs...")
    edgex_raw: dict = {
        "available": False,
        "container_logs": {},
        "docker_events": [],
        "service_health": {},
    }
    try:
        collector = edgex_collector.EdgeXCollector()
        edgex_raw = collector.collect_all(since=since, until=until)
        if edgex_raw.get("available"):
            container_logs = edgex_raw.get("container_logs", {})
            docker_events = edgex_raw.get("docker_events", [])
            print(
                f"[pipeline]   Collected logs from {len(container_logs)} EdgeX containers "
                f"and {len(docker_events)} Docker events"
            )
        else:
            print("[pipeline]   EdgeX host not reachable, using empty context")
    except Exception as e:
        print(f"[pipeline]   EdgeX collection skipped: {e}")
    
    # ── Step 3: Normalize events ──
    print("[pipeline] Step 3: Normalizing events...")
    normalized = normalizer.normalize_all(
        wazuh_alerts=alerts,
        edgex_data=edgex_raw,
        target_host=config.EDGEX_HOST_IP,
    )
    print(f"[pipeline]   Normalized {len(normalized)} events")
    
    # ── Step 4: Correlate into AttackChain ──
    print("[pipeline] Step 4: Correlating events into AttackChain...")
    chain = correlator.correlate(normalized, edgex_raw, run_id=run_id)
    print(f"[pipeline]   Attack chain: {len(chain.steps)} steps, max_severity={chain.max_severity}")
    if chain.detection_gaps:
        print(f"[pipeline]   Detection gaps: {chain.detection_gaps}")
    
    # ── Step 5: Map to EMB3D threats ──
    print("[pipeline] Step 5: Mapping to EMB3D threats...")
    emb3d_mappings = emb3d_mapper.map_chain(chain)
    print(f"[pipeline]   Generated {len(emb3d_mappings)} EMB3D mappings")
    
    # ── Step 6: Retrieve RAG context ──
    print("[pipeline] Step 6: Retrieving RAG context...")
    rag_keywords = []
    for step in chain.steps:
        rag_keywords.extend([step.label, step.event.action])
    rag_snippets = retriever.retrieve(rag_keywords[:5])
    print(f"[pipeline]   Retrieved {len(rag_snippets)} RAG snippets")
    
    # ── Step 7: Generate report ──
    print("[pipeline] Step 7: Generating report...")
    output_path = output_dir / f"{run_id}_report.md"
    
    if use_llm:
        prompt = prompt_builder.build_prompt(chain, emb3d_mappings, rag_snippets)
        report = reporter.generate_report(chain, emb3d_mappings, rag_snippets, prompt, output_path=output_path, force_structured=False)
        print(f"[pipeline]   Generated LLM report ({len(report)} chars)")
    else:
        prompt = prompt_builder.build_prompt(chain, emb3d_mappings, rag_snippets)
        report = reporter.generate_report(chain, emb3d_mappings, rag_snippets, prompt, output_path=output_path, force_structured=True)
        print(f"[pipeline]   Generated structured report ({len(report)} chars)")
    
    # ── Save output ──
    # Note: report is already saved by reporter.generate_report via output_path
    # Also save the chain as JSON for debugging
    chain_file = output_dir / f"{run_id}_chain.json"
    chain_data = {
        "run_id": chain.run_id,
        "start_time": chain.start_time.isoformat(),
        "end_time": chain.end_time.isoformat(),
        "attacker_ip": chain.attacker_ip,
        "target_user": chain.target_user,
        "target_host": chain.target_host,
        "max_severity": chain.max_severity,
        "steps": [
            {
                "step": s.step,
                "label": s.label,
                "mitre_ids": s.mitre_ids,
                "event": {
                    "event_id": s.event.event_id,
                    "timestamp": s.event.timestamp.isoformat(),
                    "action": s.event.action,
                    "severity": s.event.severity,
                    "actor": s.event.actor,
                }
            }
            for s in chain.steps
        ],
        "detection_gaps": chain.detection_gaps,
    }
    chain_file.write_text(json.dumps(chain_data, indent=2))
    print(f"[pipeline] Chain data saved to: {chain_file}")
    
    return {
        "chain": chain,
        "emb3d_mappings": emb3d_mappings,
        "rag_snippets": rag_snippets,
        "report": report,
    }


def main():
    parser = argparse.ArgumentParser(description="Run the LLM security analysis pipeline")
    parser.add_argument("--run-id", default="manual", help="Run identifier (e.g., RUN-001)")
    parser.add_argument("--since", type=str, help="Start time (ISO format, e.g. 2026-04-30T16:00:00)")
    parser.add_argument("--until", type=str, help="End time (ISO format)")
    parser.add_argument("--hours", type=float, default=None, help="Look back N hours from now (overrides --since/--until)")
    parser.add_argument("--agent", type=str, default=None, help="Filter Wazuh alerts by agent name (default: edgex-host for --no-mock)")
    parser.add_argument("--use-llm", action="store_true", help="Use Ollama LLM for report generation")
    parser.add_argument("--no-mock", action="store_true", help="Use real Wazuh data (not mock)")
    parser.add_argument("--output-dir", type=str, help="Output directory for reports")

    args = parser.parse_args()

    now = datetime.now(timezone.utc)
    if args.hours is not None:
        since = now - timedelta(hours=args.hours)
        until = now
    else:
        since = datetime.fromisoformat(args.since).replace(tzinfo=timezone.utc) if args.since else None
        until = datetime.fromisoformat(args.until).replace(tzinfo=timezone.utc) if args.until else None

    output_dir = Path(args.output_dir) if args.output_dir else None

    result = run_pipeline(
        run_id=args.run_id,
        since=since,
        until=until,
        use_llm=args.use_llm,
        mock_data=not args.no_mock,
        output_dir=output_dir,
        agent_name=args.agent,
    )
    
    print("\n" + "="*60)
    print("PIPELINE COMPLETE")
    print("="*60)
    print(f"Run ID:     {result['chain'].run_id}")
    print(f"Steps:      {len(result['chain'].steps)}")
    print(f"Severity:   {result['chain'].max_severity}")
    print(f"Attacker:   {result['chain'].attacker_ip}")
    print(f"Target:     {result['chain'].target_user}@{result['chain'].target_host}")
    if result['chain'].detection_gaps:
        print(f"Gaps:       {len(result['chain'].detection_gaps)} detected")
    print("="*60)


if __name__ == "__main__":
    main()
