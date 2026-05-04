"""
Build the structured prompt for the local LLM reporter.

The prompt includes three layers of context:
  1. Wazuh security events (attack timeline)
  2. EdgeX application logs from the attack window (semantic context)
  3. EMB3D threat mappings and RAG knowledge (OT threat framing)

This multi-layer context is what distinguishes this pipeline from
a simple Wazuh alert summarizer.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from normalizer.schema import AttackChain

MAX_EDGEX_LINES_PER_CONTAINER = 30
MAX_RAG_SNIPPETS = 3


def _severity_label(level: int) -> str:
    if level >= 13: return "CRITICAL"
    if level >= 10: return "HIGH"
    if level >= 7:  return "MEDIUM"
    if level >= 5:  return "LOW"
    return "INFO"


def build_prompt(
    chain: "AttackChain",
    emb3d_mappings: list,
    rag_snippets: list[str],
) -> str:
    lines: list[str] = []

    lines.append("You are a senior OT/ICS security analyst. Analyze the following security incident.")
    lines.append("The target is an EdgeX Foundry edge computing stack running in Docker on an IoT gateway host.")
    lines.append("")

    # ── Section 1: Incident Summary ──
    lines.append("## INCIDENT SUMMARY")
    lines.append(f"Run ID:       {chain.run_id}")
    lines.append(f"Time window:  {chain.start_time.isoformat()} → {chain.end_time.isoformat()}")
    lines.append(f"Attacker IP:  {chain.attacker_ip or 'unknown'}")
    lines.append(f"Target user:  {chain.target_user or 'unknown'}")
    lines.append(f"Target host:  {chain.target_host}")
    lines.append(f"Max severity: {chain.max_severity} ({_severity_label(chain.max_severity)})")
    lines.append("")

    # ── Section 2: Attack Timeline (Wazuh events) ──
    lines.append("## ATTACK TIMELINE (Wazuh Security Events)")
    if chain.steps:
        for step in chain.steps:
            ev = step.event
            lines.append(
                f"[{ev.timestamp.strftime('%H:%M:%S')}] STEP {step.step}: {step.label}"
            )
            lines.append(f"  Rule: {ev.rule_id} | Level: {ev.severity} | Action: {ev.action}")
            lines.append(f"  MITRE: {', '.join(step.mitre_ids)}")
            lines.append(f"  Actor: {ev.actor or 'N/A'} | Resource: {ev.resource or 'N/A'}")
            lines.append(f"  Message: {ev.message}")
            lines.append("")
    else:
        lines.append("  No attack steps detected in this window.")
        lines.append("")

    # ── Section 3: EdgeX Application Context ──
    lines.append("## EDGEX APPLICATION CONTEXT (Container Logs During Attack Window)")
    lines.append("These logs show what the EdgeX services were doing DURING the attack.")
    lines.append("Correlate with the attack timeline above to determine what the attacker accessed.")
    lines.append("")

    edgex_log_count = 0
    if chain.edgex_context:
        for container, log_lines in chain.edgex_context.items():
            if not log_lines:
                continue
            sample = log_lines[:MAX_EDGEX_LINES_PER_CONTAINER]
            lines.append(f"### {container} ({len(log_lines)} lines, showing first {len(sample)}):")
            for log_line in sample:
                lines.append(f"  {log_line[:200]}")
            lines.append("")
            edgex_log_count += len(sample)
    else:
        lines.append("  No EdgeX container logs available for this window.")
        lines.append("  (SSH access to edgex-host may not be configured)")
        lines.append("")

    # ── Section 4: Docker Events ──
    if chain.docker_events:
        from datetime import datetime, timezone as _tz
        lines.append("## DOCKER EVENTS (Container Operations During Attack Window)")
        for ev in chain.docker_events[:15]:
            action = ev.get("Action", "?")
            name = ev.get("Actor", {}).get("Attributes", {}).get("name", "?")
            ts_raw = ev.get("timeNano") or ev.get("time", 0)
            try:
                ts = datetime.fromtimestamp(int(str(ts_raw)[:10]), tz=_tz.utc).strftime("%H:%M:%S")
            except Exception:
                ts = str(ts_raw)
            lines.append(f"  {ts} {action:20s} {name}")
        if len(chain.docker_events) > 15:
            lines.append(f"  ... ({len(chain.docker_events) - 15} more events)")
        lines.append("")

    # ── Section 5: EdgeX Service Health ──
    if chain.edgex_health:
        lines.append("## EDGEX SERVICE HEALTH (At Collection Time)")
        for svc, info in chain.edgex_health.items():
            status = info.get("status", "unknown")
            lines.append(f"  {svc}: {status.upper()}")
        lines.append("")

    # ── Section 6: EMB3D Threat Mappings ──
    lines.append("## EMB3D THREAT MAPPINGS")
    for mapping in emb3d_mappings:
        for entry in mapping.entries:
            lines.append(f"### {entry.threat_id}: {entry.name}")
            lines.append(f"  Category: {entry.category} | Asset: {entry.asset_type}")
            lines.append(f"  CWEs: {', '.join(entry.cwe_ids)}")
            lines.append(f"  Impact: {entry.impact}")
            lines.append(f"  Mitigations:")
            for m in entry.mitigations:
                lines.append(f"    - {m}")
            lines.append("")

    # ── Section 7: Detection Gaps ──
    if chain.detection_gaps:
        lines.append("## DETECTION GAPS IDENTIFIED")
        for gap in chain.detection_gaps:
            lines.append(f"  - {gap}")
        lines.append("")

    # ── Section 8: Background Knowledge (RAG) ──
    if rag_snippets:
        lines.append("## BACKGROUND KNOWLEDGE")
        for snippet in rag_snippets[:MAX_RAG_SNIPPETS]:
            lines.append(f"  {snippet}")
            lines.append("")

    # ── LLM Task Instructions ──
    lines.append("=" * 60)
    lines.append("## YOUR TASK")
    lines.append("Write a concise security incident report. Keep each section to 2-3 sentences maximum.")
    lines.append("")
    lines.append("1. **Executive Summary** — one paragraph")
    lines.append("2. **Attack Chain** — bullet list of steps with timestamps")
    lines.append("3. **EdgeX Impact** — what OT data/services were exposed")
    lines.append("4. **EMB3D Classification** — list TID/MID identifiers that apply")
    lines.append("5. **Detection Gaps** — rules that should have fired but didn't")
    lines.append("6. **Top 3 Mitigations** — most impactful, OT-specific")
    lines.append("7. **Confidence**: X/10")

    return "\n".join(lines)
