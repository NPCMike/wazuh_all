"""
Generate the final incident report.

Tries Ollama first. If unavailable, generates a structured Markdown report
directly from the pipeline data — no LLM required.
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import config
from normalizer.schema import AttackChain


def _severity_label(level: int) -> str:
    if level >= 13: return "CRITICAL"
    if level >= 10: return "HIGH"
    if level >= 7:  return "MEDIUM"
    if level >= 5:  return "LOW"
    return "INFO"


def _try_ollama(prompt: str) -> str | None:
    """Attempt to call Ollama. Returns None if unavailable."""
    try:
        import requests
    except ImportError:
        return None

    try:
        resp = requests.post(
            f"{config.OLLAMA_URL}/api/generate",
            json={
                "model": config.OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False,
                "think": False,       # disable thinking mode for qwen3 and compatible models
                "options": {
                    "num_predict": 800,   # cap output tokens — main speedup on CPU
                },
            },
            timeout=120,              # 2-minute hard limit; fall back to structured report on timeout
        )
        resp.raise_for_status()
        data = resp.json()
        # `response` holds the visible output; `thinking` is chain-of-thought (ignored here)
        text = data.get("response", "").strip()
        if not text:
            print("[reporter] Ollama returned empty response", file=sys.stderr)
            return None
        return text
    except Exception as e:
        print(f"[reporter] Ollama unavailable ({e}), using structured report", file=sys.stderr)
        return None


def _structured_report(chain: "AttackChain", emb3d_mappings: list, prompt: str) -> str:
    """
    Generate a structured Markdown report without LLM.
    This is the baseline output when no local LLM is available.
    """
    now = datetime.now(timezone.utc)
    sev_label = _severity_label(chain.max_severity)
    lines: list[str] = []

    lines.append(f"# Security Incident Report — {chain.run_id}")
    lines.append(f"Generated: {now.strftime('%Y-%m-%d %H:%M:%S UTC')} | Severity: {sev_label} (level {chain.max_severity})")
    lines.append("")

    # Executive Summary
    lines.append("## Executive Summary")
    attacker = chain.attacker_ip or "unknown attacker"
    target = chain.target_user or "unknown user"
    n_steps = len(chain.steps)
    edgex_containers = [c for c, ls in chain.edgex_context.items() if ls]
    lines.append(
        f"A {sev_label}-severity attack was detected originating from {attacker} "
        f"against EdgeX host {chain.target_host}. "
        f"The attack progressed through {n_steps} identified steps. "
    )
    if edgex_containers:
        lines.append(
            f"EdgeX application logs from {len(edgex_containers)} containers "
            f"({', '.join(edgex_containers[:3])}) provide semantic context for the attack window."
        )
    if chain.detection_gaps:
        lines.append(f"**{len(chain.detection_gaps)} detection gap(s) identified.**")
    lines.append("")

    # Attack Chain
    lines.append("## Attack Chain")
    lines.append(f"Window: `{chain.start_time.isoformat()}` → `{chain.end_time.isoformat()}`")
    lines.append("")
    if chain.steps:
        lines.append("| Step | Time | Action | Rule | Level | Actor | Resource |")
        lines.append("|------|------|--------|------|-------|-------|----------|")
        for step in chain.steps:
            ev = step.event
            ts = ev.timestamp.strftime("%H:%M:%S")
            lines.append(
                f"| {step.step} | {ts} | {step.label} | {ev.rule_id} | {ev.severity} "
                f"| {ev.actor or '-'} | {ev.resource or '-'} |"
            )
    else:
        lines.append("*No attack steps identified in this window.*")
    lines.append("")

    # EdgeX Impact Assessment
    lines.append("## EdgeX Application-Layer Impact")
    lines.append(
        "> *This section uses EdgeX container logs and Docker daemon events to assess "
        "what happened at the application layer during the attack.*"
    )
    lines.append("")
    if edgex_containers:
        for container in edgex_containers:
            log_lines = chain.edgex_context[container]
            lines.append(f"### {container}")
            lines.append(f"{len(log_lines)} log lines during attack window:")
            lines.append("```")
            for line in log_lines[:15]:
                lines.append(f"  {line[:180]}")
            if len(log_lines) > 15:
                lines.append(f"  ... ({len(log_lines) - 15} more lines)")
            lines.append("```")
            lines.append("")
    else:
        lines.append("*No EdgeX container application logs in this window.*")
        lines.append("")

    # Docker events (always show when available — captures exec/stop/start)
    if chain.docker_events:
        lines.append("### Docker Daemon Events")
        lines.append(f"{len(chain.docker_events)} Docker events in attack window:")
        lines.append("```")
        for ev in chain.docker_events[:20]:
            action = ev.get("Action", "?")
            actor = ev.get("Actor", {}).get("Attributes", {}).get("name", ev.get("id", "")[:12])
            ts_ns = ev.get("timeNano") or ev.get("time", 0)
            ts = datetime.fromtimestamp(int(str(ts_ns)[:10]), tz=timezone.utc).strftime("%H:%M:%S")
            lines.append(f"  {ts}  {action:20s}  {actor}")
        if len(chain.docker_events) > 20:
            lines.append(f"  ... ({len(chain.docker_events) - 20} more events)")
        lines.append("```")
        lines.append("")

    # Service health
    if chain.edgex_health:
        lines.append("### EdgeX Service Health at Collection Time")
        lines.append("| Service | Status |")
        lines.append("|---------|--------|")
        for svc, info in chain.edgex_health.items():
            lines.append(f"| {svc} | {info.get('status', 'unknown').upper()} |")
        lines.append("")

    # EMB3D Mappings
    lines.append("## EMB3D Threat Classification")
    seen_entries: set[str] = set()
    for mapping in emb3d_mappings:
        for entry in mapping.entries:
            if entry.threat_id in seen_entries:
                continue
            seen_entries.add(entry.threat_id)
            lines.append(f"### {entry.threat_id}: {entry.name}")
            lines.append(f"- **Category**: {entry.category}")
            lines.append(f"- **Asset**: {entry.asset_type}")
            if entry.property_ids:
                lines.append(f"- **Device Properties (PID)**: {', '.join(entry.property_ids)}")
            lines.append(f"- **MITRE ATT&CK**: {', '.join(entry.mitre_attack_ids) if entry.mitre_attack_ids else '-'}")
            lines.append(f"- **CWEs**: {', '.join(entry.cwe_ids) if entry.cwe_ids else '-'}")
            lines.append(f"- **Impact**: {entry.impact}")
            lines.append("- **Mitigations** (MID: name):")
            for m in entry.mitigations:
                lines.append(f"  - {m}")
            lines.append("")

    # Detection Assessment
    lines.append("## Detection Assessment")
    if chain.steps:
        lines.append("| Rule | Level | Fired | Description |")
        lines.append("|------|-------|-------|-------------|")
        for step in chain.steps:
            ev = step.event
            lines.append(f"| {ev.rule_id} | {ev.severity} | ✅ | {ev.message} |")
    if chain.detection_gaps:
        lines.append("")
        lines.append("### Detection Gaps")
        for gap in chain.detection_gaps:
            lines.append(f"- ⚠️ {gap}")
    lines.append("")

    # Raw prompt section (for LLM when available)
    lines.append("---")
    lines.append("*Report generated by EdgeX LLM Pipeline — structured mode (no LLM).*")
    lines.append(f"*To enable LLM narrative: install Ollama and run `ollama pull {config.OLLAMA_MODEL}`.*")

    return "\n".join(lines)


def generate_report(
    chain: "AttackChain",
    emb3d_mappings: list,
    rag_snippets: list[str],
    prompt: str,
    output_path: Path | None = None,
    force_structured: bool = False,
) -> str:
    """Generate report via Ollama or structured fallback, then save to file."""
    llm_output = None
    if not force_structured:
        llm_output = _try_ollama(prompt)

    if llm_output:
        report = f"# Security Incident Report — {chain.run_id} (LLM)\n\n{llm_output}"
    else:
        report = _structured_report(chain, emb3d_mappings, prompt)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report)
        print(f"[reporter] report saved to {output_path}")

    return report
