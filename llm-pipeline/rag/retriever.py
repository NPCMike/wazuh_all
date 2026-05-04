"""
RAG retriever: keyword-based context retrieval from the EMB3D knowledge base
and EdgeX architecture knowledge.

This gives the LLM curated factual snippets about the threat model and
EdgeX architecture to ground its report, preventing hallucination.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

# ── EdgeX architecture knowledge base ─────────────────────────────────────────

EDGEX_KNOWLEDGE: list[dict] = [
    {
        "topic": "edgex-architecture",
        "keywords": ["edgex", "architecture", "core-data", "core-metadata", "core-command"],
        "content": (
            "EdgeX Foundry is an open-source IoT/OT edge computing framework. "
            "The secure baseline runs as Docker containers. Key services: "
            "core-data (sensor readings storage), core-metadata (device registry), "
            "core-command (device control), core-keeper (configuration registry). "
            "In secure mode, services communicate via a secret store (Vault) and "
            "mutual TLS. All ports are bound to 127.0.0.1 by default."
        ),
    },
    {
        "topic": "docker-group-risk",
        "keywords": ["docker", "group", "root", "privilege", "escalation", "socket"],
        "content": (
            "Membership in the 'docker' group is functionally equivalent to root "
            "on the host. Any user in this group can: (1) exec into any container "
            "as uid=0 without sudo, (2) mount the host filesystem via -v /:/host, "
            "(3) run privileged containers, (4) read all container data and secrets. "
            "This is a documented Linux privilege escalation path (CWE-250)."
        ),
    },
    {
        "topic": "edgex-attack-surface",
        "keywords": ["attack", "surface", "ssh", "port", "exposure", "brute"],
        "content": (
            "In this lab, the EdgeX host exposes SSH (:22) as the primary attack surface. "
            "EdgeX services are on localhost only. The attacker path is: "
            "SSH brute force → edgex user account → docker group → docker exec -u 0 → "
            "root inside EdgeX container → data exfiltration or service disruption."
        ),
    },
    {
        "topic": "wazuh-detection",
        "keywords": ["wazuh", "rule", "detect", "alert", "brute", "auditd"],
        "content": (
            "Wazuh custom rules for this lab: "
            "100102 (level 12): SSH brute force against edgex account. "
            "100201 (level 15): Successful login after brute force — requires prior 100102. "
            "100301 (level 14): Docker exec via auditd (no sudo). "
            "100303 (level 15): docker exec -u 0/root — CRITICAL. "
            "100203 (level 15): Full chain SSH→Docker→ROOT (requires 100201 + docker event)."
        ),
    },
    {
        "topic": "emb3d-framework",
        "keywords": ["emb3d", "threat", "model", "ot", "ics", "embedded"],
        "content": (
            "EMB3D (Embedded and Mobile Threat Database) is a threat framework for "
            "embedded/OT/IoT systems, analogous to MITRE ATT&CK but focused on "
            "device-level and control-plane threats. It maps to CWE weaknesses and "
            "provides device-specific mitigations. Categories include: Network threats "
            "(credential attacks, protocol abuse), Software threats (container escapes, "
            "firmware tampering), and Physical threats (hardware access)."
        ),
    },
    {
        "topic": "detection-gap-parallel-brute",
        "keywords": ["race", "condition", "parallel", "hydra", "100201", "gap"],
        "content": (
            "Known detection gap: when Hydra runs N parallel tasks against a short wordlist "
            "of N passwords, all attempts are simultaneous. The correct password may be "
            "accepted BEFORE enough failures accumulate to trigger the brute-force rule "
            "(100102). This causes rule 100201 (post-brute-force success) to not fire. "
            "Mitigation: use hydra -t 1 for serial testing, or reduce the failure "
            "threshold in the Wazuh rule."
        ),
    },
]


def retrieve(query_terms: list[str], top_k: int = 3) -> list[str]:
    """
    Keyword-based retrieval from the knowledge base.
    Returns the top_k most relevant content snippets.
    """
    query_lower = {t.lower() for t in query_terms}
    scored: list[tuple[int, dict]] = []

    for entry in EDGEX_KNOWLEDGE:
        score = sum(1 for kw in entry["keywords"] if kw in query_lower)
        # Also match partial terms
        for term in query_lower:
            for kw in entry["keywords"]:
                if term in kw or kw in term:
                    score += 1
        if score > 0:
            scored.append((score, entry))

    scored.sort(key=lambda x: x[0], reverse=True)
    results = [entry["content"] for _, entry in scored[:top_k]]
    print(f"[rag] retrieved {len(results)} context snippets for {query_terms}")
    return results


def retrieve_for_chain(chain) -> list[str]:
    """Extract query terms from an AttackChain and retrieve relevant context."""
    terms = []
    for step in chain.steps:
        terms.extend(step.mitre_ids)
        terms.append(step.event.action)
        if step.event.resource:
            terms.append(step.event.resource)
    terms += ["edgex", "docker", "wazuh"]
    if chain.detection_gaps:
        terms += ["gap", "race", "parallel"]
    return retrieve(list(set(terms)))
