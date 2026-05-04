#!/usr/bin/env python3
"""
EMB3D Data Downloader and Preprocessor

Downloads the official EMB3D STIX 2.0 database and preprocesses it
into a format suitable for the LLM pipeline.

Usage:
    python3 download_emb3d.py          # Download and process
    python3 download_emb3d.py --force  # Force re-download
"""
import argparse
import json
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlretrieve

# Configuration
EMB3D_URL = "https://emb3d.mitre.org/assets/emb3d-stix-2.0.1.json"
EMB3D_VERSION = "2.0.1"
CACHE_DIR = Path(__file__).parent / "data"
PROCESSED_FILE = CACHE_DIR / "emb3d_processed.json"


def download_emb3d(force: bool = False) -> dict:
    """Download EMB3D STIX data from official source."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    
    source_file = CACHE_DIR / "emb3d_stix.json"
    
    if source_file.exists() and not force:
        print(f"[emb3d] Using cached file: {source_file}")
        with open(source_file) as f:
            return json.load(f)
    
    print(f"[emb3d] Downloading from {EMB3D_URL}...")
    try:
        urlretrieve(EMB3D_URL, source_file)
        print(f"[emb3d] Downloaded to: {source_file}")
        
        with open(source_file) as f:
            return json.load(f)
    except Exception as e:
        print(f"[emb3d] Download failed: {e}", file=sys.stderr)
        if source_file.exists():
            print(f"[emb3d] Using existing file despite error")
            with open(source_file) as f:
                return json.load(f)
        raise


def preprocess_emb3d(data: dict) -> dict:
    """Preprocess EMB3D STIX data into pipeline-friendly format."""
    print("[emb3d] Preprocessing data...")

    threats = {}
    mitigations = {}
    properties = {}
    threat_stix_to_emb3d = {}
    mitigation_stix_to_emb3d = {}
    property_stix_to_emb3d = {}
    mitigates_rels = []
    relates_to_rels = []   # property -> threat

    for obj in data.get("objects", []):
        obj_type = obj.get("type")

        # Process vulnerabilities (threats)
        if obj_type == "vulnerability":
            threat_id = obj.get("x_mitre_emb3d_threat_id", "")
            if not threat_id:
                continue
            threat_stix_to_emb3d[obj.get("id", "")] = threat_id

            cwe_text = obj.get("x_mitre_emb3d_threat_CWEs", "")
            cwe_ids = re.findall(r"CWE-\d+", cwe_text) if cwe_text else []

            threats[threat_id] = {
                "id": threat_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "category": obj.get("x_mitre_emb3d_threat_category", "unknown"),
                "cwe_ids": cwe_ids,
                "mitre_ids": _extract_mitre_ids(obj),
                "maturity": obj.get("x_mitre_emb3d_threat_maturity", ""),
                "impact": _extract_impact(obj.get("description", "")),
                "property_ids": [],  # filled in after relations pass
            }

        # Process course-of-action (mitigations)
        elif obj_type == "course-of-action":
            mitigation_id = obj.get("x_mitre_emb3d_mitigation_id", "")
            if not mitigation_id:
                continue
            mitigation_stix_to_emb3d[obj.get("id", "")] = mitigation_id

            mitigations[mitigation_id] = {
                "id": mitigation_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "maturity": obj.get("x_mitre_emb3d_mitigation_maturity", ""),
            }

        # Process device properties (PID-xxx)
        elif obj_type == "x-mitre-emb3d-property":
            property_id = obj.get("x_mitre_emb3d_property_id", "")
            if not property_id:
                continue
            property_stix_to_emb3d[obj.get("id", "")] = property_id

            properties[property_id] = {
                "id": property_id,
                "name": obj.get("name", ""),
                "category": obj.get("category", ""),
                "is_subproperty": obj.get("is_subproperty", False),
            }

        # Process relationships
        elif obj_type == "relationship":
            rel_type = obj.get("relationship_type")
            if rel_type == "mitigates":
                mitigates_rels.append({
                    "mitigation_ref": obj.get("source_ref", ""),
                    "threat_ref": obj.get("target_ref", ""),
                })
            elif rel_type == "relates-to":
                relates_to_rels.append({
                    "source_ref": obj.get("source_ref", ""),
                    "target_ref": obj.get("target_ref", ""),
                })

    # Build threat -> mitigations mapping
    for rel in mitigates_rels:
        tid = threat_stix_to_emb3d.get(rel["threat_ref"])
        mid = mitigation_stix_to_emb3d.get(rel["mitigation_ref"])
        if not tid or not mid or mid not in mitigations:
            continue
        threats[tid].setdefault("mitigations", [])
        m = mitigations[mid]
        threats[tid]["mitigations"].append({"id": m["id"], "name": m["name"], "description": m["description"]})

    # Build property -> threat mapping (relates-to: property → threat)
    for rel in relates_to_rels:
        pid = property_stix_to_emb3d.get(rel["source_ref"])
        tid = threat_stix_to_emb3d.get(rel["target_ref"])
        if pid and tid and tid in threats:
            if pid not in threats[tid]["property_ids"]:
                threats[tid]["property_ids"].append(pid)

    result = {
        "version": EMB3D_VERSION,
        "processed_at": datetime.now(timezone.utc).isoformat(),
        "threats": threats,
        "mitigations": mitigations,
        "properties": properties,
        "relationship_count": len(mitigates_rels) + len(relates_to_rels),
    }

    print(f"[emb3d] Processed {len(threats)} threats, {len(mitigations)} mitigations, {len(properties)} properties")

    return result


def _extract_mitre_ids(obj: dict) -> list[str]:
    """Extract ATT&CK technique IDs from EMB3D references and evidence text."""
    text_parts = []
    for ref in obj.get("external_references", []):
        text_parts.append(ref.get("external_id", ""))
        text_parts.append(ref.get("url", ""))
        text_parts.append(ref.get("description", ""))
    text_parts.append(obj.get("x_mitre_emb3d_threat_evidence", ""))
    text = "\n".join(part for part in text_parts if part)

    technique_url_ids = [
        f"{base}.{subtech}"
        for base, subtech in re.findall(r"/techniques/(T\d{4})/(\d{3})", text)
    ]
    direct_ids = re.findall(r"\bT\d{4}(?:\.\d{3})?\b", text)
    return _unique(technique_url_ids + direct_ids)


def _unique(values: list[str]) -> list[str]:
    seen = set()
    result = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _extract_impact(description: str) -> str:
    """Extract impact summary from description."""
    # Find the first paragraph or sentence about impact
    lines = description.split("\n")
    for line in lines:
        line = line.strip()
        if line and len(line) > 50:
            return line[:300] + "..." if len(line) > 300 else line
    return description[:200] + "..." if len(description) > 200 else description


def build_mitre_mapping(preprocessed: dict) -> dict:
    """Build MITRE ATT&CK technique ID -> EMB3D threat mapping."""
    print("[emb3d] Building MITRE mapping...")
    
    mitre_to_threat = {}
    
    for tid, threat in preprocessed["threats"].items():
        for mitre_id in threat.get("mitre_ids", []):
            if mitre_id not in mitre_to_threat:
                mitre_to_threat[mitre_id] = []
            mitre_to_threat[mitre_id].append({
                "threat_id": tid,
                "name": threat["name"],
                "category": threat["category"],
            })
    
    print(f"[emb3d] MITRE mapping: {len(mitre_to_threat)} techniques")
    
    return mitre_to_threat


def main():
    parser = argparse.ArgumentParser(description="Download and preprocess EMB3D data")
    parser.add_argument("--force", action="store_true", help="Force re-download")
    parser.add_argument("--check", action="store_true", help="Check for updates only")
    args = parser.parse_args()
    
    # Download
    raw_data = download_emb3d(force=args.force)
    
    # Preprocess
    preprocessed = preprocess_emb3d(raw_data)
    
    # Build MITRE mapping
    mitre_mapping = build_mitre_mapping(preprocessed)
    preprocessed["mitre_mapping"] = mitre_mapping
    
    # Save processed data
    PROCESSED_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(PROCESSED_FILE, "w") as f:
        json.dump(preprocessed, f, indent=2)
    
    print(f"[emb3d] Saved processed data to: {PROCESSED_FILE}")
    print(f"[emb3d] Total threats: {len(preprocessed['threats'])}")
    print(f"[emb3d] Total mitigations: {len(preprocessed['mitigations'])}")
    print(f"[emb3d] MITRE technique mappings: {len(mitre_mapping)}")
    
    return preprocessed


if __name__ == "__main__":
    main()
