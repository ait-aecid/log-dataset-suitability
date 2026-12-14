"""Build config/attack_v18_1_data_components.json from MITRE's enterprise STIX bundle.

For each live (not revoked, not deprecated) technique, the table lists the ATT&CK data
components that can detect it. Up to ATT&CK v17 these come from the technique's
`x_mitre_data_sources`; from v18 on, from the analytics of every detection strategy that
`detects` the technique. Step 4 uses the table to check which reference techniques ATT&CK
links to command or process data.

Bundle: https://github.com/mitre-attack/attack-stix-data (enterprise-attack-<version>.json)
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


def external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def detection_components(objects: list[dict]) -> dict[str, set[str]]:
    by_id = {o["id"]: o for o in objects}
    component_names = {o["id"]: o["name"] for o in objects if o.get("type") == "x-mitre-data-component"}
    linked: dict[str, set[str]] = {}
    for rel in objects:
        if rel.get("type") != "relationship" or rel.get("relationship_type") != "detects":
            continue
        strategy, technique = by_id.get(rel["source_ref"]), by_id.get(rel["target_ref"])
        if not strategy or not technique or technique.get("type") != "attack-pattern":
            continue
        names = linked.setdefault(technique["id"], set())
        for analytic_ref in strategy.get("x_mitre_analytic_refs", []):
            for source in by_id.get(analytic_ref, {}).get("x_mitre_log_source_references", []):
                name = component_names.get(source.get("x_mitre_data_component_ref"))
                if name:
                    names.add(name)
    return linked


def build(bundle: Path, out: Path) -> None:
    raw = bundle.read_bytes()
    objects = json.loads(raw.decode("utf-8"))["objects"]
    version = next((o.get("x_mitre_version") for o in objects if o.get("type") == "x-mitre-collection"), None)
    from_strategies = not any(o.get("x_mitre_data_sources") for o in objects if o.get("type") == "attack-pattern")
    strategies = detection_components(objects)

    techniques: dict[str, dict] = {}
    for o in objects:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = external_id(o)
        if not tid:
            continue
        sources = sorted(o.get("x_mitre_data_sources", []))
        techniques[tid] = {
            "name": o.get("name"),
            "data_sources": sources,
            "data_components": (sorted(strategies.get(o["id"], set())) if from_strategies
                                else sorted({s.split(": ", 1)[-1] for s in sources})),
            "tactics": [p.get("phase_name") for p in o.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")),
        }

    payload = {
        "source": bundle.name,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "attack_version": version,
        "technique_count": len(techniques),
        "components_from": "detection strategies" if from_strategies else "data sources",
        "techniques": dict(sorted(techniques.items())),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    empty = sum(not v["data_components"] for v in techniques.values())
    print(f"ATT&CK {version}: {len(techniques)} live techniques, {empty} without a data component -> {out}")
