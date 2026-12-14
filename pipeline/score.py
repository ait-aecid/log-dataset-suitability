"""Step 4: score the predicted techniques against the dataset's reference techniques.

Step 2 stores, for every technique t, its attack hits h_A(t), background hits h_B(t) and
enrichment E(t). The predicted set keeps the techniques with at least m attack hits that
never match the background or are enriched more than tau times:

    P = {t : h_A(t) >= m and (h_B(t) = 0 or E(t) > tau)}

tau is the dataset's `min_enrichment` and m its `min_attack_hits` (2 and 1 by default);
`--tau` and `--min-hits` override both for all datasets. With G the reference techniques:

    recall              |P & G| / |G|, with a 95 % Wilson interval
    unreferenced ratio  |P - G| / |P|, the share of predictions outside G (not necessarily
                        false positives: G can miss techniques that occurred)
    hits_first_56       hits without the 18 patterns added to the first catalog version
    sensitivity         hits for every tau in 1.5, 2, 3, 5, 10 and m in 1, 2, 5, 10
    parent_credit       reference techniques found exactly or through their parent
                        (T1059.004 counts if T1059 is predicted)
    query_ceiling       share of the commands' techniques reachable by command-as-query
    attack_linked       reference techniques that ATT&CK links to Command Execution or
                        Process Creation data, the data the catalog reads

`report` prints one line per dataset, the pooled recall of each dataset group (`groups:` in
the dataset file) and of all datasets, the range of each group's pooled recall over the 20
sensitivity settings, and for each `--compare A B` a two-sided Fisher exact test between the
pooled recall of A and of B. A and B are comma-separated dataset or group names. Pooled
values sum hits, references and predictions over datasets.

Writes outputs/<name>/score.json per dataset.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

from pipeline.catalog import ADDED_PATTERNS
from pipeline.dataset import Dataset

ATTACK_TABLE = Path(__file__).resolve().parents[1] / "config" / "attack_v18_1_data_components.json"
COMMAND_DATA = {"Command Execution", "Process Creation"}
TAUS = (1.5, 2, 3, 5, 10)
MIN_HITS = (1, 2, 5, 10)


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(max(0.0, c - h), 3), round(min(1.0, c + h), 3)


def fisher(a: int, b: int, c: int, d: int) -> float:
    """Two-sided Fisher exact test for the 2x2 table [[a, b], [c, d]]."""
    r1, r2, c1 = a + b, c + d, a + c
    prob = lambda x: math.comb(r1, x) * math.comb(r2, c1 - x) / math.comb(r1 + r2, c1)
    observed = prob(a)
    return round(sum(prob(x) for x in range(max(0, c1 - r2), min(r1, c1) + 1)
                     if prob(x) <= observed * (1 + 1e-9)), 4)


def predicted(techniques: list[dict], tau: float, min_hits: int) -> set[str]:
    return {t["technique"] for t in techniques
            if t["attack_hits"] >= max(min_hits, 1)
            and (t["enrichment"] is None or t["enrichment"] > tau)}


def attack_linked(techniques: set[str]) -> tuple[set[str], set[str]]:
    """Split techniques into those ATT&CK links to command/process data and the rest.
    A sub-technique missing from the table falls back to its parent."""
    table = json.loads(ATTACK_TABLE.read_text(encoding="utf-8"))["techniques"]
    linked = set()
    for t in techniques:
        entry = table.get(t) or table.get(t.split(".")[0])
        if entry and COMMAND_DATA & set(entry["data_components"]):
            linked.add(t)
    return linked, techniques - linked


def score(ds: Dataset, tau: float | None = None, min_hits: int | None = None) -> dict | None:
    """The scores for one dataset, or None (with a message) if it cannot be scored."""
    if not ds.reference:
        print(f"{ds.name}: no `reference_techniques:` listed, not scored")
        return None
    matches_file = ds.out / "matches.json"
    if not matches_file.is_file():
        print(f"{ds.name}: {matches_file} is missing, run `match` first; not scored")
        return None
    tau = ds.min_enrichment if tau is None else tau
    min_hits = ds.min_attack_hits if min_hits is None else min_hits
    techniques = json.loads(matches_file.read_text(encoding="utf-8"))["techniques"]
    reference = set(ds.reference)
    kept = predicted(techniques, tau, min_hits)
    hits = reference & kept
    unreferenced = kept - reference
    linked, unlinked = attack_linked(reference)

    result = {
        "dataset": ds.name,
        "groups": list(ds.groups),
        "tau": tau,
        "min_attack_hits": min_hits,
        "reference": len(reference),
        "predicted": len(kept),
        "hits": len(hits),
        "recall": round(len(hits) / len(reference), 3),
        "ci95": wilson(len(hits), len(reference)),
        "unreferenced": len(unreferenced),
        "unreferenced_ratio": round(len(unreferenced) / len(kept), 3) if kept else None,
        "hits_first_56": len(hits - ADDED_PATTERNS),
        "parent_credit": len({t for t in reference if t in kept or t.split(".")[0] in kept}),
        "sensitivity": {f"tau={t},m={m}": len(reference & predicted(techniques, t, m))
                        for t in TAUS for m in MIN_HITS},
        "attack_linked": len(linked),
        "found": sorted(hits),
        "missed": sorted(reference - kept),
        "unreferenced_techniques": sorted(unreferenced),
        "not_attack_linked": sorted(unlinked),
    }
    query_file = ds.out / "query.json"
    if query_file.is_file():
        window = json.loads(query_file.read_text(encoding="utf-8"))["window"]
        result["query_ceiling"] = window["technique_ceiling"]
        result["hits_outside_query_window"] = sorted(hits & set(window["unreachable_techniques"]))
    (ds.out / "score.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    return result


def pooled(results: list[dict], key: str = "hits") -> tuple[int, int]:
    return sum(r[key] for r in results), sum(r["reference"] for r in results)


def members(spec: str, results: list[dict]) -> list[dict]:
    """The scored datasets named by a comma-separated list of dataset and group names."""
    names = {name.strip() for name in spec.split(",") if name.strip()}
    chosen = [r for r in results if r["dataset"] in names or names & set(r["groups"])]
    known = {r["dataset"] for r in results} | {g for r in results for g in r["groups"]}
    unknown = sorted(names - known)
    if not chosen or unknown:
        raise SystemExit(f"--compare: {spec!r} names no scored dataset or unknown ones {unknown}; "
                         f"datasets and groups: {', '.join(sorted(known))}")
    return chosen


def line(label: str, rows: list[dict]) -> str:
    k, n = pooled(rows)
    p = sum(r["predicted"] for r in rows)
    u = sum(r["unreferenced"] for r in rows)
    first, _ = pooled(rows, "hits_first_56")
    ratio = f"{u / p:.3f}" if p else "-"
    return (f"{label:<24}{k:>4}/{n:<4}{k / n:>8.3f}{str(wilson(k, n)):>16}"
            f"{ratio:>8}{first:>4}/{n:<4}")


def report(results: list[dict], compare: list[list[str]] | None = None) -> None:
    r0 = results[0]
    print(f"tau = {r0['tau']}, m = {r0['min_attack_hits']}")
    print(f"{'dataset':<24}{'hits':>9}{'recall':>8}{'95% CI':>16}{'unref.':>8}{'first 56':>10}")
    for r in results:
        print(line(r["dataset"], [r]))
    groups = list(dict.fromkeys(g for r in results for g in r["groups"]))
    if groups or len(results) > 1:
        print()
        for group in groups:
            print(line(group, [r for r in results if group in r["groups"]]))
        print(line("all", results))
        print(f"\nPooled recall over the {len(TAUS) * len(MIN_HITS)} settings "
              f"tau in {TAUS}, m in {MIN_HITS}:")
        for group in groups + ["all"]:
            rows = results if group == "all" else [r for r in results if group in r["groups"]]
            n = sum(r["reference"] for r in rows)
            values = [sum(r["sensitivity"][s] for r in rows) / n for s in rows[0]["sensitivity"]]
            print(f"  {group:<22}{min(values):.3f} to {max(values):.3f}")
    for a_spec, b_spec in compare or []:
        (a, n_a), (b, n_b) = pooled(members(a_spec, results)), pooled(members(b_spec, results))
        print(f"\n{a_spec}: {a}/{n_a}  vs  {b_spec}: {b}/{n_b}  "
              f"Fisher p = {fisher(a, n_a - a, b, n_b - b)}")
