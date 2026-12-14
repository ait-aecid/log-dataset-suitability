"""Step 2: run the technique catalog over the normalized CSV and apply the enrichment filter.

For every technique t the catalog matches, with A the attack rows and B the background rows:

    E(t) = (hits in A / |A|) / (hits in B / |B|)

t is kept if it matches at least `min_attack_hits` attack rows (default 1) and either never
matches a background row or E(t) > min_enrichment (default 2). The filter only uses the attack/background split,
never the reference techniques, so the kept set is independent of what is being scored.

Writes outputs/<name>/matches.json (per technique counts and the kept set) and
outputs/<name>/evidence.csv (every timestamped row that matched a kept technique).
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter

from pipeline.catalog import CATALOG, DECODERS, techniques_in
from pipeline.dataset import Dataset, host_matches

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

TRUE = {"true", "1", "yes"}


def match(ds: Dataset) -> dict:
    if not ds.normalized.is_file():
        raise SystemExit(f"{ds.name}: {ds.normalized} is missing; run `normalize` first")
    attack_hits, background_hits, tactics = Counter(), Counter(), {}
    rows = attack_rows = background_rows = skipped_host = skipped_text = 0
    found: list[tuple[str, str, str, str, bool]] = []
    decoders = [DECODERS[name] for name in DECODERS if name in ds.decode]

    with ds.normalized.open(encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            rows += 1
            host = row["host"]
            if ds.exclude_hosts and host_matches(host, ds.exclude_hosts):
                skipped_host += 1
                continue
            message = row["message"]
            for decode in decoders:
                if extra := decode(message):
                    message = f"{message} {extra}"
            if any(x in message.lower() for x in ds.exclude_text):
                skipped_text += 1
                continue
            attack = row["is_attack"].strip().lower() in TRUE
            if attack:
                attack_rows += 1
            else:
                background_rows += 1
            for code, tactic in techniques_in(message):
                tactics[code] = tactic
                (attack_hits if attack else background_hits)[code] += 1
                if row["timestamp"]:
                    found.append((code, row["timestamp"], host, row["source_file"], attack))

    techniques = []
    for code in sorted(set(attack_hits) | set(background_hits)):
        a, b = attack_hits[code], background_hits[code]
        enrichment = ((a / attack_rows) / (b / background_rows)
                      if attack_rows and background_rows and b else None)
        techniques.append({
            "technique": code, "tactic": tactics[code], "attack_hits": a, "background_hits": b,
            "enrichment": enrichment,
            "kept": a >= max(ds.min_attack_hits, 1) and (enrichment is None or enrichment > ds.min_enrichment),
        })
    techniques.sort(key=lambda t: (-t["attack_hits"], t["technique"]))
    kept = sorted(t["technique"] for t in techniques if t["kept"])

    result = {
        "dataset": ds.name, "rows": rows, "attack_rows": attack_rows, "background_rows": background_rows,
        "rows_skipped_by_host": skipped_host, "rows_skipped_by_text": skipped_text,
        "exclude_hosts": list(ds.exclude_hosts), "exclude_text": list(ds.exclude_text),
        "decode": list(ds.decode), "catalog_size": len(CATALOG), "min_enrichment": ds.min_enrichment,
        "kept": kept, "techniques": techniques,
    }
    ds.out.mkdir(parents=True, exist_ok=True)
    (ds.out / "matches.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    with (ds.out / "evidence.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["technique", "tactic", "timestamp", "host", "source_file", "is_attack"])
        keep = set(kept)
        writer.writerows((c, tactics[c], ts, h, f, a) for c, ts, h, f, a in found if c in keep)

    print(f"{ds.name}: {rows:,} rows ({attack_rows:,} attack, {background_rows:,} background, "
          f"{skipped_host:,} skipped by host, {skipped_text:,} skipped by text)")
    print(f"  {'technique':<11}{'attack':>9}{'background':>12}{'E(t)':>9}  kept")
    for t in techniques:
        if t["attack_hits"]:
            e = "inf" if t["enrichment"] is None else f"{t['enrichment']:.1f}"
            print(f"  {t['technique']:<11}{t['attack_hits']:>9,}{t['background_hits']:>12,}{e:>9}  "
                  f"{'yes' if t['kept'] else 'no'}")
    print(f"  {len(kept)} techniques kept -> {ds.out / 'matches.json'}")
    return result
