"""Recover ATT&CK techniques from attack log datasets. See README.md."""
from __future__ import annotations

import argparse
from pathlib import Path

from pipeline import dataset
from pipeline.attack_table import build
from pipeline.match import match
from pipeline.normalize import normalize
from pipeline.query import query
from pipeline.score import ATTACK_TABLE, report, score


def main() -> None:
    parser = argparse.ArgumentParser(description="Recover ATT&CK techniques from attack log datasets.")
    steps = parser.add_subparsers(dest="step", required=True)
    for name, text in (("normalize", "1. logs -> outputs/<name>/normalized.csv"),
                       ("match", "2. technique catalog + enrichment filter -> matches.json, evidence.csv"),
                       ("query", "3. command-as-query ceiling -> query.json (needs `commands:`)"),
                       ("score", "4. recall against the reference techniques -> score.json"),
                       ("all", "steps 1 to 4 (step 1 only if `logs:` is set, step 3 only with `commands:`)")):
        step = steps.add_parser(name, help=text)
        step.add_argument("datasets", nargs="+", type=Path, help="dataset YAML files")
        if name in ("score", "all"):
            step.add_argument("--tau", type=float, help="enrichment threshold for all datasets")
            step.add_argument("--min-hits", type=int, help="minimum attack hits m for all datasets")
            step.add_argument("--compare", nargs=2, action="append", metavar=("A", "B"),
                              help="Fisher test of pooled recall; A and B are comma-separated "
                                   "dataset or group names; repeat for several tests")
    table = steps.add_parser("attack-table", help="rebuild the ATT&CK data-component table")
    table.add_argument("bundle", type=Path, help="enterprise-attack-<version>.json")
    table.add_argument("--out", type=Path, default=ATTACK_TABLE)
    args = parser.parse_args()

    if args.step == "attack-table":
        build(args.bundle, args.out)
        return
    missing = [str(path) for path in args.datasets if not path.is_file()]
    if missing:
        parser.error(f"dataset file not found: {', '.join(missing)}")
    configs = [dataset.load(path) for path in args.datasets]
    results = []
    for ds in configs:
        if args.step == "normalize" or (args.step == "all" and ds.logs):
            normalize(ds)
        if args.step in ("match", "all"):
            match(ds)
        if args.step in ("query", "all"):
            query(ds)
        if args.step in ("score", "all") and (result := score(ds, args.tau, args.min_hits)):
            results.append(result)
    if results:
        print()
        report(results, args.compare)


if __name__ == "__main__":
    main()
