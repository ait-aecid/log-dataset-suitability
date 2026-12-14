"""Step 1: turn the raw logs into the normalized CSV.

`logs:` names one or more folders, .zip archives or .tar archives. A file below them is
read if its path relative to the folder or archive matches one of the `include` patterns
(any file if none are given) and none of the `exclude` patterns (by default common binary
and archive suffixes). Patterns are shell wildcards, matched case-insensitively against the
whole relative path with / separators; * also matches /, so `*.log` and `*/journal/*` work
at any depth.

Text logs (`format: text`, the default) are read as UTF-8 with undecodable bytes replaced;
a line ends at \\n, \\r\\n or a lone \\r. A file with a null byte in its first
`binary_check_bytes` bytes (default 4096) is skipped as binary. Each line becomes one row;
blank lines only with `keep_blank_lines: true`. Structured logs (`format: ecar`,
`windows-xml` or `cdm`, see records.py) give one row per record. For them, `keep_between`
keeps only records inside the listed time periods, and `max_records` stops reading a file
after its first N records ({file pattern: N}). The columns:

    host         text and windows-xml: the folder at `host_level` below the folder or
                 archive root (a list such as [0, 1] joins several levels with /, empty for
                 files above that level); ecar and cdm: from the record
    source_file  path of the file relative to the folder or archive root
    line_no      1-based line or record number in that file
    timestamp    UTC ISO 8601, empty if the line has no recognized timestamp
    is_attack    True or False
    message      the raw line, or the rendered record

A row is an attack row if one of these marks it:

    attack_lines      a CSV with columns source_file,line_no
    line_labels       a folder of label files that mirror the log files: the labels of log
                      file a/b/c.log are in <line_labels>/<its path without the first
                      `line_labels_strip` parts>. A label file holds one JSON object per
                      line with the line number in `line`; the line is an attack line unless
                      its `labels` is missing or an empty list (the format of the AIT log
                      datasets)
    attack_files      file patterns; every row of a matching file is an attack row
    attack_processes  {host: [process IDs]}: records of a listed process, or of its child
                      (pid or ppid listed), are attack rows (ecar)
    attack_windows    the row's timestamp lies in a window, on one of the window's hosts

Rows without a timestamp are background unless one of the first four marks them.

Logs in another format need a converter that writes the same columns; then skip this step
and point `normalized:` at its output.
"""
from __future__ import annotations

import csv
import io
import json
import tarfile
import zipfile
from collections import Counter
from fnmatch import fnmatchcase
from functools import partial
from pathlib import Path
from typing import BinaryIO, Callable, Iterator

from pipeline import timestamps
from pipeline.dataset import Dataset
from pipeline.records import READERS, cdm_endpoints, decompressed

COLUMNS = ["host", "source_file", "line_no", "timestamp", "is_attack", "message"]
Opener = Callable[[], BinaryIO]


def member_path(name: str) -> str:
    """An archive member's path without a leading ./ (as in archives made with `tar -c ./*`)."""
    while name.startswith("./"):
        name = name[2:]
    return name


def sources(root: Path) -> Iterator[tuple[str, Opener]]:
    """Every file below a folder or inside an archive: its relative path and an opener."""
    if root.is_file() and root.suffix.lower() == ".zip":
        archive = zipfile.ZipFile(root)
        for info in sorted(archive.infolist(), key=lambda i: i.filename):
            if not info.is_dir():
                yield member_path(info.filename), partial(archive.open, info)
    elif root.is_file() and tarfile.is_tarfile(root):
        archive = tarfile.open(root)
        for member in archive:
            if member.isfile():
                yield member_path(member.name), partial(archive.extractfile, member)
    elif root.is_dir():
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            yield path.relative_to(root).as_posix(), partial(path.open, "rb")
    else:
        raise SystemExit(f"logs: {root} is not a folder, a .zip or a .tar archive")


def matches(relative: str, patterns: tuple[str, ...]) -> bool:
    path = relative.lower()
    return any(fnmatchcase(path, p.lower()) for p in patterns)


def selected(relative: str, ds: Dataset) -> bool:
    return (not ds.include or matches(relative, ds.include)) and not matches(relative, ds.exclude)


def host_of(relative: str, levels: tuple[int, ...]) -> str:
    parts = relative.split("/")
    return "/".join(parts[level] for level in levels) if len(parts) > max(levels) + 1 else ""


def labelled_lines(path: Path | None) -> set[tuple[str, int]]:
    if path is None:
        return set()
    with path.open(encoding="utf-8", newline="") as handle:
        return {(row["source_file"], int(row["line_no"])) for row in csv.DictReader(handle)}


def label_file_lines(ds: Dataset, relative: str) -> set[int]:
    """Attack line numbers from the label file that mirrors a log file (`line_labels`)."""
    if ds.line_labels is None:
        return set()
    path = ds.line_labels.joinpath(*relative.split("/")[ds.line_labels_strip:])
    if not path.is_file():
        return set()
    attack = set()
    with path.open(encoding="utf-8", errors="replace") as handle:
        for text in handle:
            if text.strip():
                record = json.loads(text)
                labels = record.get("labels", [])
                if not (isinstance(labels, list) and not labels):
                    attack.add(int(record["line"]))
    return attack


def text_rows(ds: Dataset, source: str, opener: Opener) -> Iterator[tuple]:
    """(line_no, host, time, message, labelled) for every kept line of a text file."""
    host = host_of(source, ds.host_level)
    labelled = label_file_lines(ds, source)
    with opener() as raw, io.TextIOWrapper(raw, encoding="utf-8", errors="replace") as text:
        for line_no, line in enumerate(text, start=1):
            message = line.rstrip("\n")
            if ds.keep_blank_lines or message.strip():
                yield line_no, host, timestamps.parse(message, ds.year), message, line_no in labelled


def record_rows(ds: Dataset, source: str, opener: Opener, endpoints: dict[str, str]) -> Iterator[tuple]:
    """(record_no, host, time, message, attacker process) for every kept record of a file."""
    cap = next((n for pattern, n in ds.max_records.items() if matches(source, (pattern,))), None)
    line_no = 0
    with opener() as raw:
        records = READERS[ds.format](decompressed(source, raw), host=host_of(source, ds.host_level),
                                     prefix=ds.message_prefix, endpoints=endpoints)
        for count, rec in enumerate(records, start=1):
            if cap and count > cap:
                break
            if ds.keep_between and (rec.time is None
                                    or not any(a <= rec.time <= b for a, b in ds.keep_between)):
                continue
            line_no += 1
            pids = ds.attack_processes.get(rec.host, ())
            yield line_no, rec.host, rec.time, rec.message, bool(pids) and (rec.pid in pids or rec.ppid in pids)


def opened(files: list[tuple[str, Opener]]) -> Iterator[BinaryIO]:
    for source, opener in files:
        with opener() as raw:
            yield decompressed(source, raw)


def normalize(ds: Dataset) -> None:
    if not ds.logs:
        raise SystemExit(f"{ds.name}: no `logs:` set; write {ds.normalized} with your own converter")
    if not (ds.attack_windows or ds.attack_lines or ds.line_labels or ds.attack_files or ds.attack_processes):
        raise SystemExit(f"{ds.name}: set `attack_windows:`, `attack_lines:`, `line_labels:`, "
                         "`attack_files:` or `attack_processes:` to mark attack rows")
    listed = labelled_lines(ds.attack_lines)
    files = [(source, opener) for root in ds.logs for source, opener in sources(root) if selected(source, ds)]
    endpoints = cdm_endpoints(opened(files)) if ds.format == "cdm" else {}
    counts, skipped = Counter(), []

    ds.normalized.parent.mkdir(parents=True, exist_ok=True)
    with ds.normalized.open("w", encoding="utf-8", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(COLUMNS)
        for source, opener in files:
            if ds.format == "text":
                with opener() as handle:
                    if b"\x00" in handle.read(ds.binary_check_bytes):
                        skipped.append(source)
                        continue
                rows = text_rows(ds, source, opener)
            else:
                rows = record_rows(ds, source, opener, endpoints)
            counts["files"] += 1
            whole_file = matches(source, ds.attack_files)
            for line_no, host, moment, message, marked in rows:
                attack = (whole_file or marked or (source, line_no) in listed or (
                    moment is not None and any(w.contains(moment, host) for w in ds.attack_windows)))
                writer.writerow([host, source, line_no, moment.isoformat() if moment else "", attack, message])
                counts["rows"] += 1
                counts["attack"] += attack
                counts["timestamped"] += moment is not None

    if skipped:
        print(f"{ds.name}: skipped {len(skipped)} binary files ({', '.join(skipped[:5])}"
              f"{', ...' if len(skipped) > 5 else ''}); convert them if they hold logs")
    print(f"{ds.name}: {counts['files']:,} files, {counts['rows']:,} rows "
          f"({counts['attack']:,} attack, {counts['timestamped']:,} with a timestamp) -> {ds.normalized}")
