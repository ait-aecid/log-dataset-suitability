"""A dataset is described by one YAML file. `datasets/example.yml` lists every key."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path

import yaml

from pipeline.catalog import DECODERS
from pipeline.timestamps import to_utc

OUTPUTS = Path(__file__).resolve().parents[1] / "outputs"
TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
FORMATS = ("text", "ecar", "windows-xml", "cdm")
DEFAULT_EXCLUDE = tuple(f"*.{suffix}" for suffix in (
    "gz", "zip", "7z", "tar", "bz2", "xz", "pcap", "pcapng", "evtx", "journal", "db", "sqlite",
    "png", "jpg", "jpeg", "gif", "pdf", "doc", "docx", "xls", "xlsx"))


def parse_time(value) -> datetime:
    """An ISO 8601 time (YAML may already have parsed it). Times without a zone are UTC."""
    return to_utc(value)


@lru_cache(maxsize=None)
def host_matches(host: str, patterns: tuple[str, ...]) -> bool:
    """Whether a host name matches one of the patterns. Patterns are whole host names,
    case-insensitive, and may use shell wildcards: `attacker`, `web-*`, `*/attacker*`."""
    host = host.lower()
    return any(fnmatchcase(host, pattern.lower()) for pattern in patterns)


@dataclass(frozen=True)
class Window:
    """A period in which the listed hosts (all hosts when empty) were under attack."""
    start: datetime
    end: datetime
    hosts: tuple[str, ...] = ()

    def contains(self, moment: datetime, host: str) -> bool:
        return self.start <= moment <= self.end and (not self.hosts or host_matches(host, self.hosts))


@dataclass(frozen=True)
class Command:
    """One command the attacker executed, with the techniques it implements."""
    time: datetime
    cmd: str
    techniques: tuple[str, ...]
    hosts: tuple[str, ...]


@dataclass(frozen=True)
class Dataset:
    name: str
    logs: tuple[Path, ...]
    format: str
    include: tuple[str, ...]
    exclude: tuple[str, ...]
    binary_check_bytes: int
    keep_blank_lines: bool
    host_level: tuple[int, ...]
    year: int | None
    attack_windows: tuple[Window, ...]
    attack_lines: Path | None
    line_labels: Path | None
    line_labels_strip: int
    keep_between: tuple[tuple[datetime, datetime], ...]
    max_records: dict[str, int]
    attack_processes: dict[str, frozenset]
    attack_files: tuple[str, ...]
    message_prefix: str | None
    exclude_hosts: tuple[str, ...]
    exclude_text: tuple[str, ...]
    decode: tuple[str, ...]
    min_enrichment: float
    min_attack_hits: int
    groups: tuple[str, ...]
    reference: tuple[str, ...]
    commands: tuple[Command, ...]
    normalized: Path

    @property
    def out(self) -> Path:
        return OUTPUTS / self.name


def _strings(value) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(v) for v in value)


def _techniques(value, where: str) -> tuple[str, ...]:
    codes = tuple(c.strip() for c in _strings(value))
    bad = [c for c in codes if not TECHNIQUE_ID.fullmatch(c)]
    if bad:
        raise ValueError(f"{where}: not ATT&CK technique IDs: {bad}")
    return codes


def load(path: str | Path) -> Dataset:
    path = Path(path)
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    here = path.parent
    resolve = lambda key: (here / doc[key]).resolve() if doc.get(key) else None
    level = doc.get("host_level", 0)

    name = doc.get("name") or path.stem
    form = str(doc.get("format", "text"))
    if form not in FORMATS:
        raise ValueError(f"{path}: unknown format {form!r}; choose from {', '.join(FORMATS)}")
    decode = _strings(doc.get("decode"))
    unknown = set(decode) - set(DECODERS)
    if unknown:
        raise ValueError(f"{path}: unknown decoders {sorted(unknown)}; choose from {sorted(DECODERS)}")

    windows = tuple(Window(parse_time(w["start"]), parse_time(w["end"]), _strings(w.get("hosts")))
                    for w in doc.get("attack_windows") or ())
    commands = tuple(sorted((Command(parse_time(c["time"]), str(c["cmd"]),
                                     _techniques(c.get("techniques"), f"{path}: command {c['cmd']!r}"),
                                     _strings(c.get("hosts")))
                             for c in doc.get("commands") or ()), key=lambda c: c.time))

    return Dataset(
        name=name,
        logs=tuple((here / p).resolve() for p in _strings(doc.get("logs"))),
        format=form,
        include=_strings(doc.get("include")),
        exclude=_strings(doc.get("exclude")) if "exclude" in doc else DEFAULT_EXCLUDE if form == "text" else (),
        binary_check_bytes=int(doc.get("binary_check_bytes", 4096)),
        keep_blank_lines=bool(doc.get("keep_blank_lines", False)),
        host_level=tuple(int(x) for x in (level if isinstance(level, list) else [level])),
        year=int(doc["year"]) if doc.get("year") else None,
        attack_windows=windows,
        attack_lines=resolve("attack_lines"),
        line_labels=resolve("line_labels"),
        line_labels_strip=int(doc.get("line_labels_strip", 0)),
        keep_between=tuple((parse_time(a), parse_time(b)) for a, b in doc.get("keep_between") or ()),
        max_records={str(k): int(v) for k, v in (doc.get("max_records") or {}).items()},
        attack_processes={str(host).lower(): frozenset(pids)
                          for host, pids in (doc.get("attack_processes") or {}).items()},
        attack_files=_strings(doc.get("attack_files")),
        message_prefix=None if doc.get("message_prefix") is None else str(doc["message_prefix"]),
        exclude_hosts=_strings(doc.get("exclude_hosts")),
        exclude_text=tuple(x.lower() for x in _strings(doc.get("exclude_text"))),
        decode=decode,
        min_enrichment=float(doc.get("min_enrichment", 2.0)),
        min_attack_hits=int(doc.get("min_attack_hits", 1)),
        groups=_strings(doc.get("groups")),
        reference=_techniques(doc.get("reference_techniques"), f"{path}: reference_techniques"),
        commands=commands,
        normalized=resolve("normalized") or OUTPUTS / name / "normalized.csv",
    )
