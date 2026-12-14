"""Find the timestamp in a raw log line.

Recognized formats, tried in this order: ISO 8601 at the start of the line, auditd
`msg=audit(<epoch>:<id>)`, Apache access and error logs, and syslog (`Jan 24 10:01:02`,
which has no year: set `year:` in the dataset file). A format that matches but does not
give a valid date passes the line on to the next one. Times without a zone are UTC.
Add a pattern here if your logs use another format.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}

ISO = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")
AUDIT = re.compile(r"msg=audit\((\d{10}(?:\.\d+)?):\d+\)")
APACHE = re.compile(r"\[(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2})\s+([+-]\d{2})(\d{2})\]")
APACHE_ERROR = re.compile(r"\[\w{3}\s+([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+(\d{4})\]")
SYSLOG = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\b")


def to_utc(value: str | datetime) -> datetime:
    """An ISO 8601 time as an aware UTC datetime; a time without a zone is taken as UTC."""
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value).strip()
        moment = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _iso(message: str, year: int | None) -> datetime | None:
    m = ISO.search(message)
    return to_utc(m.group(1)) if m else None


def _audit(message: str, year: int | None) -> datetime | None:
    m = AUDIT.search(message)
    return datetime.fromtimestamp(float(m.group(1)), tz=timezone.utc) if m else None


def _apache(message: str, year: int | None) -> datetime | None:
    m = APACHE.search(message)
    if not m or m.group(2) not in MONTHS:
        return None
    day, month, yr, hms, hours, minutes = m.groups()
    return to_utc(f"{yr}-{MONTHS[month]:02d}-{day}T{hms}{hours}:{minutes}")


def _apache_error(message: str, year: int | None) -> datetime | None:
    m = APACHE_ERROR.search(message)
    if not m or m.group(1) not in MONTHS:
        return None
    month, day, hms, yr = m.groups()
    return to_utc(f"{yr}-{MONTHS[month]:02d}-{int(day):02d}T{hms}+00:00")


def _syslog(message: str, year: int | None) -> datetime | None:
    m = SYSLOG.search(message)
    if not year or not m or m.group(1) not in MONTHS:
        return None
    month, day, hms = m.groups()
    return to_utc(f"{year:04d}-{MONTHS[month]:02d}-{int(day):02d}T{hms}+00:00")


FORMATS = (_iso, _audit, _apache, _apache_error, _syslog)


def parse(message: str, year: int | None = None) -> datetime | None:
    """The line's timestamp in UTC, or None if no format gives a valid date."""
    for parser in FORMATS:
        try:
            moment = parser(message, year)
        except (ValueError, OverflowError, OSError):
            continue
        if moment is not None:
            return moment
    return None
