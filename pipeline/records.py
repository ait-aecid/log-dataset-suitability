"""Readers for logs that are structured records rather than text lines (`format:` in the
dataset file). Each reader turns one record into a Record: its time, host, process IDs
and a one-line message of `key=value` pairs that the catalog is matched against.

    ecar         one JSON object per line, as in the eCAR host telemetry of DARPA OpTC.
                 Host: `hostname` up to the first dot, lowercased. Message: the object,
                 action, pid, ppid, tid, user (`principal`), actorID and objectID, then the
                 `properties`: command and image fields first, then the rest by name.
    windows-xml  Windows event log exports in XML (<Event> elements, e.g. Sysmon). Message:
                 `message_prefix` (default: the event's channel), the EventID, then the
                 EventData fields: command line, image, user and address fields first,
                 then the others in their order in the event (values of 2,000 characters or
                 more are left out). Host: from the file path (`host_level`).
    cdm          DARPA Transparent Computing Common Data Model records in Avro. Message:
                 the event type, system call, subject and object UUIDs (with the remote
                 address of network objects, resolved across all input files), paths,
                 thread ID and the exec, ppid, fd, return_value and host properties.
                 Host: the program name (`exec`).

Files whose name ends in .gz are decompressed.
"""
from __future__ import annotations

import gzip
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import BinaryIO, Iterable, Iterator
from xml.etree import ElementTree

from pipeline.timestamps import to_utc


@dataclass(frozen=True)
class Record:
    time: datetime | None
    host: str
    pid: object
    ppid: object
    message: str


def _present(value) -> bool:
    return value not in (None, "", [], {})


# --- eCAR ----------------------------------------------------------------------------------

ECAR_FIRST = ("command_line", "image_path", "parent_image_path", "module_path", "file_path",
              "sid", "user", "src_ip", "src_port", "dest_ip", "dest_port", "direction",
              "l4protocol", "src_pid", "tgt_pid", "src_tid", "tgt_tid", "new_path", "info_class")


def ecar_message(rec: dict) -> str:
    props = rec.get("properties") or {}
    parts = [f"{rec.get('object', '?')}", f"action={rec.get('action', '?')}"]
    parts += [f"{k}={rec[k]}" for k in ("pid", "ppid", "tid") if rec.get(k) is not None]
    if rec.get("principal"):
        parts.append(f"user={rec['principal']}")
    parts += [f"{k}={rec[k]}" for k in ("actorID", "objectID") if rec.get(k)]
    parts += [f"{k}={props[k]}" for k in ECAR_FIRST if props.get(k) not in (None, "")]
    parts += [f"{k}={props[k]}" for k in sorted(set(props) - set(ECAR_FIRST)) if _present(props[k])]
    return " ".join(str(p) for p in parts)


def read_ecar(handle: BinaryIO, **_) -> Iterator[Record]:
    for raw in io.TextIOWrapper(handle, encoding="utf-8", errors="replace"):
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
            moment = to_utc(rec.get("timestamp") or "")
        except ValueError:
            continue
        host = (rec.get("hostname") or "").split(".")[0].lower()
        yield Record(moment, host, rec.get("pid"), rec.get("ppid"), ecar_message(rec))


# --- Windows event XML ------------------------------------------------------------------

EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
WINDOWS_FIRST = ("CommandLine", "Image", "ParentCommandLine", "ParentImage", "NewProcessName",
                 "ProcessName", "ObjectName", "TargetFilename", "User", "SubjectUserName",
                 "DestinationIp", "DestinationPort", "SourceIp", "SourcePort")
MAX_VALUE = 2000


def windows_message(data: dict[str, str], event_id: str, prefix: str) -> str:
    parts, seen = [f"{prefix} EventID={event_id}"], set()
    for key in WINDOWS_FIRST:
        value = (data.get(key) or "").strip()
        if value:
            parts.append(f"{key}={value}")
            seen.add(key)
    for key, value in data.items():
        value = (value or "").strip()
        if key and key not in seen and value and len(value) < MAX_VALUE:
            parts.append(f"{key}={value}")
    return " ".join(parts)


def windows_time(raw: str) -> datetime | None:
    try:
        return to_utc(re.sub(r"(\.\d{6})\d+", r"\1", raw)) if raw else None
    except ValueError:
        return None


def read_windows_xml(handle: BinaryIO, host: str = "", prefix: str | None = None, **_) -> Iterator[Record]:
    try:
        for _event, element in ElementTree.iterparse(handle, events=("end",)):
            if element.tag != f"{EVENT_NS}Event":
                continue
            system = element.find(f"{EVENT_NS}System")
            if system is None:
                element.clear()
                continue
            event_id = system.findtext(f"{EVENT_NS}EventID") or "?"
            created = system.find(f"{EVENT_NS}TimeCreated")
            moment = windows_time(created.get("SystemTime") if created is not None else "")
            data = {d.get("Name"): (d.text or "") for d in element.iter(f"{EVENT_NS}Data")}
            channel = prefix if prefix is not None else (system.findtext(f"{EVENT_NS}Channel") or "")
            yield Record(moment, host, data.get("ProcessId"), None, windows_message(data, event_id, channel))
            element.clear()
    except ElementTree.ParseError as error:
        print(f"  ! XML parse error, rest of file skipped: {error}")


# --- DARPA TC CDM (Avro) ----------------------------------------------------------------

def _uuid(value) -> str:
    return value.hex() if isinstance(value, (bytes, bytearray)) else (str(value) if value is not None else "")


def _datum(rec):
    return rec.get("datum") if isinstance(rec, dict) else rec


def cdm_endpoints(handles: Iterable[BinaryIO]) -> dict[str, str]:
    """address:port of every network flow object, by UUID."""
    import fastavro
    endpoints = {}
    for handle in handles:
        for rec in fastavro.reader(handle):
            d = _datum(rec)
            if not isinstance(d, dict):
                continue
            address = d.get("remoteAddress") or d.get("localAddress")
            uuid = _uuid(d.get("uuid"))
            if address and uuid:
                port = d.get("remotePort") or d.get("localPort")
                endpoints[uuid] = f"{address}:{port}" if port else str(address)
    return endpoints


def cdm_message(d: dict, endpoints: dict[str, str]) -> str:
    props = d.get("properties") or {}
    if isinstance(props, dict) and "map" in props:
        props = props.get("map") or {}
    parts = [str(d.get("type") or "")]
    if d.get("names"):
        parts.append(f"syscall={d['names'][0]}")
    for key, value in (("subject", d.get("subject")), ("object", d.get("predicateObject")),
                       ("object2", d.get("predicateObject2"))):
        uuid = _uuid(value)
        if uuid:
            parts.append(f"{key}={uuid}")
            if endpoints.get(uuid):
                parts.append(f"remote={endpoints[uuid]}")
    parts += [f"path={d[key]}" for key in ("predicateObjectPath", "predicateObject2Path") if d.get(key)]
    if d.get("threadId") is not None:
        parts.append(f"tid={d['threadId']}")
    parts += [f"{key}={props[key]}" for key in ("exec", "ppid", "fd", "return_value", "host") if props.get(key)]
    return " ".join(parts)


def read_cdm(handle: BinaryIO, endpoints: dict[str, str] | None = None, **_) -> Iterator[Record]:
    import fastavro
    for rec in fastavro.reader(handle):
        d = _datum(rec)
        if not isinstance(d, dict) or not d.get("timestampNanos"):
            continue
        props = d.get("properties") or {}
        if isinstance(props, dict) and "map" in props:
            props = props.get("map") or {}
        moment = datetime.fromtimestamp(d["timestampNanos"] / 1e9, timezone.utc)
        yield Record(moment, str(props.get("exec") or "") or "unknown", None, props.get("ppid"),
                     cdm_message(d, endpoints or {}))


READERS = {"ecar": read_ecar, "windows-xml": read_windows_xml, "cdm": read_cdm}


def decompressed(name: str, handle: BinaryIO) -> BinaryIO:
    return gzip.GzipFile(fileobj=handle) if name.lower().endswith(".gz") else handle
