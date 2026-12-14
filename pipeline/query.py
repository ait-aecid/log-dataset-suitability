"""Step 3 (optional): command-as-query, the upper bound for recovering techniques from text.

Uses the executed commands listed under `commands:` in the dataset file. Each command is cut
into query tokens (words of at least `MIN_TOKEN` characters, without flags, numbers and the
common words in STOP). A command is observable if a log row contains one of its tokens.
Tokens of at least `SUBSTRING` characters also match inside longer words.

Two scopes:
    window    the row's timestamp lies between the command's time and the time of the next
              later command (or `TAIL_SECONDS` after the last command)
    anywhere  any row of the dataset

A technique listed with the commands is reachable if at least one command carrying it is
observable. If no pattern could ever find a technique's commands in the logs, the catalog
cannot recover it either, so the technique ceiling bounds the recall from step 4. The ceiling
counts the techniques under `commands:`, recall counts `reference_techniques`: keep the two
lists consistent if the numbers are to be compared.

Writes outputs/<name>/query.json.
"""
from __future__ import annotations

import csv
import json
import re
import sys
from bisect import bisect_right
from datetime import timedelta

from pipeline.dataset import Command, Dataset, host_matches, parse_time

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

MIN_TOKEN = 4
SUBSTRING = 10
TAIL_SECONDS = 120
TOKEN = re.compile(r"[A-Za-z0-9_.:/\\@-]+")
STOP = {
    "sudo", "id", "sh", "bash", "cat", "ls", "cd", "cp", "mv", "rm", "echo", "true",
    "false", "exit", "root", "user", "tmp", "var", "log", "etc", "usr", "bin", "home",
    "local", "share", "opt", "srv", "run", "dev", "null", "and", "the", "for", "with",
    "on", "to", "in", "of", "a", "an", "it", "is", "as", "at", "by", "or", "if", "then",
    "do", "done", "exec", "eval", "set", "get", "new", "all", "out", "err",
}


def query_tokens(cmd: str) -> set[str]:
    tokens = set()
    for raw in TOKEN.findall(cmd):
        token = raw.strip(".,:;'\"")
        if (not token or token.startswith("-") or token.lower() in STOP
                or re.fullmatch(r"[\d.]+", token) or len(token) < MIN_TOKEN):
            continue
        tokens.add(token.lower())
        if "/" in token:
            tail = token.rstrip("/").rsplit("/", 1)[-1]
            if len(tail) >= MIN_TOKEN and tail.lower() not in STOP:
                tokens.add(tail.lower())
    return tokens


def ceiling(commands: tuple[Command, ...], tokens: list[set[str]], observed: set[int]) -> dict:
    queried = [i for i, t in enumerate(tokens) if t]
    reachable: dict[str, bool] = {}
    for i, command in enumerate(commands):
        for technique in command.techniques:
            reachable[technique] = reachable.get(technique, False) or i in observed
    reached = sum(reachable.values())
    return {
        "commands_with_tokens": len(queried),
        "commands_observable": sum(i in observed for i in queried),
        "command_ceiling": round(sum(i in observed for i in queried) / len(queried), 4) if queried else None,
        "techniques": len(reachable),
        "techniques_reachable": reached,
        "technique_ceiling": round(reached / len(reachable), 4) if reachable else None,
        "unreachable_techniques": sorted(t for t, ok in reachable.items() if not ok),
    }


def query(ds: Dataset) -> dict | None:
    commands = ds.commands
    if not commands:
        print(f"{ds.name}: no `commands:` listed, skipping command-as-query")
        return None
    tokens = [query_tokens(c.cmd) for c in commands]
    starts = [c.time for c in commands]
    # A command's window ends at the next command with a later time; the last one gets a tail.
    ends, following = [], starts[-1] + timedelta(seconds=TAIL_SECONDS)
    for i in reversed(range(len(commands))):
        if i + 1 < len(commands) and starts[i + 1] > starts[i]:
            following = starts[i + 1]
        ends.append(following)
    ends.reverse()
    longest = max(end - start for start, end in zip(starts, ends))
    vocabulary = set().union(*tokens)
    long_tokens = [t for t in vocabulary if len(t) >= SUBSTRING]
    in_window, anywhere = set(), set()

    with ds.normalized.open(encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            host = row["host"]
            if ds.exclude_hosts and host_matches(host, ds.exclude_hosts):
                continue
            message = row["message"]
            present = {t.lower() for t in TOKEN.findall(message)} & vocabulary
            if not present:
                lowered = message.lower()
                present = {t for t in long_tokens if t in lowered}
                if not present:
                    continue
            allowed = lambda i: not commands[i].hosts or host_matches(host, commands[i].hosts)
            anywhere.update(i for i, t in enumerate(tokens) if t & present and allowed(i))
            if not row["timestamp"]:
                continue
            moment = parse_time(row["timestamp"])
            i = bisect_right(starts, moment) - 1
            while i >= 0 and moment - starts[i] <= longest:
                if moment <= ends[i] and tokens[i] & present and allowed(i):
                    in_window.add(i)
                i -= 1

    result = {"dataset": ds.name, "commands": len(commands), "min_token": MIN_TOKEN,
              "substring": SUBSTRING, "tail_seconds": TAIL_SECONDS,
              "window": ceiling(commands, tokens, in_window),
              "anywhere": ceiling(commands, tokens, anywhere)}
    ds.out.mkdir(parents=True, exist_ok=True)
    (ds.out / "query.json").write_text(json.dumps(result, indent=1), encoding="utf-8")

    print(f"{ds.name}: {len(commands)} commands")
    for scope in ("window", "anywhere"):
        r = result[scope]
        print(f"  {scope:<9} {r['commands_observable']}/{r['commands_with_tokens']} commands observable, "
              f"{r['techniques_reachable']}/{r['techniques']} techniques reachable")
    return result
