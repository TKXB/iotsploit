"""Summarize a bundled sample without opening connections or devices."""

import json
from collections import Counter
from importlib.resources import files

from iotsploit_core.core.exploit_spec import ExploitResult


def run(_interaction) -> ExploitResult:
    sample = files(__package__).joinpath("sample.json")
    records = json.loads(sample.read_text(encoding="utf-8"))
    statuses = dict(Counter(record["status"] for record in records))
    return ExploitResult(True, f"Read {len(records)} saved sample records.", {"status_counts": statuses})
