"""Redaction for anything the project lead pastes into chat (decision R17).

Masks account IDs, access key IDs, ARNs, IPv4 addresses (and CIDRs), AWS
hostnames and instance IDs. Used by `python -m aegis summarize` (tofu output)
and by real-target command output.
"""

from __future__ import annotations

import re

_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\barn:aws[a-z-]*:[^\s\"',)\]}]+"), "<arn>"),
    (re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA|ANPA|AGPA|AIPA)[A-Z0-9]{12,}\b"), "<aws-id>"),
    (re.compile(r"\b[\w.-]+\.(?:amazonaws\.com|on\.aws|aws\.amazon\.com)\b"), "<aws-host>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b"), "<ip>"),
    (re.compile(r"\b\d{12}\b"), "<account>"),
    (re.compile(r"\b(?:i|eni|sg|vpc|subnet|rtb|igw|acl|ami|vol)-[0-9a-f]{8,17}\b"), "<resource-id>"),
]


def redact(text: str) -> str:
    for pattern, mask in _RULES:
        text = pattern.sub(mask, text)
    return text


_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_PLAN = re.compile(r"^(Plan: .*|No changes\..*|Apply complete!.*|Destroy complete!.*|Changes to Outputs:.*)$")
_ACTION = re.compile(
    r"^\s*# (?P<addr>[\w.\[\]\"-]+) (?P<what>will be created|will be destroyed"
    r"|will be updated in-place|must be replaced|will be read during apply)"
)
_DONE = re.compile(
    r"^(?P<addr>[\w.\[\]\"-]+): (?P<what>Creation complete|Destruction complete|Modifications complete)"
)


def _rtype(addr: str) -> str:
    """Resource type of an address, e.g. module.x.aws_iam_user.y["k"] -> aws_iam_user."""
    segs = addr.split(".")
    for i, s in enumerate(segs):
        if s == "data" and i + 1 < len(segs):
            return f"data.{segs[i + 1]}"
        if s.startswith(("aws_", "random_", "archive_")):
            return s
    return segs[0]


def summarize_tofu(text: str) -> str:
    """Counts per resource type and action, the plan/apply/destroy lines and
    errors. Nothing else, and everything redacted."""
    counts: dict[tuple[str, str], int] = {}
    totals, errors = [], []
    lines = _ANSI.sub("", text).splitlines()
    for n, line in enumerate(lines):
        m = _ACTION.match(line) or _DONE.match(line)
        if m:
            key = (m.group("what"), _rtype(m.group("addr")))
            counts[key] = counts.get(key, 0) + 1
        elif _PLAN.match(line.strip()):
            totals.append(line.strip())
        elif line.strip().startswith(("Error:", "│ Error:", "Warning:", "│ Warning:")):
            block = [line.strip("│ ").strip()] + [
                x.strip("│ ").strip() for x in lines[n + 1 : n + 6] if x.strip("│ ").strip()
            ]
            errors.append(" / ".join(block))
    out = ["tofu summary (redacted):"]
    out += [f"  {what}: {rtype} x{c}" for (what, rtype), c in sorted(counts.items())]
    out += [f"  {t}" for t in totals] or ["  (no plan/apply/destroy totals found)"]
    out += [f"  {e}" for e in errors]
    return redact("\n".join(out))
