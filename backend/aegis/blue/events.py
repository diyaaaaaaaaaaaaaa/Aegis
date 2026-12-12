"""Replica activity log: Moto recording -> minimal events (decisions R7-1, R7-9).

The raw recording holds every request's headers (including the signing
header with the caller's key ID) and body (which can hold secrets). An event
keeps only:
  time      from X-Amz-Date (second resolution)
  service   from the signing scope
  action    from the request (query Action, JSON X-Amz-Target, or REST route)
  caller    a lab identity matched by key fingerprint, "aegis" (the dummy
            key Aegis and OpenTofu use), or "unknown" (e.g. temporary keys)
  params    an allow-list of names that say what was touched; never values
            like PolicyDocument, ZipFile, Value or command text
The raw file is deleted in `finally`, even if conversion fails.
"""

from __future__ import annotations

import base64
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from aegis.discovery import secrets as sec

BACKEND_DIR = Path(__file__).resolve().parents[2]
RECORDINGS_DIR = BACKEND_DIR / ".local" / "recordings"
RECORDING = RECORDINGS_DIR / "moto_recording.jsonl"
SESSION_MARKER = RECORDINGS_DIR / "session.json"
DUMMY_KEY = "test"

CRED_RE = re.compile(r"Credential=([^/,\s]+)/\d{8}/([^/]+)/([^/]+)/aws4_request")
# Parameter names kept (they say WHAT was touched, never secret content).
KEEP = {
    "UserName",
    "RoleName",
    "RoleArn",
    "PolicyArn",
    "PolicyName",
    "VersionId",
    "SetAsDefault",
    "FunctionName",
    "InstanceIds",
    "InstanceId",
    "DocumentName",
    "Name",
    "WithDecryption",
    "CommandId",
}
LAMBDA_ROUTES = [
    ("POST", r"^/2015-03-31/functions/?$", "CreateFunction"),
    ("GET", r"^/2015-03-31/functions/?$", "ListFunctions"),
    ("PUT", r"^/2015-03-31/functions/([^/]+)/code$", "UpdateFunctionCode"),
    ("POST", r"^/2015-03-31/functions/([^/]+)/invocations$", "Invoke"),
    ("GET", r"^/2015-03-31/functions/([^/]+)/configuration$", "GetFunctionConfiguration"),
    ("GET", r"^/2015-03-31/functions/([^/]+)$", "GetFunction"),
    ("DELETE", r"^/2015-03-31/functions/([^/]+)$", "DeleteFunction"),
]


class EventsError(RuntimeError):
    pass


def _time(headers: dict) -> str | None:
    raw = headers.get("X-Amz-Date") or headers.get("x-amz-date")
    if not raw:
        return None
    try:
        return datetime.strptime(raw, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def _body(entry: dict) -> str:
    b = entry.get("body") or ""
    if entry.get("body_encoded"):
        try:
            return base64.b64decode(b).decode("utf-8", "replace")
        except ValueError:
            return ""
    return b


def _keep(params: dict) -> dict:
    out = {}
    for k, v in params.items():
        base = k.split(".", 1)[0]
        if base in KEEP:
            out[base] = v if not isinstance(v, list) else (v[0] if len(v) == 1 else v)
    return out


def caller_map(snapshot: dict, fp_key: bytes) -> dict[str, str]:
    """fingerprint -> user name, from the replica's discovery snapshot."""
    return {
        k["fingerprint"]: u["name"]
        for u in snapshot["resources"]["iam"]["users"]
        for k in u.get("access_keys", [])
    }


def convert_line(entry: dict, callers: dict[str, str], fp_key: bytes) -> dict | None:
    headers = entry.get("headers") or {}
    auth = headers.get("Authorization") or headers.get("authorization") or ""
    m = CRED_RE.search(auth)
    if not m:
        return None  # unsigned (e.g. anonymous S3) or not an AWS request: no caller to attribute
    key_id, _region, service = m.group(1), m.group(2), m.group(3)
    if key_id == DUMMY_KEY:
        caller = "aegis"
    else:
        caller = callers.get(sec.fingerprint(fp_key, key_id), "unknown")
    del key_id
    url = urlsplit(entry.get("url", ""))
    method = entry.get("method", "")
    params: dict[str, Any] = {}
    action = ""
    target = headers.get("X-Amz-Target") or headers.get("x-amz-target")
    body = _body(entry)
    if target:  # JSON protocol (ssm)
        action = target.split(".", 1)[-1]
        try:
            params = _keep(json.loads(body or "{}"))
        except ValueError:
            params = {}
    elif service == "lambda":
        path = unquote(url.path)
        for meth, pattern, name in LAMBDA_ROUTES:
            mm = re.match(pattern, path)
            if meth == method and mm:
                action = name
                if mm.groups():
                    params = {"FunctionName": mm.group(1)}
                break
        if action == "CreateFunction":
            try:
                params = _keep(json.loads(body or "{}"))
            except ValueError:
                params = {}
    elif service == "s3":
        parts = unquote(url.path).lstrip("/").split("/", 1)
        params = {"Bucket": parts[0]} | ({"Key": parts[1]} if len(parts) > 1 and parts[1] else {})
        action = {"GET": "GetObject", "HEAD": "HeadObject", "PUT": "PutObject", "DELETE": "DeleteObject"}.get(
            method, method
        )
        if "Key" not in params:
            action = f"Bucket{method.title()}"
    else:  # query protocol (iam, sts, ec2): Action in the form body or query string
        q = parse_qs(body) | parse_qs(url.query)
        action = (q.pop("Action", [""]) or [""])[0]
        params = _keep({k: v for k, v in q.items()})
    if not action:
        return None
    return {"time": _time(headers), "service": service, "action": action, "caller": caller, "params": params}


def convert(recording: Path, snapshot: dict, fp_key: bytes) -> list[dict]:
    """Convert and ALWAYS delete the raw recording (R7-9)."""
    try:
        callers = caller_map(snapshot, fp_key)
        events = []
        with recording.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                ev = convert_line(json.loads(line), callers, fp_key)
                if ev:
                    events.append(ev)
        return events
    finally:
        recording.unlink(missing_ok=True)


def sweep_stale(recordings_dir: Path | None = None) -> bool:
    """Delete a recording left by a crash: one that exists with no active session. True if deleted."""
    d = recordings_dir or RECORDINGS_DIR
    rec, marker = d / RECORDING.name, d / SESSION_MARKER.name
    if rec.exists() and not marker.exists():
        rec.unlink()
        return True
    return False
