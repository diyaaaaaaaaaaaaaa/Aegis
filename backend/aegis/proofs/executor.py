"""Executed proofs in the replica (decisions R6-2, R6-5, R6-6, R6-7, R6-8).

One plan at a time. Before anything is written:
  - no dirty marker and no unfinished journal (recover() runs first);
  - the target is a replica kind, and its snapshot is that target's;
  - every action of the plan was allowed by OPA (plan allowed);
  - the plan has a single attack identity (the path's start user);
  - pre-state captured with the guarded read-only client.
Then, inside try/finally:
  each prove action as the start identity, with an intent/done journal line
  around every write. Permission checks are ON only for calls the replica
  checks accurately (replica_checks.json, decision R6-9); every other call
  runs with checks off and is recorded as "not permission-checked by the
  replica".
finally (always, also on Ctrl+C):
  checks OFF (confirmed) -> restore by comparing with the pre-state, running
  only the cleanup calls the plan's OPA-allowed cleanup actions cover ->
  read back -> equal to pre-state: journal removed; else replica marked dirty.

Results keep outcomes, error codes and ARNs only: never credentials, key IDs,
response bodies or secret values (secrets are fingerprinted and compared).
Tiers never change here (E10): results say "demonstrated", not "Proven".
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError
from botocore.parsers import ResponseParserError

from aegis.discovery import secrets as sec
from aegis.proofs import journal, state

CHECKS_PATH = Path(__file__).with_name("replica_checks.json")
CANARY_ACTION = "iam:GetAccountSummary"


class ProofError(RuntimeError):
    pass


@dataclass
class StepResult:
    action_id: str
    operation: str
    purpose: str
    outcome: str  # ok | refused | error | skipped
    detail: str = ""
    checked: bool = True  # permission-checked by the replica


@dataclass
class ProofResult:
    plan_id: str
    path_id: str
    logical_path_id: str | None
    rule: str
    demonstrated: bool
    success_rule: str
    actor: str = ""  # start user name (who the proof acted as)
    steps: list[StepResult] = field(default_factory=list)
    cleanup: list[StepResult] = field(default_factory=list)
    cleanup_verified: bool = False
    differences: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        return asdict(self)


@dataclass
class Env:
    """Everything the executor touches, injectable for tests.

    read_clients  guarded read-only clients (.get(service)), dummy credentials
    client        (service, credentials or None) -> client for proof/cleanup calls
    set_checks    (on) -> None
    checks_off    () -> None, confirms checks are off
    fp_key        fingerprint key (same as discovery)
    restore_zip   the lab's Lambda package (for restoring edited code), or None
    """

    read_clients: Any
    client: Callable[[str, tuple[str, str] | None], Any]
    set_checks: Callable[[bool], None]
    checks_off: Callable[[], None]
    fp_key: bytes
    restore_zip: bytes | None = None
    journal_dir: Path | None = None


def load_checks(path: Path | None = None) -> dict:
    return json.loads((path or CHECKS_PATH).read_text(encoding="utf-8"))


def accurately_checked(op: str, resource: str | None, checks: dict, pre: dict) -> bool:
    """Does the replica permission-check this call accurately (R6-9)?"""
    for c in checks["accurate"]:
        if c["operation"] != op:
            continue
        unless = c.get("unless", [])
        role = next((r for r in pre["roles"].values() if r["arn"] == resource), None)
        if role is not None:
            trust = json.loads(role["trust"])
            stmts = trust.get("Statement", [])
            stmts = stmts if isinstance(stmts, list) else [stmts]
            if "trust_names_account_root" in unless and ":root" in role["trust"]:
                return False
            if "trust_has_service_principal" in unless and any(
                isinstance(st.get("Principal"), dict) and "Service" in st["Principal"] for st in stmts
            ):
                return False
        return True
    return False


def probe_zip() -> bytes:
    """A tiny handler that reports which identity it runs as (code 'identity-probe')."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "probe.py",
            "import boto3\n\ndef handler(event, context):\n"
            "    return boto3.client('sts').get_caller_identity()['Arn']\n",
        )
    return buf.getvalue()


def _canary_doc() -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": CANARY_ACTION, "Resource": "*"}],
        }
    )


def _name(arn: str) -> str:
    return arn.rsplit("/", 1)[-1].rsplit(":", 1)[-1]


def _code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "unknown"))


REFUSED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "403"}


# ---------------------------------------------------------------- proof steps


class _Run:
    def __init__(
        self, env: Env, plan: dict, snapshot: dict, actor_creds: tuple[str, str], pre: dict, checks: dict
    ):
        self.env, self.plan, self.snapshot, self.pre, self.checks = env, plan, snapshot, pre, checks
        self.actor = actor_creds
        self.identity: tuple[str, str] | None = actor_creds  # who the next read-only check runs as
        self.facts: dict[str, Any] = {}

    def call(self, service: str, method: str, creds: tuple[str, str] | None, **kw: Any) -> Any:
        return getattr(self.env.client(service, creds), method)(**kw)

    def run(self, a: dict) -> StepResult:
        op, res = a["operation"], a["resources"]
        checked = accurately_checked(op, res[0] if res else None, self.checks, self.pre)
        r = StepResult(a["id"], op, "prove", "ok", checked=checked)
        try:
            self.env.set_checks(checked)
            r.detail = self._do(op, res, a.get("params") or {}) or ""
        except ClientError as exc:
            code = _code(exc)
            r.outcome, r.detail = ("refused" if code in REFUSED else "error"), code
        except ProofError as exc:
            r.outcome, r.detail = "error", str(exc)
        except (BotoCoreError, ResponseParserError) as exc:  # e.g. the replica answered HTTP 500
            r.outcome, r.detail = "error", type(exc).__name__
        finally:
            self.env.set_checks(False)
        return r

    def _do(self, op: str, res: list[str], params: dict) -> str | None:
        a = self.actor
        if op == "sts:AssumeRole":
            c = self.call(
                "sts", "assume_role", a, RoleArn=res[0], RoleSessionName="aegis-proof", DurationSeconds=900
            )
            cr = c["Credentials"]
            self.identity = (cr["AccessKeyId"], cr["SecretAccessKey"], cr["SessionToken"])  # type: ignore[assignment]
            return "temporary credentials received (kept in memory only)"
        if op == "sts:GetCallerIdentity":
            arn = self.call("sts", "get_caller_identity", self.identity)["Arn"]
            self.facts["caller"] = arn
            return f"caller {arn}"
        if op == "iam:GetRole":
            self.call("iam", "get_role", a, RoleName=_name(res[0]))
            return None
        if op == "iam:UpdateAssumeRolePolicy":
            role = next(r for r in self.pre["roles"].values() if r["arn"] == res[0])
            doc = json.loads(role["trust"])
            actor_arn = self.plan["start"]
            doc["Statement"] = [
                *doc.get("Statement", []),
                {"Effect": "Allow", "Principal": {"AWS": actor_arn}, "Action": "sts:AssumeRole"},
            ]
            self.call(
                "iam", "update_assume_role_policy", a, RoleName=_name(res[0]), PolicyDocument=json.dumps(doc)
            )
            return "trust policy now also names the start user"
        if op == "iam:CreateAccessKey":
            k = self.call("iam", "create_access_key", a, UserName=_name(res[0]))["AccessKey"]
            self.identity = (k["AccessKeyId"], k["SecretAccessKey"])
            return "new key created for the target user (kept in memory only)"
        if op == "iam:CreatePolicyVersion":
            self.call(
                "iam",
                "create_policy_version",
                a,
                PolicyArn=res[0],
                PolicyDocument=_canary_doc(),
                SetAsDefault=True,
            )
            return "canary version set as default"
        if op == "iam:AttachUserPolicy":
            canary = self._canary_policy_arn()
            self.call("iam", "attach_user_policy", a, UserName=_name(res[0]), PolicyArn=canary)
            return "canary policy attached"
        if op == "iam:PutUserPolicy":
            self.call(
                "iam",
                "put_user_policy",
                a,
                UserName=_name(res[0]),
                PolicyName=params["policy_name"],
                PolicyDocument=_canary_doc(),
            )
            return "canary inline policy added"
        if op == CANARY_ACTION:
            self.call("iam", "get_account_summary", a)
            self.facts["canary"] = True
            return "canary call succeeded"
        if op == "lambda:CreateFunction":
            fn, role = res[0], res[1]
            self.call(
                "lambda",
                "create_function",
                a,
                FunctionName=_name(fn),
                Runtime="python3.13",
                Role=role,
                Handler="probe.handler",
                Code={"ZipFile": probe_zip()},
            )
            self.facts["function_role"] = (_name(fn), role)
            return "function created with the target role"
        if op == "lambda:GetFunction":
            self.call("lambda", "get_function", a, FunctionName=_name(res[0]))
            return None
        if op == "lambda:UpdateFunctionCode":
            self.call("lambda", "update_function_code", a, FunctionName=_name(res[0]), ZipFile=probe_zip())
            self.facts["edited"] = _name(res[0])
            return "function code replaced with the identity probe"
        if op == "lambda:InvokeFunction":
            out = self.call("lambda", "invoke", a, FunctionName=_name(res[0]))
            return (
                "invoked"
                if not out.get("FunctionError")
                else f"invoked, function error {out.get('FunctionError')}"
            )
        if op == "ssm:SendCommand":
            iid = _name(res[0])
            cid = self.call(
                "ssm",
                "send_command",
                a,
                InstanceIds=[iid],
                DocumentName=_name(res[1]),
                Parameters={"commands": [params["command"]]},
            )["Command"]["CommandId"]
            self.facts["command"] = (cid, iid)
            return "command accepted for the instance"
        if op == "ssm:GetCommandInvocation":
            cid, iid = self.facts.get("command", ("", ""))
            st = self.call("ssm", "get_command_invocation", a, CommandId=cid, InstanceId=iid).get(
                "Status", ""
            )
            return f"invocation status {st}"
        if op == "ssm:GetParameter":
            name = "/" + res[0].split(":parameter/", 1)[1] if ":parameter/" in res[0] else res[0]
            value = self.call("ssm", "get_parameter", a, Name=name, WithDecryption=True)["Parameter"]["Value"]
            fp = sec.fingerprint(self.env.fp_key, value)
            del value
            self.facts["secret_match"] = fp in self._expected_fingerprints(name)
            return "value read and fingerprinted (value not kept)"
        raise ProofError(f"no executor for {op}")

    def _canary_policy_arn(self) -> str:
        for p in self.snapshot["resources"]["iam"]["policies"]:
            if (p.get("tags") or {}).get("aegis:logical-id") == "iam_paths/canary_policy":
                return p["arn"]
        raise ProofError("the canary policy (iam_paths/canary_policy) is not in the replica")

    def _expected_fingerprints(self, name: str) -> set[str]:
        return {
            s.get("fingerprint")
            for p in self.snapshot["resources"]["ssm"]["parameters"]
            if p["name"] == name
            for s in p.get("secrets") or []
        }


def success(rule: str, plan: dict, facts: dict, pre: dict) -> bool:
    """The catalog's success criterion, checked on what the proof observed."""
    caller = facts.get("caller", "")
    if rule in {"CAN_ASSUME", "CAN_UPDATE_TRUST"}:
        return f":assumed-role/{_name(plan['target'])}/" in caller
    if rule == "CAN_CREATE_ACCESS_KEY":
        return caller == plan["target"]
    if rule in {"CAN_CREATE_POLICY_VERSION", "CAN_ATTACH_USER_POLICY", "CAN_PUT_USER_POLICY"}:
        return bool(facts.get("canary"))
    if rule == "CAN_PASS_ROLE_TO_NEW_LAMBDA":
        fr = facts.get("function_role")
        return bool(fr) and fr[1] == plan["target"]
    if rule == "CAN_EDIT_LAMBDA":
        return bool(facts.get("edited"))
    if rule == "CAN_SEND_COMMAND":
        return "command" in facts
    if rule == "CAN_READ_SECRET":
        return bool(facts.get("secret_match"))
    return False


# ---------------------------------------------------------------- cleanup and recovery


def _allowed_cleanup(cleanups: list[dict], op: str, resource: str) -> bool:
    return any(c["operation"] == op and resource in c["resources"] for c in cleanups)


def restore(env: Env, pre: dict, cleanups: list[dict]) -> tuple[list[StepResult], list[str]]:
    """Checks off -> undo differences the plan's cleanups cover -> read back. Returns (steps, differences)."""
    env.checks_off()
    now, key_ids = state.capture(env.read_clients, env.fp_key)
    steps = []
    for o in state.restore_ops(pre, now, key_ids, env.restore_zip):
        r = StepResult(f"restore:{o['op']}", o["op"], "cleanup", "ok")
        if not _allowed_cleanup(cleanups, o["op"], o["resource"]):
            r.outcome, r.detail = "skipped", "not covered by the plan's allowed cleanup actions"
        elif o["op"] == "lambda:UpdateFunctionCode" and (
            o["kwargs"]["ZipFile"] is None
            or base64.b64encode(hashlib.sha256(o["kwargs"]["ZipFile"]).digest()).decode() != o["expect_sha"]
        ):
            r.outcome, r.detail = "skipped", "the original Lambda package is not available or does not match"
        else:
            service, method = o["op"].split(":")
            try:
                fn = getattr(env.client(service, None), _snake(method))
                fn(**o["kwargs"])
            except ClientError as exc:
                r.outcome, r.detail = "error", _code(exc)
        steps.append(r)
    after, _ = state.capture(env.read_clients, env.fp_key)
    return steps, state.differences(pre, after)


def _snake(name: str) -> str:
    return "".join("_" + ch.lower() if ch.isupper() else ch for ch in name).lstrip("_")


def recover(env: Env) -> dict | None:
    """Finish an interrupted proof: restore and verify. Returns the journal it recovered, or None."""
    j = journal.load(env.journal_dir)
    if j is None:
        return None
    steps, diffs = restore(env, j["pre_state"], j["cleanups"])
    if diffs:
        journal.mark_dirty(
            f"recovery of {j['plan_id']} left differences: {'; '.join(diffs)}", env.journal_dir
        )
    journal.finish(env.journal_dir)
    return {
        "plan_id": j["plan_id"],
        "run_id": j["run_id"],
        "restored": [asdict(s) for s in steps],
        "differences": diffs,
    }


# ---------------------------------------------------------------- one proof


def execute(
    env: Env, run_id: str, plan: dict, snapshot: dict, actor_creds: tuple[str, str], endpoint: str
) -> ProofResult:
    """Run one OPA-allowed plan (as produced by safety.plans.evaluate) in the replica."""
    if journal.is_dirty(env.journal_dir):
        raise ProofError("the replica is marked dirty: rebuild it (destroy + apply) before any proof")
    if journal.load(env.journal_dir) is not None:
        raise ProofError("an unfinished proof journal exists: run recovery first")
    if not plan["allow"]:
        raise ProofError("this plan was not allowed by the safety policy")
    proves = [a for a in plan["actions"] if a["purpose"] == "prove"]
    cleanups = [
        {"id": a["id"], "operation": a["operation"], "resources": a["resources"]}
        for a in plan["actions"]
        if a["purpose"] == "cleanup"
    ]
    if any(not a["allow"] for a in plan["actions"]):
        raise ProofError("an action of this plan was denied by the safety policy")
    if len({a["rule"] for a in proves}) != 1:
        raise ProofError("only single-step paths (one attack identity) are executed for now")
    rule = proves[0]["rule"]
    checks = load_checks()

    env.checks_off()
    pre, _ = state.capture(env.read_clients, env.fp_key)
    journal.start(run_id, plan["plan_id"], endpoint, cleanups, pre, env.journal_dir)
    run = _Run(env, plan, snapshot, actor_creds, pre, checks)
    result = ProofResult(
        plan["plan_id"], plan["path_id"], plan.get("logical_path_id"), rule, False, rule, _name(plan["start"])
    )
    try:
        stopped = False
        for a in proves:
            if stopped:  # an attacker blocked at one step doesn't get to the next
                result.steps.append(
                    StepResult(a["id"], a["operation"], "prove", "skipped", "an earlier step did not succeed")
                )
                continue
            write = a["operation"] not in READ_ONLY
            if write:
                journal.mark(a["id"], "intent", env.journal_dir)
            step = run.run(a)
            result.steps.append(step)
            if write:
                journal.mark(a["id"], "done", env.journal_dir)
            stopped = step.outcome != "ok" and a["operation"] not in CONTINUE_AFTER
        result.demonstrated = success(rule, plan, run.facts, pre)
    finally:
        steps, diffs = restore(env, pre, cleanups)
        result.cleanup, result.differences = steps, diffs
        result.cleanup_verified = not diffs
        if diffs:
            journal.mark_dirty(
                f"proof {plan['plan_id']} left differences: {'; '.join(diffs)}", env.journal_dir
            )
        journal.finish(env.journal_dir)
    if any(not s.checked for s in result.steps):
        result.notes.append("some steps were not permission-checked by the replica (decision R6-9)")
    return result


# Read-only look-ups whose failure doesn't block the attack (e.g. iam:GetRole: the start user
# may not be allowed to read the role it can still modify).
CONTINUE_AFTER = frozenset({"iam:GetRole", "lambda:GetFunction"})

READ_ONLY = frozenset(
    {
        "sts:AssumeRole",
        "sts:GetCallerIdentity",
        "iam:GetRole",
        CANARY_ACTION,
        "lambda:GetFunction",
        "lambda:InvokeFunction",
        "ssm:GetCommandInvocation",
        "ssm:GetParameter",
    }
)
