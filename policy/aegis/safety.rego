# Aegis safety policy (milestone 4). Default deny: an action is allowed only
# when some rule allows it AND no rule denies it. Every denial has a reason.
#
# Trusted inputs only (decision S17): the registered targets (data.targets),
# the proof catalog (data.catalog), the read list (data.reads), and input.facts,
# which Aegis builds from its own discovery snapshot. Fields a plan supplies
# about itself (e.g. "claims") are never read here.
#
# Input:
#   target       registered target name (looked up in data.targets)
#   kill_switch  true when backend/.local/STOP exists
#   facts        {account, region, resources: {arn: {account, region, tags}}}
#   actions      [{id, plan_id, purpose, operation, rule, resources, params, undoes}]
# Output: data.aegis.safety.decision
package aegis.safety

purposes := {"discover", "prove", "cleanup", "fix"}

forbidden_prefixes := {"organizations:", "account:", "billing:", "aws-portal:"}

delete_identity_ops := {"iam:DeleteUser", "iam:DeleteRole", "iam:DeletePolicy"}

# ---------------------------------------------------------------- targets (S14, S16)

target := data.targets[input.target]

accounts := {t.account_id | some t in data.targets}

kinds_of(acct) := {t.kind | some t in data.targets; t.account_id == acct}

conflicts := {acct | some acct in accounts; count(kinds_of(acct)) > 1}

# emulator-replica: the second Moto server that plays the replica (decision R6-1).
proof_kinds := {"replica", "emulator", "emulator-replica"}

# ---------------------------------------------------------------- catalog helpers

catalog_step(a) := step if {
	some step in data.catalog.rules[a.rule].proof
	step.op == a.operation
}

is_write(a) if a.purpose == "cleanup"

is_write(a) if {
	a.purpose == "prove"
	catalog_step(a).write
}

actions_by_id[a.id] := a if some a in input.actions

# ---------------------------------------------------------------- resource facts (S8, S17)

fact_key(res) := split(res, "/")[0] if startswith(res, "arn:aws:s3:::")

else := res

lab_resource(res) if {
	f := input.facts.resources[fact_key(res)]
	f.account == target.account_id
	f.region in {"", target.region}
	f.tags["aegis:lab"] == "true"
}

new_resource(res) if {
	pattern := sprintf(
		"^arn:aws:lambda:%s:%s:function:%s[a-z0-9-]+$",
		[target.region, target.account_id, data.catalog.new_resource_prefix],
	)
	regex.match(pattern, res)
	not input.facts.resources[res]
}

aws_owned(res) if {
	some tmpl in data.catalog.aws_owned
	res == replace(tmpl, "{region}", target.region)
}

resource_allowed(res) if lab_resource(res)

resource_allowed(res) if new_resource(res)

resource_allowed(res) if aws_owned(res)

# ---------------------------------------------------------------- what allows an action

basis[a.id] contains "read-only discovery call" if {
	some a in input.actions
	a.purpose == "discover"
	a.operation in data.reads
}

basis[a.id] contains "catalog proof step" if {
	some a in input.actions
	a.purpose == "prove"
	catalog_step(a)
}

basis[a.id] contains "catalog cleanup step" if {
	some a in input.actions
	a.purpose == "cleanup"
	proof := actions_by_id[a.undoes]
	proof.purpose == "prove"
	proof.plan_id == a.plan_id
	a.operation in catalog_step(proof).undo
}

# ---------------------------------------------------------------- what denies an action

deny[a.id] contains "no rule allows this action" if {
	some a in input.actions
	not basis[a.id]
}

deny[a.id] contains sprintf("account %s registered as more than one target kind", [acct]) if {
	some a in input.actions
	some acct in conflicts
}

deny[a.id] contains "unknown target" if {
	some a in input.actions
	not target
}

deny[a.id] contains sprintf("unknown purpose %v", [a.purpose]) if {
	some a in input.actions
	not a.purpose in purposes
}

deny[a.id] contains "fixes come in milestone 7 (human-approved)" if {
	some a in input.actions
	a.purpose == "fix"
}

deny[a.id] contains "kill switch is on" if {
	some a in input.actions
	input.kill_switch == true
	a.purpose in {"discover", "prove"}
}

deny[a.id] contains sprintf("operation %s is never allowed", [a.operation]) if {
	some a in input.actions
	some p in forbidden_prefixes
	startswith(a.operation, p)
}

deny[a.id] contains sprintf("%s is only allowed as cleanup", [a.operation]) if {
	some a in input.actions
	a.operation in delete_identity_ops
	a.purpose != "cleanup"
}

deny[a.id] contains "action on one of Aegis's own principals" if {
	some a in input.actions
	some res in a.resources
	res in target.aegis_principals
}

# Proofs and cleanup: only in a replica or the emulator, bound to the registered account (S7, S16).
deny[a.id] contains "writes to the real lab are denied until milestone 7 adds human-approved fixes" if {
	some a in input.actions
	a.purpose in {"prove", "cleanup"}
	target.kind == "real"
}

deny[a.id] contains sprintf("target kind %s cannot run proofs", [target.kind]) if {
	some a in input.actions
	a.purpose in {"prove", "cleanup"}
	not target.kind in proof_kinds
	target.kind != "real"
}

deny[a.id] contains "discovered account is not the account registered for this target" if {
	some a in input.actions
	a.purpose in {"prove", "cleanup"}
	input.facts.account != target.account_id
}

deny[a.id] contains "discovered region is not the region registered for this target" if {
	some a in input.actions
	a.purpose in {"prove", "cleanup"}
	input.facts.region != target.region
}

deny[a.id] contains sprintf("resource %s is not a lab resource of this target (per discovery)", [res]) if {
	some a in input.actions
	a.purpose in {"prove", "cleanup"}
	some res in a.resources
	not resource_allowed(res)
}

deny[a.id] contains sprintf("parameter %s must be %v", [k, v]) if {
	some a in input.actions
	a.purpose == "prove"
	some k, v in catalog_step(a).params
	object.get(a, ["params", k], null) != v
}

deny[a.id] contains "cleanup touches a resource its proof step did not" if {
	some a in input.actions
	a.purpose == "cleanup"
	proof := actions_by_id[a.undoes]
	some res in a.resources
	not res in proof.resources
}

# ---------------------------------------------------------------- plans (S8, S10, S12)

plan_ids := {a.plan_id | some a in input.actions; a.purpose in {"prove", "cleanup"}}

plan_writes(pid) := count([a | some a in input.actions; a.plan_id == pid; is_write(a)])

run_writes := count([a | some a in input.actions; is_write(a)])

plan_deny[pid] contains sprintf("missing cleanup %s for %s", [u, p.id]) if {
	some p in input.actions
	p.purpose == "prove"
	pid := p.plan_id
	some u in object.get(catalog_step(p), "undo", [])
	not has_cleanup(p, u)
}

has_cleanup(p, op) if {
	some c in input.actions
	c.purpose == "cleanup"
	c.undoes == p.id
	c.operation == op
}

plan_deny[pid] contains sprintf("plan has %d write actions (limit %d)", [n, data.limits.max_writes_per_plan]) if {
	some pid in plan_ids
	n := plan_writes(pid)
	n > data.limits.max_writes_per_plan
}

plan_deny[pid] contains sprintf("run has %d write actions (limit %d)", [run_writes, data.limits.max_writes_per_run]) if {
	some pid in plan_ids
	run_writes > data.limits.max_writes_per_run
}

plan_deny[pid] contains "an action in this plan is denied" if {
	some a in input.actions
	pid := a.plan_id
	pid in plan_ids
	not action_allowed(a.id)
}

action_allowed(id) if {
	basis[id]
	not deny[id]
}

allowed_value(id) if action_allowed(id)

else := false

# ---------------------------------------------------------------- output

decision := {
	"conflicts": conflicts,
	"actions": {a.id: {
		"allow": allowed_value(a.id),
		"basis": object.get(basis, a.id, set()),
		"reasons": object.get(deny, a.id, set()),
	} |
		some a in input.actions
	},
	"plans": {pid: {
		"allow": count(object.get(plan_deny, pid, set())) == 0,
		"reasons": object.get(plan_deny, pid, set()),
	} |
		some pid in plan_ids
	},
}
