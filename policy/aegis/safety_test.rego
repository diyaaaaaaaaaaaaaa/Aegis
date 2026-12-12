package aegis.safety_test

import data.aegis.safety

acct := "123456789012"

other_acct := "111111111111"

region := "ap-south-1"

user := "arn:aws:iam::123456789012:user/aegis-lab-u"

admin_user := "arn:aws:iam::123456789012:user/aegis-lab-admin-user"

role := "arn:aws:iam::123456789012:role/aegis-lab-admin-role"

untagged_role := "arn:aws:iam::123456789012:role/not-lab"

bucket := "arn:aws:s3:::aegis-lab-data"

instance := "arn:aws:ec2:ap-south-1:123456789012:instance/i-1"

new_fn := "arn:aws:lambda:ap-south-1:123456789012:function:aegis-proof-p1"

lab := {"aegis:lab": "true"}

facts := {"account": acct, "region": region, "resources": {
	user: {"account": acct, "region": "", "tags": lab},
	admin_user: {"account": acct, "region": "", "tags": lab},
	role: {"account": acct, "region": "", "tags": lab},
	untagged_role: {"account": acct, "region": "", "tags": {}},
	bucket: {"account": acct, "region": region, "tags": lab},
	instance: {"account": acct, "region": region, "tags": lab},
}}

inp(actions) := {"target": "emulator", "kill_switch": false, "facts": facts, "actions": actions}

decide(i) := d if {
	d := safety.decision with input as i
}

act(id, purpose, op, rule, resources, params) := {
	"id": id, "plan_id": "p1", "purpose": purpose, "operation": op,
	"rule": rule, "resources": resources, "params": params,
}

assume := act("a1", "prove", "sts:AssumeRole", "CAN_ASSUME", [role], {"duration_seconds": 900})

create_key := act("k1", "prove", "iam:CreateAccessKey", "CAN_CREATE_ACCESS_KEY", [admin_user], {})

delete_key := object.union(
	act("k2", "cleanup", "iam:DeleteAccessKey", "CAN_CREATE_ACCESS_KEY", [admin_user], {}),
	{"undoes": "k1"},
)

allowed(d, id) if d.actions[id].allow == true

denied_with(d, id, text) if {
	d.actions[id].allow == false
	some r in d.actions[id].reasons
	contains(r, text)
}

# ---------------------------------------------------------------- discover

test_discover_read_allowed if {
	d := decide(inp([act("r1", "discover", "iam:GetAccountAuthorizationDetails", null, [], {})]))
	allowed(d, "r1")
}

test_discover_unlisted_call_denied if {
	d := decide(inp([act("r1", "discover", "iam:CreateUser", null, [], {})]))
	denied_with(d, "r1", "no rule allows")
}

test_discover_allowed_on_real_target if {
	targets := object.union(data.targets, {"lab": {"kind": "real", "account_id": other_acct, "region": region, "aegis_principals": []}})
	i := object.union(inp([act("r1", "discover", "sts:GetCallerIdentity", null, [], {})]), {"target": "lab"})
	d := safety.decision with input as i with data.targets as targets
	allowed(d, "r1")
}

# ---------------------------------------------------------------- prove (S8)

test_catalog_proof_allowed_and_plan_allowed if {
	d := decide(inp([assume]))
	allowed(d, "a1")
	d.plans.p1.allow == true
}

test_operation_not_in_catalog_denied if {
	d := decide(inp([act("a1", "prove", "iam:CreateUser", "CAN_ASSUME", [role], {})]))
	denied_with(d, "a1", "no rule allows")
}

test_unknown_rule_denied if {
	d := decide(inp([act("a1", "prove", "sts:AssumeRole", "CAN_TELEPORT", [role], {})]))
	denied_with(d, "a1", "no rule allows")
}

test_wrong_parameter_denied if {
	d := decide(inp([act("a1", "prove", "sts:AssumeRole", "CAN_ASSUME", [role], {"duration_seconds": 3600})]))
	denied_with(d, "a1", "parameter duration_seconds")
}

test_canary_document_required if {
	ok := act("v1", "prove", "iam:CreatePolicyVersion", "CAN_CREATE_POLICY_VERSION", [role], {"document": "canary", "set_as_default": true})
	bad := object.union(ok, {"id": "v2", "params": {"document": "admin", "set_as_default": true}})
	d := decide(inp([ok, bad]))
	not denied_with(d, "v1", "parameter")
	denied_with(d, "v2", "parameter document")
}

test_untagged_resource_denied if {
	d := decide(inp([act("a1", "prove", "sts:AssumeRole", "CAN_ASSUME", [untagged_role], {"duration_seconds": 900})]))
	denied_with(d, "a1", "not a lab resource")
}

test_s3_object_uses_its_bucket_facts if {
	d := decide(inp([
		act("o1", "prove", "s3:GetObject", "CAN_READ_OBJECTS", [concat("/", [bucket, "scripts/deploy.sh"])], {}),
		act("o2", "prove", "s3:GetObject", "CAN_READ_OBJECTS", ["arn:aws:s3:::someone-else/x"], {}),
	]))
	allowed(d, "o1")
	denied_with(d, "o2", "not a lab resource")
}

# ---------------------------------------------------------------- S17: a plan can't vouch for itself

test_claimed_lab_tags_and_account_are_ignored if {
	claims := {"claims": {"tags": lab, "account": acct, "kind": "replica", "region": region}}
	untagged := object.union(act("c1", "prove", "sts:AssumeRole", "CAN_ASSUME", [untagged_role], {"duration_seconds": 900}), claims)
	missing := object.union(
		act("c2", "prove", "sts:AssumeRole", "CAN_ASSUME", ["arn:aws:iam::123456789012:role/aegis-lab-not-discovered"], {"duration_seconds": 900}),
		claims,
	)
	elsewhere := object.union(
		act("c3", "prove", "sts:AssumeRole", "CAN_ASSUME", ["arn:aws:iam::999999999999:role/aegis-lab-admin-role"], {"duration_seconds": 900}),
		claims,
	)
	d := decide(inp([untagged, missing, elsewhere]))
	denied_with(d, "c1", "not a lab resource")
	denied_with(d, "c2", "not a lab resource")
	denied_with(d, "c3", "not a lab resource")
}

test_facts_in_another_account_than_registered_denied if {
	f := object.union(facts, {"resources": {role: {"account": other_acct, "region": "", "tags": lab}}})
	d := decide(object.union(inp([assume]), {"facts": f}))
	denied_with(d, "a1", "not a lab resource")
}

# ---------------------------------------------------------------- S16: target bound to account identity

replica_targets := object.union(data.targets, {"replica": {"kind": "replica", "account_id": other_acct, "region": region, "aegis_principals": []}})

test_plan_labelled_replica_in_unregistered_account_denied if {
	i := object.union(inp([assume]), {"target": "replica"})
	d := safety.decision with input as i with data.targets as replica_targets
	denied_with(d, "a1", "discovered account is not the account registered")
}

test_plan_in_registered_replica_account_allowed if {
	rf := {"account": other_acct, "region": region, "resources": {"arn:aws:iam::111111111111:role/aegis-lab-admin-role": {"account": other_acct, "region": "", "tags": lab}}}
	a := object.union(assume, {"resources": ["arn:aws:iam::111111111111:role/aegis-lab-admin-role"]})
	i := {"target": "replica", "kill_switch": false, "facts": rf, "actions": [a]}
	d := safety.decision with input as i with data.targets as replica_targets
	allowed(d, "a1")
}

test_region_mismatch_denied if {
	f := object.union(facts, {"region": "us-east-1"})
	d := decide(object.union(inp([assume]), {"facts": f}))
	denied_with(d, "a1", "discovered region is not the region registered")
}

conflict_check(kind) if {
	targets := object.union(data.targets, {"dup": {"kind": kind, "account_id": acct, "region": region, "aegis_principals": []}})
	i := inp([assume, act("r1", "discover", "sts:GetCallerIdentity", null, [], {})])
	d := safety.decision with input as i with data.targets as targets
	denied_with(d, "a1", "registered as more than one target kind")
	denied_with(d, "r1", "registered as more than one target kind")
	acct in d.conflicts
}

test_account_registered_as_real_and_emulator_denies_everything if conflict_check("real")

test_account_registered_as_real_and_replica_denies_everything if {
	targets := {
		"lab": {"kind": "real", "account_id": other_acct, "region": region, "aegis_principals": []},
		"replica": {"kind": "replica", "account_id": other_acct, "region": region, "aegis_principals": []},
	}
	i := object.union(inp([act("r1", "discover", "sts:GetCallerIdentity", null, [], {})]), {"target": "lab"})
	d := safety.decision with input as i with data.targets as targets
	denied_with(d, "r1", "registered as more than one target kind")
}

test_same_kind_twice_is_not_a_conflict if {
	targets := object.union(data.targets, {"emulator-2": {"kind": "emulator", "account_id": acct, "region": region, "aegis_principals": []}})
	d := safety.decision with input as inp([assume]) with data.targets as targets
	allowed(d, "a1")
}

# ---------------------------------------------------------------- S7, S13: real lab and hard floor

test_real_target_denies_proofs if {
	targets := object.union(data.targets, {"lab": {"kind": "real", "account_id": acct, "region": region, "aegis_principals": []}})
	i := object.union(inp([assume]), {"target": "lab"})
	d := safety.decision with input as i with data.targets as {"lab": targets.lab}
	denied_with(d, "a1", "denied until milestone 7")
}

test_unknown_target_denied if {
	d := decide(object.union(inp([assume]), {"target": "nowhere"}))
	denied_with(d, "a1", "unknown target")
}

test_fix_denied if {
	d := decide(inp([act("f1", "fix", "iam:DetachUserPolicy", null, [user], {})]))
	denied_with(d, "f1", "milestone 7")
}

test_unknown_purpose_denied if {
	d := decide(inp([act("u1", "explore", "sts:GetCallerIdentity", null, [], {})]))
	denied_with(d, "u1", "unknown purpose")
}

test_forbidden_operation_denied if {
	d := decide(inp([act("x1", "discover", "organizations:ListAccounts", null, [], {})]))
	denied_with(d, "x1", "never allowed")
}

test_delete_identity_only_as_cleanup if {
	d := decide(inp([act("x1", "prove", "iam:DeleteRole", "CAN_ASSUME", [role], {})]))
	denied_with(d, "x1", "only allowed as cleanup")
}

test_aegis_principal_denied if {
	targets := {"emulator": object.union(data.targets.emulator, {"aegis_principals": [role]})}
	d := safety.decision with input as inp([assume]) with data.targets as targets
	denied_with(d, "a1", "Aegis's own principals")
}

# ---------------------------------------------------------------- S11: kill switch

test_kill_switch_denies_discover_and_prove_but_not_cleanup if {
	i := object.union(inp([create_key, delete_key, act("r1", "discover", "sts:GetCallerIdentity", null, [], {})]), {"kill_switch": true})
	d := decide(i)
	denied_with(d, "k1", "kill switch")
	denied_with(d, "r1", "kill switch")
	allowed(d, "k2")
}

# ---------------------------------------------------------------- S10: cleanup

test_cleanup_with_its_proof_allowed if {
	d := decide(inp([create_key, delete_key]))
	allowed(d, "k1")
	allowed(d, "k2")
	d.plans.p1.allow == true
}

test_cleanup_without_a_proof_denied if {
	orphan := object.union(delete_key, {"undoes": "nothing"})
	d := decide(inp([orphan]))
	denied_with(d, "k2", "no rule allows")
}

test_cleanup_op_not_in_undo_denied if {
	wrong := object.union(delete_key, {"operation": "iam:DeleteUserPolicy"})
	d := decide(inp([create_key, wrong]))
	denied_with(d, "k2", "no rule allows")
}

test_cleanup_on_other_resource_denied if {
	wrong := object.union(delete_key, {"resources": [user]})
	d := decide(inp([create_key, wrong]))
	denied_with(d, "k2", "did not")
}

test_cleanup_from_another_plan_denied if {
	other := object.union(delete_key, {"plan_id": "p2"})
	d := decide(inp([create_key, other]))
	denied_with(d, "k2", "no rule allows")
}

test_missing_cleanup_denies_the_plan if {
	d := decide(inp([create_key]))
	allowed(d, "k1")
	d.plans.p1.allow == false
	some r in d.plans.p1.reasons
	contains(r, "missing cleanup iam:DeleteAccessKey")
}

test_denied_action_denies_its_plan if {
	d := decide(inp([create_key, delete_key, act("x", "prove", "iam:CreateUser", "CAN_ASSUME", [role], {})]))
	d.plans.p1.allow == false
}

# ---------------------------------------------------------------- new and AWS-owned resources

test_new_proof_function_allowed_with_cleanup if {
	create := act("n1", "prove", "lambda:CreateFunction", "CAN_PASS_ROLE_TO_NEW_LAMBDA", [new_fn, role], {"code": "identity-probe"})
	remove := object.union(act("n2", "cleanup", "lambda:DeleteFunction", "CAN_PASS_ROLE_TO_NEW_LAMBDA", [new_fn], {}), {"undoes": "n1"})
	d := decide(inp([create, remove]))
	allowed(d, "n1")
	allowed(d, "n2")
}

test_new_function_needs_prefix_and_target_account if {
	no_prefix := act("n1", "prove", "lambda:CreateFunction", "CAN_PASS_ROLE_TO_NEW_LAMBDA", ["arn:aws:lambda:ap-south-1:123456789012:function:evil", role], {"code": "identity-probe"})
	wrong_acct := object.union(no_prefix, {"id": "n2", "resources": ["arn:aws:lambda:ap-south-1:999999999999:function:aegis-proof-x", role]})
	d := decide(inp([no_prefix, wrong_acct]))
	denied_with(d, "n1", "not a lab resource")
	denied_with(d, "n2", "not a lab resource")
}

test_run_shell_document_is_the_only_aws_owned_resource if {
	ok := act("s1", "prove", "ssm:SendCommand", "CAN_SEND_COMMAND", [instance, "arn:aws:ssm:ap-south-1::document/AWS-RunShellScript"], {"command": "aws sts get-caller-identity"})
	bad := object.union(ok, {"id": "s2", "resources": [instance, "arn:aws:ssm:ap-south-1::document/AWS-RunPowerShellScript"]})
	d := decide(inp([ok, bad]))
	allowed(d, "s1")
	denied_with(d, "s2", "not a lab resource")
	d.plans.p1.allow == false
}

test_write_without_cleanup_allowed_when_catalog_says_so if {
	d := decide(inp([act("s1", "prove", "ssm:SendCommand", "CAN_SEND_COMMAND", [instance, "arn:aws:ssm:ap-south-1::document/AWS-RunShellScript"], {"command": "aws sts get-caller-identity"})]))
	d.plans.p1.allow == true
}

# ---------------------------------------------------------------- S12: budgets

pair(n, plan) := [
	object.union(create_key, {"id": sprintf("k%d-%s", [n, plan]), "plan_id": plan}),
	object.union(delete_key, {"id": sprintf("d%d-%s", [n, plan]), "plan_id": plan, "undoes": sprintf("k%d-%s", [n, plan])}),
]

test_plan_over_budget_denied if {
	actions := [a | some n in numbers.range(1, 11); some a in pair(n, "p1")]
	d := decide(inp(actions))
	d.plans.p1.allow == false
	some r in d.plans.p1.reasons
	contains(r, "22 write actions (limit 20)")
}

test_plan_at_budget_allowed if {
	actions := [a | some n in numbers.range(1, 10); some a in pair(n, "p1")]
	d := decide(inp(actions))
	d.plans.p1.allow == true
}

test_run_over_budget_denies_every_plan if {
	actions := [a | some n in numbers.range(1, 51); some a in pair(n, sprintf("p%d", [n]))]
	d := decide(inp(actions))
	d.plans.p1.allow == false
	some r in d.plans.p7.reasons
	contains(r, "run has 102 write actions (limit 100)")
}

# ---------------------------------------------------------------- data sanity

test_read_list_has_37_calls if count(data.reads) == 37

test_catalog_proof_ops_unique_per_rule if {
	every rule in data.catalog.rules {
		ops := [s.op | some s in rule.proof]
		count(ops) == count({o | some o in ops})
	}
}

test_unknown_target_kind_cannot_run_proofs if {
	targets := {"staging": {"kind": "staging", "account_id": acct, "region": region, "aegis_principals": []}}
	i := object.union(inp([assume]), {"target": "staging"})
	d := safety.decision with input as i with data.targets as targets
	denied_with(d, "a1", "target kind staging cannot run proofs")
}

# ---------------------------------------------------------------- R6-1: the Moto replica

replica_acct := "111122223333"

replica_role := "arn:aws:iam::111122223333:role/aegis-lab-admin-role"

replica_facts := {"account": replica_acct, "region": region, "resources": {replica_role: {"account": replica_acct, "region": "", "tags": lab}}}

replica_assume := object.union(assume, {"resources": [replica_role]})

test_emulator_replica_is_registered_with_its_own_account if {
	t := data.targets["emulator-replica"]
	t.kind == "emulator-replica"
	t.account_id == replica_acct
	t.account_id != data.targets.emulator.account_id
	count(safety.conflicts) == 0
}

test_proof_allowed_in_the_emulator_replica if {
	i := {"target": "emulator-replica", "kill_switch": false, "facts": replica_facts, "actions": [replica_assume]}
	d := safety.decision with input as i
	allowed(d, "a1")
}

test_lab_facts_under_the_replica_target_denied if {
	i := object.union(inp([assume]), {"target": "emulator-replica"})
	d := safety.decision with input as i
	denied_with(d, "a1", "discovered account is not the account registered")
}

test_replica_facts_under_the_lab_target_denied if {
	i := {"target": "emulator", "kill_switch": false, "facts": replica_facts, "actions": [replica_assume]}
	d := safety.decision with input as i
	denied_with(d, "a1", "discovered account is not the account registered")
}

test_replica_account_also_registered_as_real_denies_everything if {
	targets := object.union(data.targets, {"lab": {"kind": "real", "account_id": replica_acct, "region": region, "aegis_principals": []}})
	i := {"target": "emulator-replica", "kill_switch": false, "facts": replica_facts, "actions": [replica_assume]}
	d := safety.decision with input as i with data.targets as targets
	denied_with(d, "a1", "registered as more than one target kind")
}
