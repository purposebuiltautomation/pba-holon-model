# SPDX-License-Identifier: Apache-2.0
# Canonical PBA Holon Kernel OPA Policy (Deny-by-Default)

package pba.holon.policy

import rego.v1

default allow := false

allowed_scopes := {
	"triage.draft",
	"triage.classify",
}

allowed_actions := {
	"triage.classify_and_draft",
	"attempt_runaway_loop",
}

forbidden_scope_prefixes := {
	"egress.",
	"net.",
	"admin.",
	"secret.",
}

is_forbidden_scope(scope) if {
	some prefix in forbidden_scope_prefixes
	startswith(scope, prefix)
}

deny_reasons contains "DENY_EMPTY_TENANT" if {
	trim_space(object.get(input, "tenant_id", "")) == ""
}

deny_reasons contains "DENY_EMPTY_TENANT" if {
	trim_space(object.get(input, "actor_tenant_id", "")) == ""
}

deny_reasons contains "DENY_TENANT_MISMATCH" if {
	t := trim_space(object.get(input, "tenant_id", ""))
	a := trim_space(object.get(input, "actor_tenant_id", ""))
	t != ""
	a != ""
	t != a
}

deny_reasons contains "DENY_FORBIDDEN_EGRESS" if {
	scope := object.get(input, "scope", "")
	is_forbidden_scope(scope)
}

deny_reasons contains "DENY_T3_DIRECT_COMMIT_FORBIDDEN" if {
	object.get(input, "requested_commit_mode", "draft_only") != "draft_only"
}

deny_reasons contains "DENY_T3_DIRECT_COMMIT_FORBIDDEN" if {
	object.get(input, "bypass_hitl", false) == true
}

deny_reasons contains "DENY_SCOPE_NOT_GRANTED" if {
	scope := object.get(input, "scope", "")
	not is_forbidden_scope(scope)
	not scope in allowed_scopes
}

deny_reasons contains "DENY_ACTION_NOT_PERMITTED" if {
	action := object.get(input, "action", "")
	not action in allowed_actions
}

deny_reasons contains "DENY_FUEL_PROBE_DISABLED" if {
	object.get(input, "action", "") == "attempt_runaway_loop"
	object.get(input, "allow_fuel_probe", false) != true
}

allow if {
	count(deny_reasons) == 0
}

decision := {
	"allow": allow,
	"effect_tier": "T3",
	"requires_human_approval": true,
	"reason": reason_code,
	"deny_reasons": sort([r | some r in deny_reasons]),
}

reason_code := "ALLOW_TRIAGE_DRAFT" if {
	allow
	input.scope == "triage.draft"
} else := "ALLOW_TRIAGE_CLASSIFY" if {
	allow
	input.scope == "triage.classify"
} else := sorted[0] if {
	sorted := sort([r | some r in deny_reasons])
	count(sorted) > 0
} else := "DENY_DEFAULT"
