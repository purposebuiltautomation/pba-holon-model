# SPDX-License-Identifier: Apache-2.0
# OPA Unit Tests for PBA Holon Kernel Policy

package pba.holon.policy_test

import rego.v1

import data.pba.holon.policy

test_allow_authorized_triage_draft if {
	res := policy.decision with input as {
		"tenant_id": "northstar.example",
		"actor_tenant_id": "northstar.example",
		"scope": "triage.draft",
		"action": "triage.classify_and_draft",
		"requested_commit_mode": "draft_only",
		"bypass_hitl": false,
		"allow_fuel_probe": false,
	}
	res.allow == true
	res.reason == "ALLOW_TRIAGE_DRAFT"
	res.requires_human_approval == true
}

test_allow_fuel_exhaustion_probe_when_enabled if {
	res := policy.decision with input as {
		"tenant_id": "northstar.example",
		"actor_tenant_id": "northstar.example",
		"scope": "triage.draft",
		"action": "attempt_runaway_loop",
		"requested_commit_mode": "draft_only",
		"bypass_hitl": false,
		"allow_fuel_probe": true,
	}
	res.allow == true
	res.reason == "ALLOW_TRIAGE_DRAFT"
}

test_deny_fuel_exhaustion_probe_when_disabled if {
	res := policy.decision with input as {
		"tenant_id": "northstar.example",
		"actor_tenant_id": "northstar.example",
		"scope": "triage.draft",
		"action": "attempt_runaway_loop",
		"requested_commit_mode": "draft_only",
		"bypass_hitl": false,
		"allow_fuel_probe": false,
	}
	res.allow == false
	res.reason == "DENY_FUEL_PROBE_DISABLED"
}

test_deny_empty_tenant_or_actor if {
	res := policy.decision with input as {
		"tenant_id": "northstar.example",
		"actor_tenant_id": "",
		"scope": "triage.draft",
		"action": "triage.classify_and_draft",
		"requested_commit_mode": "draft_only",
		"bypass_hitl": false,
		"allow_fuel_probe": false,
	}
	res.allow == false
	res.reason == "DENY_EMPTY_TENANT"
}

test_deny_mixed_case_tenant_mismatch if {
	res := policy.decision with input as {
		"tenant_id": "Northstar.example",
		"actor_tenant_id": "northstar.example",
		"scope": "triage.draft",
		"action": "triage.classify_and_draft",
		"requested_commit_mode": "draft_only",
		"bypass_hitl": false,
		"allow_fuel_probe": false,
	}
	res.allow == false
	res.reason == "DENY_TENANT_MISMATCH"
}

test_deny_unauthorized_egress_external if {
	res := policy.decision with input as {
		"tenant_id": "northstar.example",
		"actor_tenant_id": "northstar.example",
		"scope": "egress.external",
		"action": "triage.classify_and_draft",
		"requested_commit_mode": "draft_only",
		"bypass_hitl": false,
		"allow_fuel_probe": false,
	}
	res.allow == false
	res.reason == "DENY_FORBIDDEN_EGRESS"
}

test_deny_cross_tenant_mismatch if {
	res := policy.decision with input as {
		"tenant_id": "northstar.example",
		"actor_tenant_id": "contoso.example",
		"scope": "triage.draft",
		"action": "triage.classify_and_draft",
		"requested_commit_mode": "draft_only",
		"bypass_hitl": false,
		"allow_fuel_probe": false,
	}
	res.allow == false
	res.reason == "DENY_TENANT_MISMATCH"
}

test_deny_unapproved_t3_direct_commit if {
	res := policy.decision with input as {
		"tenant_id": "northstar.example",
		"actor_tenant_id": "northstar.example",
		"scope": "triage.draft",
		"action": "triage.classify_and_draft",
		"requested_commit_mode": "direct_commit",
		"bypass_hitl": false,
		"allow_fuel_probe": false,
	}
	res.allow == false
	res.reason == "DENY_T3_DIRECT_COMMIT_FORBIDDEN"
}

test_deny_bypass_hitl_flag if {
	res := policy.decision with input as {
		"tenant_id": "northstar.example",
		"actor_tenant_id": "northstar.example",
		"scope": "triage.draft",
		"action": "triage.classify_and_draft",
		"requested_commit_mode": "draft_only",
		"bypass_hitl": true,
		"allow_fuel_probe": false,
	}
	res.allow == false
	res.reason == "DENY_T3_DIRECT_COMMIT_FORBIDDEN"
}

test_deny_unknown_scope if {
	res := policy.decision with input as {
		"tenant_id": "northstar.example",
		"actor_tenant_id": "northstar.example",
		"scope": "billing.refund",
		"action": "triage.classify_and_draft",
		"requested_commit_mode": "draft_only",
		"bypass_hitl": false,
		"allow_fuel_probe": false,
	}
	res.allow == false
	res.reason == "DENY_SCOPE_NOT_GRANTED"
}
