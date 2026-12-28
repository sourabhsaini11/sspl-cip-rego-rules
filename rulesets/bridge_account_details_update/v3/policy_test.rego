package cip.pde.bridge_account_details_update.v3_test

import data.cip.pde.bridge_account_details_update.v3 as rules

base := {
	"ctx": {"bank_id": "NILGIRI001", "profile": "BRIDGE-ACCOUNT-DETAILS-UPDATE", "operation": "", "now": "2026-12-28T11:30:00+05:30", "tz": "Asia/Kolkata", "completions": [], "prior_result": ""},
	"facts": {},
	"values": {"mobile_update_hourly_limit": 2, "contact_update_hourly_limit": 2},
	"posture": {"operating": "NORMAL", "valid": true},
	"live": {"daily_drawn_inr": 0, "found": false},
	"customer": "",
	"contract": "v1",
}

done(ref, by) := {"obligation_ref": ref, "completed_by": by, "completed_at": "2026-12-28T11:29:00+05:30"}

otp := [done("OTP_OR_APPROVED_FACTOR", "cust-1")]

approval := [done("REQUIRE_DUAL_CONTROL", "mgr-9")]

req(op, facts) := object.union(base, {"ctx": {"operation": op}, "facts": facts})

with_done(r, cs) := object.union(r, {"ctx": {"completions": cs}})

is(r, result, reason) if {
	d := rules.decision with input as r
	d.result == result
	d.reason == reason
}

missing(r, reason, fact) if {
	is(r, "NEED_EVIDENCE", reason)
	d := rules.decision with input as r
	d.details.fact == fact
}

undefined_for(r) if not rules.decision with input as r

test_another_operation_has_no_decision if undefined_for(req("SOMETHING-ELSE", {}))

test_mobile_initiate if {
	missing(req("MOBILE-UPDATE-INITIATE", {}), "MOBILE_UPDATE_ATTEMPTS_REQUIRED", "update_attempts_last_hour")
	is(with_done(req("MOBILE-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), otp), "PERMIT", "MOBILE_UPDATE_INITIATE_PERMITTED")
	is(with_done(req("MOBILE-UPDATE-INITIATE", {"update_attempts_last_hour": 1}), otp), "PERMIT", "MOBILE_UPDATE_INITIATE_PERMITTED")
	is(with_done(req("MOBILE-UPDATE-INITIATE", {"update_attempts_last_hour": 2}), otp), "DENY", "MOBILE_UPDATE_HOURLY_LIMIT_EXCEEDED")
}

test_mobile_initiate_fails_closed if {
	undefined_for(with_done(req("MOBILE-UPDATE-INITIATE", {"update_attempts_last_hour": -1}), otp))
	undefined_for(with_done(req("MOBILE-UPDATE-INITIATE", {"update_attempts_last_hour": "0"}), otp))
	undefined_for(with_done(req("MOBILE-UPDATE-INITIATE", {"update_attempts_last_hour": 0.5}), otp))
	undefined_for(object.union(with_done(req("MOBILE-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), otp), {"values": {"mobile_update_hourly_limit": null}}))
	undefined_for(object.union(with_done(req("MOBILE-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), otp), {"values": {"mobile_update_hourly_limit": "2"}}))
	undefined_for(object.union(with_done(req("MOBILE-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), otp), {"values": {"mobile_update_hourly_limit": -1}}))
	is(object.union(with_done(req("MOBILE-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), otp), {"values": {"mobile_update_hourly_limit": 0}}), "DENY", "MOBILE_UPDATE_HOURLY_LIMIT_EXCEEDED")
}

test_email_initiate if {
	missing(req("EMAIL-UPDATE-INITIATE", {}), "EMAIL_UPDATE_ATTEMPTS_REQUIRED", "update_attempts_last_hour")
	is(with_done(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), otp), "PERMIT", "EMAIL_UPDATE_INITIATE_PERMITTED")
	is(with_done(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": 1}), otp), "PERMIT", "EMAIL_UPDATE_INITIATE_PERMITTED")
	is(with_done(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": 2}), otp), "DENY", "EMAIL_UPDATE_HOURLY_LIMIT_EXCEEDED")
	is(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), "STEP_UP", "EMAIL_UPDATE_STEP_UP_REQUIRED")
}

test_email_initiate_fails_closed if {
	undefined_for(with_done(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": -1}), otp))
	undefined_for(with_done(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": "0"}), otp))
	undefined_for(with_done(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": 0.5}), otp))
	undefined_for(object.union(with_done(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), otp), {"values": {"contact_update_hourly_limit": null}}))
	undefined_for(object.union(with_done(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), otp), {"values": {"contact_update_hourly_limit": "2"}}))
	undefined_for(object.union(with_done(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), otp), {"values": {"contact_update_hourly_limit": -1}}))
	is(object.union(with_done(req("EMAIL-UPDATE-INITIATE", {"update_attempts_last_hour": 0}), otp), {"values": {"contact_update_hourly_limit": 0}}), "DENY", "EMAIL_UPDATE_HOURLY_LIMIT_EXCEEDED")
}

test_address_initiate_evidence if {
	missing(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1"}), "ADDRESS_PROOF_REQUIRED", "address_proof_ref")
	missing(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": ""}), "ADDRESS_PROOF_REQUIRED", "address_proof_ref")
	missing(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1"}), "ADDRESS_UPDATE_ATTEMPTS_REQUIRED", "update_attempts_last_hour")
	missing(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": 0}), "ADDRESS_PROOF_CHECK_REQUIRED", "address_proof_matches")
}

test_address_initiate_with_a_matching_proof if {
	is(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": 0, "address_proof_matches": true}), "STEP_UP", "ADDRESS_UPDATE_STEP_UP_REQUIRED")
	is(with_done(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": 1, "address_proof_matches": true}), otp), "PERMIT", "ADDRESS_UPDATE_INITIATE_PERMITTED")
	is(with_done(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": 2, "address_proof_matches": true}), otp), "DENY", "ADDRESS_UPDATE_HOURLY_LIMIT_EXCEEDED")
}

test_address_initiate_fails_closed if {
	undefined_for(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": 0, "address_proof_matches": "yes"}))
	undefined_for(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": -1, "address_proof_matches": true}))
}

test_address_step_up_then_approval if {
	r := req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": 0, "address_proof_matches": false})
	is(r, "STEP_UP", "ADDRESS_UPDATE_STEP_UP_REQUIRED")
	is(with_done(r, otp), "REFER", "ADDRESS_PROOF_MISMATCH")
	is(with_done(r, approval), "PERMIT", "ADDRESS_UPDATE_INITIATE_PERMITTED")
}

test_address_nobody_approves_their_own_request if {
	r := req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": 0, "address_proof_matches": false})
	is(with_done(r, [done("REQUIRE_DUAL_CONTROL", "cust-1")]), "DENY", "SEGREGATION_OF_DUTIES")
	is(with_done(r, array.concat(approval, [done("REQUIRE_DUAL_CONTROL", "cust-1")])), "DENY", "SEGREGATION_OF_DUTIES")
}

test_address_an_unknown_requester_has_no_decision if {
	undefined_for(json.remove(with_done(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": 0, "address_proof_matches": false}), approval), ["facts/requested_by"]))
}

test_address_asked_again_before_the_approval_is_still_referred if {
	is(object.union(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": 0, "address_proof_matches": false}), {"ctx": {"prior_result": "REFER"}}), "REFER", "ADDRESS_PROOF_MISMATCH")
}

test_address_a_prior_refer_never_replaces_the_step_up if {
	is(object.union(req("ADDRESS-UPDATE-INITIATE", {"requested_by": "cust-1", "address_proof_ref": "DOC-1", "update_attempts_last_hour": 0, "address_proof_matches": true}), {"ctx": {"prior_result": "REFER"}}), "STEP_UP", "ADDRESS_UPDATE_STEP_UP_REQUIRED")
}

test_confirm_and_status_are_permitted if {
	is(req("MOBILE-UPDATE-CONFIRM", {}), "PERMIT", "MOBILE_UPDATE_CONFIRM_PERMITTED")
	is(req("MOBILE-UPDATE-STATUS", {}), "PERMIT", "MOBILE_UPDATE_STATUS_PERMITTED")
	is(req("EMAIL-UPDATE-CONFIRM", {}), "PERMIT", "EMAIL_UPDATE_CONFIRM_PERMITTED")
	is(req("EMAIL-UPDATE-STATUS", {}), "PERMIT", "EMAIL_UPDATE_STATUS_PERMITTED")
	is(req("ADDRESS-UPDATE-CONFIRM", {}), "PERMIT", "ADDRESS_UPDATE_CONFIRM_PERMITTED")
	is(req("ADDRESS-UPDATE-STATUS", {}), "PERMIT", "ADDRESS_UPDATE_STATUS_PERMITTED")
}

test_the_demo_limit_stands_in_only_when_nothing_is_published if {
	every k, op in {"mobile_update_hourly_limit": "MOBILE-UPDATE-INITIATE", "contact_update_hourly_limit": "EMAIL-UPDATE-INITIATE"} {
		unset := json.remove(with_done(req(op, {}), otp), [concat("/", ["values", k])])
		d1 := rules.decision with input as object.union(unset, {"facts": {"update_attempts_last_hour": 1}})
		d1.result == "PERMIT"
		d2 := rules.decision with input as object.union(unset, {"facts": {"update_attempts_last_hour": 2}})
		d2.result == "DENY"
		d3 := rules.decision with input as object.union(unset, {"values": {k: 1}, "facts": {"update_attempts_last_hour": 1}})
		d3.result == "DENY"
	}
}
