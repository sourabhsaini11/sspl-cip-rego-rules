package cip.pde.bridge_account_inquiry.v3_test

import data.cip.pde.bridge_account_inquiry.v3 as rules

base := {
	"ctx": {"bank_id": "NILGIRI001", "profile": "BRIDGE-ACCOUNT-INQUIRY", "operation": "", "now": "2026-12-28T11:30:00+05:30", "tz": "Asia/Kolkata", "completions": [], "prior_result": ""},
	"facts": {},
	"values": {"R-ACC-BAL-DAILY": 5, "R-ACC-READ-DAILY": 10, "R-ACC-MINI-DAILY": 4},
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

undefined_for(r) if not rules.decision with input as r

test_another_operation_has_no_decision if undefined_for(req("SOMETHING-ELSE", {}))

drawn(r, n) := object.union(r, {"live": {"daily_drawn_inr": n}})

value(r, k, v) := object.union(r, {"values": {k: v}})

test_balance_enquiry_e2e_quota if {
	is(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), "PERMIT", "BALANCE_WITHIN_DAILY_QUOTA")
	is(drawn(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), 4), "PERMIT", "BALANCE_WITHIN_DAILY_QUOTA")
	is(drawn(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), 5), "DENY", "BALANCE_DAILY_QUOTA_EXCEEDED")
	is(value(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), "R-ACC-BAL-DAILY", 0), "DENY", "BALANCE_DAILY_QUOTA_EXCEEDED")
}

test_balance_enquiry_e2e_fails_closed if {
	undefined_for(value(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), "R-ACC-BAL-DAILY", "5"))
	undefined_for(value(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), "R-ACC-BAL-DAILY", 2.5))
	undefined_for(value(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), "R-ACC-BAL-DAILY", -1))
	undefined_for(value(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), "R-ACC-BAL-DAILY", null))
	undefined_for(drawn(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), -1))
	undefined_for(drawn(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), "1"))
}

test_balance_enquiry_e2e_without_a_limit_has_no_decision if {
	undefined_for(json.remove(with_done(req("BALANCE-ENQUIRY-E2E", {}), otp), ["values/R-ACC-BAL-DAILY"]))
}

test_account_details_quota if {
	is(with_done(req("ACCOUNT-DETAILS", {}), otp), "PERMIT", "ACCOUNT_DETAILS_WITHIN_DAILY_QUOTA")
	is(drawn(with_done(req("ACCOUNT-DETAILS", {}), otp), 9), "PERMIT", "ACCOUNT_DETAILS_WITHIN_DAILY_QUOTA")
	is(drawn(with_done(req("ACCOUNT-DETAILS", {}), otp), 10), "DENY", "ACCOUNT_DETAILS_DAILY_QUOTA_EXCEEDED")
	is(value(with_done(req("ACCOUNT-DETAILS", {}), otp), "R-ACC-READ-DAILY", 0), "DENY", "ACCOUNT_DETAILS_DAILY_QUOTA_EXCEEDED")
}

test_account_details_fails_closed if {
	undefined_for(value(with_done(req("ACCOUNT-DETAILS", {}), otp), "R-ACC-READ-DAILY", "5"))
	undefined_for(value(with_done(req("ACCOUNT-DETAILS", {}), otp), "R-ACC-READ-DAILY", 2.5))
	undefined_for(value(with_done(req("ACCOUNT-DETAILS", {}), otp), "R-ACC-READ-DAILY", -1))
	undefined_for(value(with_done(req("ACCOUNT-DETAILS", {}), otp), "R-ACC-READ-DAILY", null))
	undefined_for(drawn(with_done(req("ACCOUNT-DETAILS", {}), otp), -1))
	undefined_for(drawn(with_done(req("ACCOUNT-DETAILS", {}), otp), "1"))
}

test_account_details_without_a_limit_has_no_decision if {
	undefined_for(json.remove(with_done(req("ACCOUNT-DETAILS", {}), otp), ["values/R-ACC-READ-DAILY"]))
}

test_mini_statement_quota if {
	is(with_done(req("MINI-STATEMENT", {}), otp), "PERMIT", "MINI_STATEMENT_PERMITTED")
	is(drawn(with_done(req("MINI-STATEMENT", {}), otp), 3), "PERMIT", "MINI_STATEMENT_PERMITTED")
	is(drawn(with_done(req("MINI-STATEMENT", {}), otp), 4), "DENY", "MINI_STATEMENT_DAILY_QUOTA_EXCEEDED")
	is(value(with_done(req("MINI-STATEMENT", {}), otp), "R-ACC-MINI-DAILY", 0), "DENY", "MINI_STATEMENT_DAILY_QUOTA_EXCEEDED")
}

test_mini_statement_fails_closed if {
	undefined_for(value(with_done(req("MINI-STATEMENT", {}), otp), "R-ACC-MINI-DAILY", "5"))
	undefined_for(value(with_done(req("MINI-STATEMENT", {}), otp), "R-ACC-MINI-DAILY", 2.5))
	undefined_for(value(with_done(req("MINI-STATEMENT", {}), otp), "R-ACC-MINI-DAILY", -1))
	undefined_for(value(with_done(req("MINI-STATEMENT", {}), otp), "R-ACC-MINI-DAILY", null))
	undefined_for(drawn(with_done(req("MINI-STATEMENT", {}), otp), -1))
	undefined_for(drawn(with_done(req("MINI-STATEMENT", {}), otp), "1"))
}

test_profile_details_quota if {
	is(with_done(req("PROFILE-DETAILS", {}), otp), "PERMIT", "PROFILE_DETAILS_PERMITTED")
	is(drawn(with_done(req("PROFILE-DETAILS", {}), otp), 9), "PERMIT", "PROFILE_DETAILS_PERMITTED")
	is(drawn(with_done(req("PROFILE-DETAILS", {}), otp), 10), "DENY", "PROFILE_DETAILS_DAILY_QUOTA_EXCEEDED")
	is(value(with_done(req("PROFILE-DETAILS", {}), otp), "R-ACC-READ-DAILY", 0), "DENY", "PROFILE_DETAILS_DAILY_QUOTA_EXCEEDED")
}

test_profile_details_fails_closed if {
	undefined_for(value(with_done(req("PROFILE-DETAILS", {}), otp), "R-ACC-READ-DAILY", "5"))
	undefined_for(value(with_done(req("PROFILE-DETAILS", {}), otp), "R-ACC-READ-DAILY", 2.5))
	undefined_for(value(with_done(req("PROFILE-DETAILS", {}), otp), "R-ACC-READ-DAILY", -1))
	undefined_for(value(with_done(req("PROFILE-DETAILS", {}), otp), "R-ACC-READ-DAILY", null))
	undefined_for(drawn(with_done(req("PROFILE-DETAILS", {}), otp), -1))
	undefined_for(drawn(with_done(req("PROFILE-DETAILS", {}), otp), "1"))
}

test_profile_details_without_a_limit_has_no_decision if {
	undefined_for(json.remove(with_done(req("PROFILE-DETAILS", {}), otp), ["values/R-ACC-READ-DAILY"]))
}

test_mini_statement_without_a_published_limit_is_permitted_as_in_v2 if {
	r := json.remove(drawn(req("MINI-STATEMENT", {}), 99), ["values/R-ACC-MINI-DAILY"])
	is(r, "PERMIT", "MINI_STATEMENT_PERMITTED")
}

test_profile_details_steps_up_until_it_is_completed if {
	r := req("PROFILE-DETAILS", {})
	is(r, "STEP_UP", "PROFILE_DETAILS_STEP_UP_REQUIRED")
	is(with_done(r, approval), "STEP_UP", "PROFILE_DETAILS_STEP_UP_REQUIRED")
	is(json.remove(r, ["ctx/completions"]), "STEP_UP", "PROFILE_DETAILS_STEP_UP_REQUIRED")
}
