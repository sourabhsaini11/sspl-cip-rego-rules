package cip.pde.bridge_funds_transfer.v1_test

import data.cip.pde.bridge_funds_transfer.v1 as rules

base := {
	"ctx": {"bank_id": "NILGIRI001", "profile": "BRIDGE-FUNDS-TRANSFER", "operation": "", "now": "2026-12-28T11:30:00+05:30", "tz": "Asia/Kolkata", "completions": [], "prior_result": ""},
	"facts": {},
	"values": {"R-PAY-IMPS-MAX": 500000, "R-PAY-DAILY-AMOUNT": 1000000, "approval_threshold_inr": 200000, "cooling_period_minutes": 1440, "R-PAY-BENE-COOLING": 50000},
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

test_initiate_amount if {
	is(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 0, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), "DENY", "INVALID_AMOUNT")
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 1, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), otp), "PERMIT", "FUND_TRANSFER_INITIATE_PERMITTED")
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 500000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), otp), "REFER", "FUND_TRANSFER_APPROVAL_REQUIRED")
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 500001, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), otp), "DENY", "PER_TXN_LIMIT_EXCEEDED")
	undefined_for(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": "5", "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}))
	undefined_for(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 1.5, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}))
	undefined_for(json.remove(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 5, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), ["facts/amount_inr"]))
}

test_initiate_asks_the_bank if {
	missing(json.remove(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 5, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), ["facts/beneficiary_age_minutes"]), "BENEFICIARY_AGE_REQUIRED", "beneficiary_age_minutes")
	missing(json.remove(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 5, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), ["facts/daily_transferred_inr"]), "DAILY_TOTAL_REQUIRED", "daily_transferred_inr")
	undefined_for(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 5, "beneficiary_age_minutes": -1, "daily_transferred_inr": 0}))
	undefined_for(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 5, "beneficiary_age_minutes": 5, "daily_transferred_inr": -1}))
}

test_initiate_daily_limit if {
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 1000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 999000}), otp), "PERMIT", "FUND_TRANSFER_INITIATE_PERMITTED")
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 1000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 999001}), otp), "DENY", "DAILY_LIMIT_EXCEEDED")
}

test_initiate_cooling_period if {
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 50000, "beneficiary_age_minutes": 1439, "daily_transferred_inr": 0}), otp), "PERMIT", "FUND_TRANSFER_INITIATE_PERMITTED")
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 50001, "beneficiary_age_minutes": 1439, "daily_transferred_inr": 0}), otp), "DENY", "WAIT_COOLING_PERIOD")
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 50001, "beneficiary_age_minutes": 1440, "daily_transferred_inr": 0}), otp), "PERMIT", "FUND_TRANSFER_INITIATE_PERMITTED")
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 50001, "beneficiary_age_minutes": 0, "daily_transferred_inr": 0}), otp), "DENY", "WAIT_COOLING_PERIOD")
}

test_initiate_approval_threshold if {
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 200000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), otp), "PERMIT", "FUND_TRANSFER_INITIATE_PERMITTED")
	is(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 200001, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), otp), "REFER", "FUND_TRANSFER_APPROVAL_REQUIRED")
	is(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 5000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), "STEP_UP", "FUND_TRANSFER_STEP_UP_REQUIRED")
}

test_transfer_step_up_then_approval if {
	r := req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 300000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0})
	is(r, "STEP_UP", "FUND_TRANSFER_STEP_UP_REQUIRED")
	is(with_done(r, otp), "REFER", "FUND_TRANSFER_APPROVAL_REQUIRED")
	is(with_done(r, approval), "PERMIT", "FUND_TRANSFER_INITIATE_PERMITTED")
}

test_transfer_nobody_approves_their_own_request if {
	r := req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 300000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0})
	is(with_done(r, [done("REQUIRE_DUAL_CONTROL", "cust-1")]), "DENY", "SEGREGATION_OF_DUTIES")
	is(with_done(r, array.concat(approval, [done("REQUIRE_DUAL_CONTROL", "cust-1")])), "DENY", "SEGREGATION_OF_DUTIES")
}

test_transfer_an_unknown_requester_has_no_decision if {
	undefined_for(json.remove(with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 300000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), approval), ["facts/requested_by"]))
}

test_transfer_asked_again_before_the_approval_is_still_referred if {
	is(object.union(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 300000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), {"ctx": {"prior_result": "REFER"}}), "REFER", "FUND_TRANSFER_APPROVAL_REQUIRED")
}

test_transfer_a_prior_refer_never_replaces_the_step_up if {
	is(object.union(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 5000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), {"ctx": {"prior_result": "REFER"}}), "STEP_UP", "FUND_TRANSFER_STEP_UP_REQUIRED")
}

test_initiate_without_a_catalogue_limit_has_no_decision if {
	r := with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": 5000, "beneficiary_age_minutes": 5000, "daily_transferred_inr": 0}), otp)
	every k in ["R-PAY-IMPS-MAX", "R-PAY-DAILY-AMOUNT", "R-PAY-BENE-COOLING"] {
		undefined_for(json.remove(r, [concat("/", ["values", k])]))
	}
}

unset(r) := json.remove(r, ["values/approval_threshold_inr", "values/cooling_period_minutes"])

transfer(amount, age) := with_done(req("FUND-TRANSFER-INITIATE", {"requested_by": "cust-1", "amount_inr": amount, "beneficiary_age_minutes": age, "daily_transferred_inr": 0}), otp)

test_the_demo_limits_stand_in_only_when_nothing_is_published if {
	is(unset(transfer(200000, 5000)), "PERMIT", "FUND_TRANSFER_INITIATE_PERMITTED")
	is(unset(transfer(200001, 5000)), "REFER", "FUND_TRANSFER_APPROVAL_REQUIRED")
	is(unset(transfer(50001, 1439)), "DENY", "WAIT_COOLING_PERIOD")
	is(unset(transfer(50001, 1440)), "PERMIT", "FUND_TRANSFER_INITIATE_PERMITTED")
	is(object.union(transfer(1001, 5000), {"values": {"approval_threshold_inr": 1000}}), "REFER", "FUND_TRANSFER_APPROVAL_REQUIRED")
	undefined_for(object.union(transfer(5, 5000), {"values": {"approval_threshold_inr": null}}))
	undefined_for(object.union(transfer(5, 5000), {"values": {"cooling_period_minutes": "1"}}))
}

test_confirm if {
	missing(req("FUND-TRANSFER-CONFIRM", {}), "PENDING_TRANSFER_REQUIRED", "amount_inr")
	missing(req("FUND-TRANSFER-CONFIRM", {"amount_inr": 5}), "DAILY_TOTAL_REQUIRED", "daily_transferred_inr")
	is(req("FUND-TRANSFER-CONFIRM", {"amount_inr": 1000, "daily_transferred_inr": 999000}), "PERMIT", "FUND_TRANSFER_CONFIRM_PERMITTED")
	is(req("FUND-TRANSFER-CONFIRM", {"amount_inr": 1000, "daily_transferred_inr": 999001}), "DENY", "DAILY_LIMIT_EXCEEDED")
	undefined_for(req("FUND-TRANSFER-CONFIRM", {"amount_inr": -1, "daily_transferred_inr": 0}))
	undefined_for(req("FUND-TRANSFER-CONFIRM", {"amount_inr": 5, "daily_transferred_inr": -1}))
	undefined_for(json.remove(req("FUND-TRANSFER-CONFIRM", {"amount_inr": 5, "daily_transferred_inr": 0}), ["values/R-PAY-DAILY-AMOUNT"]))
}

test_status if {
	is(req("FUND-TRANSFER-STATUS", {}), "PERMIT", "FUND_TRANSFER_STATUS_PERMITTED")
}
