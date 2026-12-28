package cip.pde.bridge_account_services.v1_test

import data.cip.pde.bridge_account_services.v1 as rules

base := {
	"ctx": {"bank_id": "NILGIRI001", "profile": "BRIDGE-ACCOUNT-SERVICES", "operation": "", "now": "2026-12-28T11:30:00+05:30", "tz": "Asia/Kolkata", "completions": [], "prior_result": ""},
	"facts": {},
	"values": {"R-ACC-CHQBOOK": 2, "instruction_max_inr": 100000, "approval_threshold_inr": 25000},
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

test_cheque_book if {
	missing(req("CHEQUE-BOOK-REQUEST", {}), "CHEQUE_BOOK_COUNT_REQUIRED", "cheque_books_this_month")
	is(req("CHEQUE-BOOK-REQUEST", {"cheque_books_this_month": 1}), "STEP_UP", "CHEQUE_BOOK_STEP_UP_REQUIRED")
	is(with_done(req("CHEQUE-BOOK-REQUEST", {"cheque_books_this_month": 1}), otp), "PERMIT", "CHEQUE_BOOK_REQUEST_PERMITTED")
	is(with_done(req("CHEQUE-BOOK-REQUEST", {"cheque_books_this_month": 2}), otp), "DENY", "CHEQUE_BOOK_MONTHLY_QUOTA_EXCEEDED")
	undefined_for(req("CHEQUE-BOOK-REQUEST", {"cheque_books_this_month": -1}))
	undefined_for(json.remove(req("CHEQUE-BOOK-REQUEST", {"cheque_books_this_month": 0}), ["values/R-ACC-CHQBOOK"]))
}

test_stop_cheque if {
	is(req("STOP-CHEQUE", {}), "STEP_UP", "STOP_CHEQUE_STEP_UP_REQUIRED")
	is(with_done(req("STOP-CHEQUE", {}), otp), "PERMIT", "STOP_CHEQUE_PERMITTED")
}

test_nominee if {
	missing(req("NOMINEE-REGISTRATION", {}), "NOMINEE_DETAILS_REQUIRED", "nominee_is_minor")
	missing(req("NOMINEE-REGISTRATION", {"nominee_is_minor": true}), "NOMINEE_GUARDIAN_REQUIRED", "guardian_named")
	missing(req("NOMINEE-REGISTRATION", {"nominee_is_minor": true, "guardian_named": false}), "NOMINEE_GUARDIAN_REQUIRED", "guardian_named")
	is(req("NOMINEE-REGISTRATION", {"nominee_is_minor": false}), "STEP_UP", "NOMINEE_STEP_UP_REQUIRED")
	is(with_done(req("NOMINEE-REGISTRATION", {"nominee_is_minor": true, "guardian_named": true}), otp), "PERMIT", "NOMINEE_REGISTRATION_PERMITTED")
	undefined_for(req("NOMINEE-REGISTRATION", {"nominee_is_minor": "no"}))
	undefined_for(req("NOMINEE-REGISTRATION", {"nominee_is_minor": true, "guardian_named": "x"}))
}

test_account_freeze if {
	is(req("ACCOUNT-FREEZE", {"requester_role": "customer"}), "STEP_UP", "ACCOUNT_FREEZE_STEP_UP_REQUIRED")
	is(req("ACCOUNT-FREEZE", {"requester_role": "staff"}), "STEP_UP", "ACCOUNT_FREEZE_STEP_UP_REQUIRED")
	is(with_done(req("ACCOUNT-FREEZE", {"requester_role": "service_provider"}), otp), "DENY", "REQUESTER_NOT_AUTHORISED")
	undefined_for(json.remove(req("ACCOUNT-FREEZE", {"requester_role": "staff"}), ["facts/requester_role"]))
}

test_account_unfreeze if {
	is(req("ACCOUNT-UNFREEZE", {"requester_role": "customer", "freeze_reason": "CUSTOMER_REQUEST", "requested_by": "cust-1"}), "STEP_UP", "ACCOUNT_UNFREEZE_STEP_UP_REQUIRED")
	is(req("ACCOUNT-UNFREEZE", {"requester_role": "staff", "freeze_reason": "CUSTOMER_REQUEST", "requested_by": "cust-1"}), "STEP_UP", "ACCOUNT_UNFREEZE_STEP_UP_REQUIRED")
	is(with_done(req("ACCOUNT-UNFREEZE", {"requester_role": "service_provider", "freeze_reason": "CUSTOMER_REQUEST", "requested_by": "cust-1"}), otp), "DENY", "REQUESTER_NOT_AUTHORISED")
	undefined_for(json.remove(req("ACCOUNT-UNFREEZE", {"requester_role": "staff", "freeze_reason": "CUSTOMER_REQUEST", "requested_by": "cust-1"}), ["facts/requester_role"]))
}

test_freeze_completed if {
	is(with_done(req("ACCOUNT-FREEZE", {"requester_role": "customer"}), otp), "PERMIT", "ACCOUNT_FREEZE_PERMITTED")
}

test_unfreeze_needs_the_reason if {
	missing(json.remove(req("ACCOUNT-UNFREEZE", {"requester_role": "customer", "freeze_reason": "CUSTOMER_REQUEST", "requested_by": "cust-1"}), ["facts/freeze_reason"]), "FREEZE_REASON_REQUIRED", "freeze_reason")
}

test_unfreeze_step_up_then_approval if {
	r := req("ACCOUNT-UNFREEZE", {"requester_role": "customer", "freeze_reason": "CUSTOMER_REQUEST", "requested_by": "cust-1"})
	is(r, "STEP_UP", "ACCOUNT_UNFREEZE_STEP_UP_REQUIRED")
	is(with_done(r, otp), "REFER", "ACCOUNT_UNFREEZE_APPROVAL_REQUIRED")
	is(with_done(r, approval), "PERMIT", "ACCOUNT_UNFREEZE_PERMITTED")
}

test_unfreeze_nobody_approves_their_own_request if {
	r := req("ACCOUNT-UNFREEZE", {"requester_role": "customer", "freeze_reason": "CUSTOMER_REQUEST", "requested_by": "cust-1"})
	is(with_done(r, [done("REQUIRE_DUAL_CONTROL", "cust-1")]), "DENY", "SEGREGATION_OF_DUTIES")
	is(with_done(r, array.concat(approval, [done("REQUIRE_DUAL_CONTROL", "cust-1")])), "DENY", "SEGREGATION_OF_DUTIES")
}

test_unfreeze_an_unknown_requester_has_no_decision if {
	undefined_for(json.remove(with_done(req("ACCOUNT-UNFREEZE", {"requester_role": "customer", "freeze_reason": "CUSTOMER_REQUEST", "requested_by": "cust-1"}), approval), ["facts/requested_by"]))
}

test_unfreeze_asked_again_before_the_approval_is_still_referred if {
	is(object.union(req("ACCOUNT-UNFREEZE", {"requester_role": "customer", "freeze_reason": "CUSTOMER_REQUEST", "requested_by": "cust-1"}), {"ctx": {"prior_result": "REFER"}}), "REFER", "ACCOUNT_UNFREEZE_APPROVAL_REQUIRED")
}

test_standing_instruction if {
	is(req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": 0}), "DENY", "INVALID_AMOUNT")
	is(with_done(req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": 1}), otp), "PERMIT", "STANDING_INSTRUCTION_PERMITTED")
	is(with_done(req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": 25000}), otp), "PERMIT", "STANDING_INSTRUCTION_PERMITTED")
	is(with_done(req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": 100000}), otp), "REFER", "STANDING_INSTRUCTION_APPROVAL_REQUIRED")
	is(with_done(req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": 100001}), otp), "DENY", "INSTRUCTION_LIMIT_EXCEEDED")
	undefined_for(req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": "1"}))
}

test_instruction_step_up_then_approval if {
	r := req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": 25001})
	is(r, "STEP_UP", "STANDING_INSTRUCTION_STEP_UP_REQUIRED")
	is(with_done(r, otp), "REFER", "STANDING_INSTRUCTION_APPROVAL_REQUIRED")
	is(with_done(r, approval), "PERMIT", "STANDING_INSTRUCTION_PERMITTED")
}

test_instruction_nobody_approves_their_own_request if {
	r := req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": 25001})
	is(with_done(r, [done("REQUIRE_DUAL_CONTROL", "cust-1")]), "DENY", "SEGREGATION_OF_DUTIES")
	is(with_done(r, array.concat(approval, [done("REQUIRE_DUAL_CONTROL", "cust-1")])), "DENY", "SEGREGATION_OF_DUTIES")
}

test_instruction_an_unknown_requester_has_no_decision if {
	undefined_for(json.remove(with_done(req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": 25001}), approval), ["facts/requested_by"]))
}

test_instruction_asked_again_before_the_approval_is_still_referred if {
	is(object.union(req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": 25001}), {"ctx": {"prior_result": "REFER"}}), "REFER", "STANDING_INSTRUCTION_APPROVAL_REQUIRED")
}

test_instruction_a_prior_refer_never_replaces_the_step_up if {
	is(object.union(req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": 25000}), {"ctx": {"prior_result": "REFER"}}), "STEP_UP", "STANDING_INSTRUCTION_STEP_UP_REQUIRED")
}

test_deposit if {
	missing(json.remove(req("DEPOSIT-MATURITY-INSTRUCTION", {"requested_by": "cust-1", "payout_to_own_account": true}), ["facts/payout_to_own_account"]), "PAYOUT_ACCOUNT_CHECK_REQUIRED", "payout_to_own_account")
	is(req("DEPOSIT-MATURITY-INSTRUCTION", {"requested_by": "cust-1", "payout_to_own_account": true}), "STEP_UP", "DEPOSIT_MATURITY_STEP_UP_REQUIRED")
	is(with_done(req("DEPOSIT-MATURITY-INSTRUCTION", {"requested_by": "cust-1", "payout_to_own_account": true}), otp), "PERMIT", "DEPOSIT_MATURITY_INSTRUCTION_PERMITTED")
	undefined_for(req("DEPOSIT-MATURITY-INSTRUCTION", {"requested_by": "cust-1", "payout_to_own_account": "yes"}))
}

test_deposit_step_up_then_approval if {
	r := req("DEPOSIT-MATURITY-INSTRUCTION", {"requested_by": "cust-1", "payout_to_own_account": false})
	is(r, "STEP_UP", "DEPOSIT_MATURITY_STEP_UP_REQUIRED")
	is(with_done(r, otp), "REFER", "DEPOSIT_PAYOUT_APPROVAL_REQUIRED")
	is(with_done(r, approval), "PERMIT", "DEPOSIT_MATURITY_INSTRUCTION_PERMITTED")
}

test_deposit_nobody_approves_their_own_request if {
	r := req("DEPOSIT-MATURITY-INSTRUCTION", {"requested_by": "cust-1", "payout_to_own_account": false})
	is(with_done(r, [done("REQUIRE_DUAL_CONTROL", "cust-1")]), "DENY", "SEGREGATION_OF_DUTIES")
	is(with_done(r, array.concat(approval, [done("REQUIRE_DUAL_CONTROL", "cust-1")])), "DENY", "SEGREGATION_OF_DUTIES")
}

test_deposit_an_unknown_requester_has_no_decision if {
	undefined_for(json.remove(with_done(req("DEPOSIT-MATURITY-INSTRUCTION", {"requested_by": "cust-1", "payout_to_own_account": false}), approval), ["facts/requested_by"]))
}

test_deposit_asked_again_before_the_approval_is_still_referred if {
	is(object.union(req("DEPOSIT-MATURITY-INSTRUCTION", {"requested_by": "cust-1", "payout_to_own_account": false}), {"ctx": {"prior_result": "REFER"}}), "REFER", "DEPOSIT_PAYOUT_APPROVAL_REQUIRED")
}

test_deposit_a_prior_refer_never_replaces_the_step_up if {
	is(object.union(req("DEPOSIT-MATURITY-INSTRUCTION", {"requested_by": "cust-1", "payout_to_own_account": true}), {"ctx": {"prior_result": "REFER"}}), "STEP_UP", "DEPOSIT_MATURITY_STEP_UP_REQUIRED")
}

test_the_demo_limits_stand_in_only_when_nothing_is_published if {
	ask(25000, {}) == "PERMIT"
	ask(25001, {}) == "REFER"
	ask(100000, {}) == "REFER"
	ask(100001, {}) == "DENY"
	ask(1001, {"approval_threshold_inr": 1000}) == "REFER"
	ask(1001, {"instruction_max_inr": 1000}) == "DENY"
	not ask(5, {"approval_threshold_inr": null})
	not ask(5, {"instruction_max_inr": "1"})
}

ask(amount, values) := d.result if {
	r := with_done(req("STANDING-INSTRUCTION-CREATE", {"requested_by": "cust-1", "amount_inr": amount}), otp)
	unset := json.remove(r, ["values/approval_threshold_inr", "values/instruction_max_inr"])
	d := rules.decision with input as object.union(unset, {"values": values})
}
