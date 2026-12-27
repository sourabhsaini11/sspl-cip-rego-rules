package cip.pde.bridge_account_details_update.v2_test

import data.cip.pde.bridge_account_details_update.v2 as upd

base := {
	"ctx": {"bank_id": "ZILASAHKARIBANK001", "profile": "BRIDGE-ACCOUNT-DETAILS-UPDATE", "operation": "MOBILE-UPDATE-INITIATE", "now": "2026-12-26T10:30:00+05:30", "tz": "Asia/Kolkata"},
	"facts": {},
	"values": {"mobile_update_hourly_limit": 3},
	"posture": {"operating": "NORMAL", "valid": true},
	"live": {"found": false, "daily_drawn_inr": 0},
	"customer": "",
	"contract": "v1",
}

attempts(n) := object.union(base, {"facts": {"update_attempts_last_hour": n}})

limit(n) := object.union(attempts(0), {"values": {"mobile_update_hourly_limit": n}})

op(name) := object.union(base, {"ctx": {"operation": name}})

test_initiate_without_the_count_needs_evidence_and_names_it if {
	d := upd.decision with input as base
	d.result == "NEED_EVIDENCE"
	d.reason == "MOBILE_UPDATE_ATTEMPTS_REQUIRED"
	d.reason_code == "CIP-POL-DENY"
	d.details.fact == "update_attempts_last_hour"
}

test_the_first_update_of_the_hour_is_permitted if {
	d := upd.decision with input as attempts(0)
	d.result == "PERMIT"
	d.reason == "MOBILE_UPDATE_INITIATE_PERMITTED"
}

test_the_last_update_under_the_limit_is_permitted if {
	d := upd.decision with input as attempts(2)
	d.result == "PERMIT"
}

test_an_update_at_the_limit_is_denied if {
	d := upd.decision with input as attempts(3)
	d.result == "DENY"
	d.reason == "MOBILE_UPDATE_HOURLY_LIMIT_EXCEEDED"
	d.reason_code == "CIP-POL-LIMIT"
}

test_an_update_past_the_limit_is_denied if {
	d := upd.decision with input as attempts(9)
	d.result == "DENY"
}

test_a_zero_limit_permits_nothing if {
	d := upd.decision with input as limit(0)
	d.result == "DENY"
}

test_a_malformed_limit_is_undefined if {
	not upd.decision with input as limit(null)
	not upd.decision with input as limit("3")
	not upd.decision with input as limit(2.5)
	not upd.decision with input as limit(-1)
}

no_limit(request) := object.union(object.remove(request, ["values"]), {"values": {}})

test_without_a_published_limit_the_count_is_still_asked_for if {
	d := upd.decision with input as no_limit(base)
	d.result == "NEED_EVIDENCE"
}

test_without_a_published_limit_the_dev_limit_is_two if {
	second := upd.decision with input as no_limit(attempts(1))
	second.result == "PERMIT"
	third := upd.decision with input as no_limit(attempts(2))
	third.result == "DENY"
	third.reason == "MOBILE_UPDATE_HOURLY_LIMIT_EXCEEDED"
}

test_a_published_limit_wins_over_the_dev_limit if {
	d := upd.decision with input as object.union(attempts(1), {"values": {"mobile_update_hourly_limit": 1}})
	d.result == "DENY"
}

test_a_malformed_count_is_undefined if {
	not upd.decision with input as attempts("1")
	not upd.decision with input as attempts(-1)
	not upd.decision with input as attempts(0.5)
}

test_confirm_and_status_do_not_need_the_count_or_a_limit if {
	c := upd.decision with input as object.union(object.remove(op("MOBILE-UPDATE-CONFIRM"), ["values"]), {"values": {}})
	c.result == "PERMIT"
	c.reason == "MOBILE_UPDATE_CONFIRM_PERMITTED"
	s := upd.decision with input as object.union(object.remove(op("MOBILE-UPDATE-STATUS"), ["values"]), {"values": {}})
	s.result == "PERMIT"
	s.reason == "MOBILE_UPDATE_STATUS_PERMITTED"
}

test_an_unknown_operation_is_undefined if {
	not upd.decision with input as op("MOBILE-UPDATE-DELETE")
	not upd.decision with input as object.union(attempts(0), {"ctx": {"operation": "MOBILE-UPDATE-DELETE"}})
	not upd.decision with input as object.union(attempts(9), {"ctx": {"operation": "MOBILE-UPDATE-DELETE"}})
}

test_the_rules_never_read_the_bank if {
	a := upd.decision with input as attempts(1)
	b := upd.decision with input as object.union(attempts(1), {"ctx": {"bank_id": "UPCBL001"}})
	a == b
}
