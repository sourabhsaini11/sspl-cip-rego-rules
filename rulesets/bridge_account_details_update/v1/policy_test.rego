package cip.pde.bridge_account_details_update.v1_test

import data.cip.pde.bridge_account_details_update.v1 as upd

base := {
	"ctx": {"bank_id": "ZILASAHKARIBANK001", "profile": "BRIDGE-ACCOUNT-DETAILS-UPDATE", "operation": "MOBILE-UPDATE-INITIATE", "now": "2026-12-20T10:30:00+05:30", "tz": "Asia/Kolkata"},
	"facts": {},
	"values": {},
	"posture": {"operating": "NORMAL", "valid": true},
	"live": {"found": false, "daily_drawn_inr": 0},
	"customer": "cust-abc",
	"contract": "v1",
}

op(name) := object.union(base, {"ctx": {"operation": name}})

test_initiate_is_allowed if {
	d := upd.decision with input as op("MOBILE-UPDATE-INITIATE")
	d.allow
	d.reason == "MOBILE_UPDATE_INITIATE_PERMITTED"
}

test_confirm_is_allowed if {
	d := upd.decision with input as op("MOBILE-UPDATE-CONFIRM")
	d.allow
	d.reason == "MOBILE_UPDATE_CONFIRM_PERMITTED"
}

test_status_is_allowed if {
	d := upd.decision with input as op("MOBILE-UPDATE-STATUS")
	d.allow
	d.reason == "MOBILE_UPDATE_STATUS_PERMITTED"
}

test_the_rules_never_read_the_bank if {
	a := upd.decision with input as op("MOBILE-UPDATE-CONFIRM")
	b := upd.decision with input as object.union(op("MOBILE-UPDATE-CONFIRM"), {"ctx": {"bank_id": "UPCBL001"}})
	a == b
}

test_facts_do_not_change_the_decision if {
	a := upd.decision with input as op("MOBILE-UPDATE-INITIATE")
	b := upd.decision with input as object.union(op("MOBILE-UPDATE-INITIATE"), {"facts": {"channel": "MOB", "action": "x"}})
	a == b
}

test_an_unknown_operation_has_no_decision if {
	every name in ["MOBILE_UPDATE_INITIATE", "MOBILE-UPDATE", "BALANCE-ENQUIRY-E2E", "ACCOUNT-DETAILS", ""] {
		not upd.decision with input as op(name)
	}
}
