package cip.pde.bridge_account_inquiry.v1_test

import data.cip.pde.bridge_account_inquiry.v1 as acc

base := {
	"ctx": {"bank_id": "JKSCB001", "profile": "BRIDGE-ACCOUNT-INQUIRY", "operation": "ACCOUNT-DETAILS", "now": "2026-11-27T14:30:00+05:30", "tz": "Asia/Kolkata"},
	"facts": {},
	"values": {"R-ACC-READ-DAILY": 10},
	"posture": {"operating": "NORMAL", "valid": true},
	"live": {"found": true, "daily_drawn_inr": 2},
	"customer": "cust-abc",
	"contract": "v1",
}

op(name) := object.union(base, {"ctx": {"operation": name}})

with_live(n) := object.union(base, {"live": {"found": true, "daily_drawn_inr": n}})

mini := op("MINI-STATEMENT")

# ACCOUNT-DETAILS

test_details_allowed_under_the_quota if {
	d := acc.decision with input as base
	d.allow
	d.reason == "ACCOUNT_DETAILS_WITHIN_DAILY_QUOTA"
}

test_details_the_last_permitted_request_is_allowed if {
	d := acc.decision with input as with_live(9)
	d.allow
}

test_details_rejected_when_the_quota_is_used_up if {
	d := acc.decision with input as with_live(10)
	not d.allow
	d.reason == "ACCOUNT_DETAILS_DAILY_QUOTA_EXCEEDED"
	d.reason_code == "CIP-POL-LIMIT"
}

test_details_rejected_when_the_count_is_past_the_quota if {
	d := acc.decision with input as with_live(25)
	not d.allow
	d.reason_code == "CIP-POL-LIMIT"
}

test_details_no_counter_yet_reads_as_zero if {
	fresh := object.union(base, {"live": {"found": false, "daily_drawn_inr": 0}})
	d := acc.decision with input as fresh
	d.allow
}

test_details_the_limit_is_data_not_code if {
	tight := object.union(base, {"values": {"R-ACC-READ-DAILY": 2}})
	d := acc.decision with input as tight
	not d.allow
	wide := object.union(base, {"values": {"R-ACC-READ-DAILY": 50}})
	e := acc.decision with input as wide
	e.allow
}

test_details_a_zero_limit_allows_nothing if {
	zero := object.union(base, {"values": {"R-ACC-READ-DAILY": 0}})
	d := acc.decision with input as zero
	not d.allow
	d.reason == "ACCOUNT_DETAILS_DAILY_QUOTA_EXCEEDED"
}

test_details_missing_limit_is_undefined_never_an_allow if {
	no_values := object.remove(base, ["values"])
	not acc.decision with input as no_values
	other_limit := object.union(no_values, {"values": {"R-ACC-BAL-DAILY": 5}})
	not acc.decision with input as other_limit
}

test_details_a_mistyped_limit_is_undefined if {
	text := object.union(base, {"values": {"R-ACC-READ-DAILY": "10"}})
	not acc.decision with input as text
	fractional := object.union(base, {"values": {"R-ACC-READ-DAILY": 4.5}})
	not acc.decision with input as fractional
	negative := object.union(base, {"values": {"R-ACC-READ-DAILY": -1}})
	not acc.decision with input as negative
}

test_details_a_mistyped_counter_is_undefined if {
	not acc.decision with input as with_live("2")
	not acc.decision with input as with_live(-1)
	not acc.decision with input as with_live(1.5)
}

# MINI-STATEMENT

test_mini_is_permitted if {
	d := acc.decision with input as mini
	d.allow
	d.reason == "MINI_STATEMENT_PERMITTED"
}

test_mini_is_not_judged_against_the_shared_counter if {
	d := acc.decision with input as object.union(mini, {"live": {"found": true, "daily_drawn_inr": 500}})
	d.allow
}

test_mini_needs_no_limit if {
	d := acc.decision with input as object.remove(mini, ["values"])
	d.allow
}

# Any other operation

test_other_operations_are_undefined if {
	every name in ["BALANCE-ENQUIRY-E2E", "BALANCE_ENQUIRY", "BALANCE-INQUIRY", "UPI_PAY", ""] {
		not acc.decision with input as op(name)
	}
}

test_underscore_spellings_do_not_match if {
	not acc.decision with input as op("MINI_STATEMENT")
	not acc.decision with input as op("ACCOUNT_DETAILS")
}
