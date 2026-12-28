# BRIDGE-ACCOUNT-INQUIRY ruleset v3 - read-only account inquiry. v3 = v2 plus PROFILE-DETAILS and a daily limit on
# MINI-STATEMENT.
#
#   BALANCE-ENQUIRY-E2E  as v2: the daily quota R-ACC-BAL-DAILY.
#   ACCOUNT-DETAILS      as v2: the daily quota R-ACC-READ-DAILY.
#   MINI-STATEMENT       the daily quota R-ACC-MINI-DAILY when the bank's state publishes it; without one it is permitted,
#                        as in v2, because profile 1.0 has no value for it.
#   PROFILE-DETAILS      the daily quota R-ACC-READ-DAILY, then STEP_UP: it shows the customer's contact details.
#
# SHARED COUNTER, as v2: one count of permitted requests per caller, profile and day for all four operations.
#
# How a decision is made: the first matching answer wins, most restrictive business check first, and an operation whose
# limit or fact is missing or mistyped has no decision at all (RULE_UNDEFINED, a non-permit). Rules carry no data: every
# limit is in input.values. NEED_EVIDENCE names the fact in details.fact: the bank adapter supplies it from the bank's
# records, or the customer does. STEP_UP and REFER are lifted only by a completion the PDS has verified
# (docs/rules-contract.md, section 4.4 in the PDS). Input contract: v1. Nothing here reads input.ctx.bank_id.
package cip.pde.bridge_account_inquiry.v3

whole_number(x) if {
	is_number(x)
	x == round(x)
}

count_ok(x) if {
	whole_number(x)
	x >= 0
}

stepped_up if {
	some c in object.get(input.ctx, "completions", [])
	c.obligation_ref == "OTP_OR_APPROVED_FACTOR"
}

mini_limit_ok if not "R-ACC-MINI-DAILY" in object.keys(input.values)

mini_limit_ok if {
	count_ok(input.values["R-ACC-MINI-DAILY"])
	count_ok(input.live.daily_drawn_inr)
}

decision := balance_enquiry_e2e if {
	input.ctx.operation == "BALANCE-ENQUIRY-E2E"
	balance_enquiry_e2e_ok
}

balance_enquiry_e2e_ok if {
	count_ok(input.values["R-ACC-BAL-DAILY"])
	count_ok(input.live.daily_drawn_inr)
}

balance_enquiry_e2e := {
	"result": "DENY",
	"reason": "BALANCE_DAILY_QUOTA_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if {
	input.live.daily_drawn_inr + 1 > input.values["R-ACC-BAL-DAILY"]
} else := {
	"result": "PERMIT",
	"reason": "BALANCE_WITHIN_DAILY_QUOTA",
}

decision := account_details if {
	input.ctx.operation == "ACCOUNT-DETAILS"
	account_details_ok
}

account_details_ok if {
	count_ok(input.values["R-ACC-READ-DAILY"])
	count_ok(input.live.daily_drawn_inr)
}

account_details := {
	"result": "DENY",
	"reason": "ACCOUNT_DETAILS_DAILY_QUOTA_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if {
	input.live.daily_drawn_inr + 1 > input.values["R-ACC-READ-DAILY"]
} else := {
	"result": "PERMIT",
	"reason": "ACCOUNT_DETAILS_WITHIN_DAILY_QUOTA",
}

decision := mini_statement if {
	input.ctx.operation == "MINI-STATEMENT"
	mini_statement_ok
}

mini_statement_ok if {
	mini_limit_ok
}

mini_statement := {
	"result": "DENY",
	"reason": "MINI_STATEMENT_DAILY_QUOTA_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if {
	input.live.daily_drawn_inr + 1 > input.values["R-ACC-MINI-DAILY"]
} else := {
	"result": "PERMIT",
	"reason": "MINI_STATEMENT_PERMITTED",
}

decision := profile_details if {
	input.ctx.operation == "PROFILE-DETAILS"
	profile_details_ok
}

profile_details_ok if {
	count_ok(input.values["R-ACC-READ-DAILY"])
	count_ok(input.live.daily_drawn_inr)
}

profile_details := {
	"result": "DENY",
	"reason": "PROFILE_DETAILS_DAILY_QUOTA_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if {
	input.live.daily_drawn_inr + 1 > input.values["R-ACC-READ-DAILY"]
} else := {
	"result": "STEP_UP",
	"reason": "PROFILE_DETAILS_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if not stepped_up
 else := {
	"result": "PERMIT",
	"reason": "PROFILE_DETAILS_PERMITTED",
}
