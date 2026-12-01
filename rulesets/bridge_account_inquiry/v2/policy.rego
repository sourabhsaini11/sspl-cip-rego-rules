# BRIDGE-ACCOUNT-INQUIRY ruleset v2 - read-only account inquiry (catalogue profile BRIDGE-ACCOUNT-INQUIRY 1.0,
# family BRIDGE-Accounts). v2 = v1 plus BALANCE-ENQUIRY-E2E, which the profile lists but v1 left undefined.
#
# The policy is against the OPERATION and the PROFILE, never the bank: nothing here reads input.ctx.bank_id, so every
# bank whose signed state selects this profile gets the same behaviour.
#
# Operations, spelled exactly as the profile publishes them (hyphens; the state key is "bank_id:operation" literally):
#   BALANCE-ENQUIRY-E2E  allowed while the customer is under the daily balance quota (rule catalogue R-ACC-BAL-DAILY).
#                    The limit arrives in input.values["R-ACC-BAL-DAILY"], the signed state's parameter, verbatim.
#                    input.live.daily_drawn_inr is the customer's count of permitted requests today (a count, not
#                    rupees). This request is allowed if count + 1 does not pass the limit. No counter yet (found
#                    false) reads as 0. It does not need R-ACC-READ-DAILY, and ACCOUNT-DETAILS does not need
#                    R-ACC-BAL-DAILY. There is no night rule here (the night cap is only in BRIDGE-BALANCE-ENQUIRY-E2E v2,
#                    a dev stand-in).
#   ACCOUNT-DETAILS  allowed while the customer is under the daily read quota (rule catalogue R-ACC-READ-DAILY,
#                    "10 per calendar day"). The limit arrives in input.values["R-ACC-READ-DAILY"], the signed state's
#                    parameter, verbatim. input.live.daily_drawn_inr is the customer's count of permitted requests
#                    today (a count, not rupees; the writer is the bank adapter). This request is allowed if count + 1
#                    does not pass the limit. No counter yet (found false) reads as 0.
#   MINI-STATEMENT   allowed with no limit. The profile (1.0) has no value for R-ACC-MINI-DAILY, so there is nothing
#                    to judge against. It is a read, and the bank adapter enforces R-ACC-MINI-ROWS and the
#                    data-minimisation rule at the bank edge. When a profile version publishes the mini-statement
#                    quota, a new ruleset version adds it.
# Any other operation (including the underscore spellings MINI_STATEMENT, ACCOUNT_DETAILS and BALANCE_ENQUIRY_E2E)
# leaves `decision` undefined: no approved policy applies, so the PDE records REJECT RULE_UNDEFINED.
#
# SHARED COUNTER (decided 2026-11-27): the PDE reads one counter per customer, profile and day. All three operations
# use it, so a customer's permitted mini-statements and balance enquiries count against the quota of the operation
# that is being judged, if the writer increments the counter for them. MINI-STATEMENT is not judged against it.
#
# Not enforced here: any velocity rule (the PDE keeps no per-minute counter).
#
# Rules carry no data. Input contract: v1.
# Fail closed: for ACCOUNT-DETAILS and BALANCE-ENQUIRY-E2E a missing or non-whole limit, or a counter that is not a
# whole number, leaves `decision` undefined, which the PDE records as REJECT RULE_UNDEFINED.
package cip.pde.bridge_account_inquiry.v2

whole_number(x) if {
	is_number(x)
	x == round(x)
}

balance_limit_ok if {
	whole_number(input.values["R-ACC-BAL-DAILY"])
	input.values["R-ACC-BAL-DAILY"] >= 0
	whole_number(input.live.daily_drawn_inr)
	input.live.daily_drawn_inr >= 0
}

read_limit_ok if {
	whole_number(input.values["R-ACC-READ-DAILY"])
	input.values["R-ACC-READ-DAILY"] >= 0
	whole_number(input.live.daily_drawn_inr)
	input.live.daily_drawn_inr >= 0
}

decision := {
	"allow": true,
	"reason": "ACCOUNT_DETAILS_WITHIN_DAILY_QUOTA",
	"details": {},
	"obligations": {},
} if {
	input.ctx.operation == "ACCOUNT-DETAILS"
	read_limit_ok
	input.live.daily_drawn_inr + 1 <= input.values["R-ACC-READ-DAILY"]
}

decision := {
	"allow": false,
	"reason": "ACCOUNT_DETAILS_DAILY_QUOTA_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
	"details": {},
	"obligations": {},
} if {
	input.ctx.operation == "ACCOUNT-DETAILS"
	read_limit_ok
	input.live.daily_drawn_inr + 1 > input.values["R-ACC-READ-DAILY"]
}

decision := {
	"allow": true,
	"reason": "MINI_STATEMENT_PERMITTED",
	"details": {},
	"obligations": {},
} if input.ctx.operation == "MINI-STATEMENT"

decision := {
	"allow": true,
	"reason": "BALANCE_WITHIN_DAILY_QUOTA",
	"details": {},
	"obligations": {},
} if {
	input.ctx.operation == "BALANCE-ENQUIRY-E2E"
	balance_limit_ok
	input.live.daily_drawn_inr + 1 <= input.values["R-ACC-BAL-DAILY"]
}

decision := {
	"allow": false,
	"reason": "BALANCE_DAILY_QUOTA_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
	"details": {},
	"obligations": {},
} if {
	input.ctx.operation == "BALANCE-ENQUIRY-E2E"
	balance_limit_ok
	input.live.daily_drawn_inr + 1 > input.values["R-ACC-BAL-DAILY"]
}
