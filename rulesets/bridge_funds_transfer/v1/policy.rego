# BRIDGE-FUNDS-TRANSFER ruleset v1 - a customer's transfer to a beneficiary.
#
#   FUND-TRANSFER-INITIATE  the per-transfer limit; the bank's facts (age of the beneficiary, amount already transferred today);
#                           the daily limit; the cooling period of a new beneficiary, in which only R-PAY-BENE-COOLING may go out;
#                           STEP_UP; and REFER above approval_threshold_inr.
#   FUND-TRANSFER-CONFIRM   the daily limit again: other transfers may have gone out since.
#   FUND-TRANSFER-STATUS    permitted.
# A PERMIT never says that money moved: only the bank's answer does.
#
# How a decision is made: the first matching answer wins, most restrictive business check first, and an operation whose
# limit or fact is missing or mistyped has no decision at all (RULE_UNDEFINED, a non-permit). Rules carry no data: every
# limit is in input.values. NEED_EVIDENCE names the fact in details.fact: the bank adapter supplies it from the bank's
# records, or the customer does. STEP_UP and REFER are lifted only by a completion the PDS has verified
# (docs/rules-contract.md, section 4.4 in the PDS). Input contract: v1. Nothing here reads input.ctx.bank_id.
#
# DEV DEMO ONLY: the Definition Catalogue has no rule for an approval threshold or the length of the cooling period, so
# no profile can publish them and demo_limits below stands in. The rules-check allows these numbers in this one ruleset
# (devOnlyLiterals). Do not promote this version while they are here: a limit belongs in the bank's signed state, and a
# published one already wins.
package cip.pde.bridge_funds_transfer.v1

demo_limits := {
	"cooling_period_minutes": 1440,
	"approval_threshold_inr": 200000,
}

limit(name) := object.get(input.values, name, demo_limits[name])

whole_number(x) if {
	is_number(x)
	x == round(x)
}

count_ok(x) if {
	whole_number(x)
	x >= 0
}

completions := object.get(input.ctx, "completions", [])

approvals := [c | some c in completions; c.obligation_ref == "REQUIRE_DUAL_CONTROL"]

approved if count(approvals) > 0

# requested_by is guarded in every operation that can be referred, so an unknown requester is never taken for another person.
self_approved if {
	some c in approvals
	c.completed_by == input.facts.requested_by
}

# An approval is only ever asked for after the step-up, and its proof completes that REFER, so it stands for both.
stepped_up if {
	some c in completions
	c.obligation_ref == "OTP_OR_APPROVED_FACTOR"
}

stepped_up if approved

# A REFER asked again before its approval stays a REFER. It never leads to a PERMIT: only a verified completion does.
stepped_up if {
	input.ctx.prior_result == "REFER"
	needs_approval
}

needs_approval if input.facts.amount_inr > limit("approval_threshold_inr")

decision := fund_transfer_initiate if {
	input.ctx.operation == "FUND-TRANSFER-INITIATE"
	fund_transfer_initiate_ok
}

fund_transfer_initiate_ok if {
	is_string(input.facts.requested_by)
	whole_number(input.facts.amount_inr)
	count_ok(input.values["R-PAY-IMPS-MAX"])
	count_ok(input.values["R-PAY-DAILY-AMOUNT"])
	count_ok(limit("cooling_period_minutes"))
	count_ok(input.values["R-PAY-BENE-COOLING"])
	count_ok(limit("approval_threshold_inr"))
	count_ok(object.get(input.facts, "beneficiary_age_minutes", 0))
	count_ok(object.get(input.facts, "daily_transferred_inr", 0))
}

fund_transfer_initiate := {
	"result": "DENY",
	"reason": "INVALID_AMOUNT",
	"reason_code": "CIP-POL-DENY",
} if {
	input.facts.amount_inr < 1
} else := {
	"result": "DENY",
	"reason": "PER_TXN_LIMIT_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if input.facts.amount_inr > input.values["R-PAY-IMPS-MAX"]

else := {
	"result": "NEED_EVIDENCE",
	"reason": "BENEFICIARY_AGE_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "beneficiary_age_minutes"},
} if not "beneficiary_age_minutes" in object.keys(input.facts)

else := {
	"result": "NEED_EVIDENCE",
	"reason": "DAILY_TOTAL_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "daily_transferred_inr"},
} if not "daily_transferred_inr" in object.keys(input.facts)

else := {
	"result": "DENY",
	"reason": "DAILY_LIMIT_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if input.facts.daily_transferred_inr + input.facts.amount_inr > input.values["R-PAY-DAILY-AMOUNT"]

else := {
	"result": "DENY",
	"reason": "WAIT_COOLING_PERIOD",
	"reason_code": "CIP-POL-LIMIT",
} if {
	input.facts.beneficiary_age_minutes < limit("cooling_period_minutes")
	input.facts.amount_inr > input.values["R-PAY-BENE-COOLING"]
} else := {
	"result": "DENY",
	"reason": "SEGREGATION_OF_DUTIES",
	"reason_code": "CIP-POL-TRUST",
} if self_approved

else := {
	"result": "STEP_UP",
	"reason": "FUND_TRANSFER_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if not stepped_up

else := {
	"result": "REFER",
	"reason": "FUND_TRANSFER_APPROVAL_REQUIRED",
	"reason_code": "CIP-POL-LIMIT",
	"obligation_refs": ["REQUIRE_DUAL_CONTROL"],
} if {
	needs_approval
	not approved
} else := {
	"result": "PERMIT",
	"reason": "FUND_TRANSFER_INITIATE_PERMITTED",
}

decision := fund_transfer_confirm if {
	input.ctx.operation == "FUND-TRANSFER-CONFIRM"
	fund_transfer_confirm_ok
}

fund_transfer_confirm_ok if {
	count_ok(input.values["R-PAY-DAILY-AMOUNT"])
	count_ok(object.get(input.facts, "amount_inr", 0))
	count_ok(object.get(input.facts, "daily_transferred_inr", 0))
}

fund_transfer_confirm := {
	"result": "NEED_EVIDENCE",
	"reason": "PENDING_TRANSFER_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "amount_inr"},
} if {
	not "amount_inr" in object.keys(input.facts)
} else := {
	"result": "NEED_EVIDENCE",
	"reason": "DAILY_TOTAL_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "daily_transferred_inr"},
} if not "daily_transferred_inr" in object.keys(input.facts)

else := {
	"result": "DENY",
	"reason": "DAILY_LIMIT_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if input.facts.daily_transferred_inr + input.facts.amount_inr > input.values["R-PAY-DAILY-AMOUNT"]

else := {
	"result": "PERMIT",
	"reason": "FUND_TRANSFER_CONFIRM_PERMITTED",
}

decision := fund_transfer_status if input.ctx.operation == "FUND-TRANSFER-STATUS"

fund_transfer_status := {
	"result": "PERMIT",
	"reason": "FUND_TRANSFER_STATUS_PERMITTED",
}
