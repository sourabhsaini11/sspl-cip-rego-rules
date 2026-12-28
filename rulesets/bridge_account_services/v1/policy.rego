# BRIDGE-ACCOUNT-SERVICES ruleset v1 - service requests on an account. Every one needs a STEP_UP (rule catalogue R-ACC-STEPUP
# for the cheque and nominee requests; our proposal for the rest).
#
#   CHEQUE-BOOK-REQUEST           the bank's count this month against R-ACC-CHQBOOK.
#   STOP-CHEQUE                   STEP_UP only.
#   NOMINEE-REGISTRATION          whether the nominee is a minor, and then a guardian, from the customer.
#   ACCOUNT-FREEZE                the customer or bank staff only.
#   ACCOUNT-UNFREEZE              the same, the bank's reason for the freeze, and always REFER to a second person.
#   STANDING-INSTRUCTION-CREATE   instruction_max_inr, and REFER above approval_threshold_inr.
#   DEPOSIT-MATURITY-INSTRUCTION  the bank says whether the payout goes to the customer's own account; REFER when it does not.
#
# How a decision is made: the first matching answer wins, most restrictive business check first, and an operation whose
# limit or fact is missing or mistyped has no decision at all (RULE_UNDEFINED, a non-permit). Rules carry no data: every
# limit is in input.values. NEED_EVIDENCE names the fact in details.fact: the bank adapter supplies it from the bank's
# records, or the customer does. STEP_UP and REFER are lifted only by a completion the PDS has verified
# (docs/rules-contract.md, section 4.4 in the PDS). Input contract: v1. Nothing here reads input.ctx.bank_id.
#
# DEV DEMO ONLY: the Definition Catalogue has no rule for standing instructions or approvals, so no profile can publish
# these limits and demo_limits below stands in. The rules-check allows these numbers in this one ruleset
# (devOnlyLiterals). Do not promote this version while they are here: a limit belongs in the bank's signed state, and a
# published one already wins.
package cip.pde.bridge_account_services.v1

demo_limits := {
	"instruction_max_inr": 100000,
	"approval_threshold_inr": 25000,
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

bool_if_sent(fact) if not fact in object.keys(input.facts)

bool_if_sent(fact) if is_boolean(input.facts[fact])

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

needs_approval if input.ctx.operation == "ACCOUNT-UNFREEZE"

needs_approval if {
	input.ctx.operation == "STANDING-INSTRUCTION-CREATE"
	input.facts.amount_inr > limit("approval_threshold_inr")
}

needs_approval if {
	input.ctx.operation == "DEPOSIT-MATURITY-INSTRUCTION"
	input.facts.payout_to_own_account == false
}

decision := cheque_book_request if {
	input.ctx.operation == "CHEQUE-BOOK-REQUEST"
	cheque_book_request_ok
}

cheque_book_request_ok if {
	count_ok(input.values["R-ACC-CHQBOOK"])
	count_ok(object.get(input.facts, "cheque_books_this_month", 0))
}

cheque_book_request := {
	"result": "NEED_EVIDENCE",
	"reason": "CHEQUE_BOOK_COUNT_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "cheque_books_this_month"},
} if {
	not "cheque_books_this_month" in object.keys(input.facts)
} else := {
	"result": "DENY",
	"reason": "CHEQUE_BOOK_MONTHLY_QUOTA_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if input.facts.cheque_books_this_month + 1 > input.values["R-ACC-CHQBOOK"]

else := {
	"result": "STEP_UP",
	"reason": "CHEQUE_BOOK_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if not stepped_up

else := {
	"result": "PERMIT",
	"reason": "CHEQUE_BOOK_REQUEST_PERMITTED",
}

decision := stop_cheque if input.ctx.operation == "STOP-CHEQUE"

stop_cheque := {
	"result": "STEP_UP",
	"reason": "STOP_CHEQUE_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if {
	not stepped_up
} else := {
	"result": "PERMIT",
	"reason": "STOP_CHEQUE_PERMITTED",
}

decision := nominee_registration if {
	input.ctx.operation == "NOMINEE-REGISTRATION"
	nominee_registration_ok
}

nominee_registration_ok if {
	bool_if_sent("nominee_is_minor")
	bool_if_sent("guardian_named")
}

nominee_registration := {
	"result": "NEED_EVIDENCE",
	"reason": "NOMINEE_DETAILS_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "nominee_is_minor"},
} if {
	not "nominee_is_minor" in object.keys(input.facts)
} else := {
	"result": "NEED_EVIDENCE",
	"reason": "NOMINEE_GUARDIAN_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "guardian_named"},
} if {
	input.facts.nominee_is_minor
	not object.get(input.facts, "guardian_named", false)
} else := {
	"result": "STEP_UP",
	"reason": "NOMINEE_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if not stepped_up

else := {
	"result": "PERMIT",
	"reason": "NOMINEE_REGISTRATION_PERMITTED",
}

decision := account_freeze if {
	input.ctx.operation == "ACCOUNT-FREEZE"
	account_freeze_ok
}

account_freeze_ok if {
	is_string(input.facts.requester_role)
}

account_freeze := {
	"result": "DENY",
	"reason": "REQUESTER_NOT_AUTHORISED",
	"reason_code": "CIP-POL-TRUST",
} if {
	not input.facts.requester_role in {"customer", "staff"}
} else := {
	"result": "STEP_UP",
	"reason": "ACCOUNT_FREEZE_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if not stepped_up

else := {
	"result": "PERMIT",
	"reason": "ACCOUNT_FREEZE_PERMITTED",
}

decision := account_unfreeze if {
	input.ctx.operation == "ACCOUNT-UNFREEZE"
	account_unfreeze_ok
}

account_unfreeze_ok if {
	is_string(input.facts.requested_by)
	is_string(input.facts.requester_role)
}

account_unfreeze := {
	"result": "DENY",
	"reason": "REQUESTER_NOT_AUTHORISED",
	"reason_code": "CIP-POL-TRUST",
} if {
	not input.facts.requester_role in {"customer", "staff"}
} else := {
	"result": "NEED_EVIDENCE",
	"reason": "FREEZE_REASON_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "freeze_reason"},
} if not "freeze_reason" in object.keys(input.facts)

else := {
	"result": "DENY",
	"reason": "SEGREGATION_OF_DUTIES",
	"reason_code": "CIP-POL-TRUST",
} if self_approved

else := {
	"result": "STEP_UP",
	"reason": "ACCOUNT_UNFREEZE_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if not stepped_up

else := {
	"result": "REFER",
	"reason": "ACCOUNT_UNFREEZE_APPROVAL_REQUIRED",
	"reason_code": "CIP-POL-LIMIT",
	"obligation_refs": ["REQUIRE_DUAL_CONTROL"],
} if not approved

else := {
	"result": "PERMIT",
	"reason": "ACCOUNT_UNFREEZE_PERMITTED",
}

decision := standing_instruction_create if {
	input.ctx.operation == "STANDING-INSTRUCTION-CREATE"
	standing_instruction_create_ok
}

standing_instruction_create_ok if {
	is_string(input.facts.requested_by)
	whole_number(input.facts.amount_inr)
	count_ok(limit("instruction_max_inr"))
	count_ok(limit("approval_threshold_inr"))
}

standing_instruction_create := {
	"result": "DENY",
	"reason": "INVALID_AMOUNT",
	"reason_code": "CIP-POL-DENY",
} if {
	input.facts.amount_inr < 1
} else := {
	"result": "DENY",
	"reason": "INSTRUCTION_LIMIT_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if input.facts.amount_inr > limit("instruction_max_inr")

else := {
	"result": "DENY",
	"reason": "SEGREGATION_OF_DUTIES",
	"reason_code": "CIP-POL-TRUST",
} if self_approved

else := {
	"result": "STEP_UP",
	"reason": "STANDING_INSTRUCTION_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if not stepped_up

else := {
	"result": "REFER",
	"reason": "STANDING_INSTRUCTION_APPROVAL_REQUIRED",
	"reason_code": "CIP-POL-LIMIT",
	"obligation_refs": ["REQUIRE_DUAL_CONTROL"],
} if {
	needs_approval
	not approved
} else := {
	"result": "PERMIT",
	"reason": "STANDING_INSTRUCTION_PERMITTED",
}

decision := deposit_maturity_instruction if {
	input.ctx.operation == "DEPOSIT-MATURITY-INSTRUCTION"
	deposit_maturity_instruction_ok
}

deposit_maturity_instruction_ok if {
	is_string(input.facts.requested_by)
	bool_if_sent("payout_to_own_account")
}

deposit_maturity_instruction := {
	"result": "NEED_EVIDENCE",
	"reason": "PAYOUT_ACCOUNT_CHECK_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "payout_to_own_account"},
} if {
	not "payout_to_own_account" in object.keys(input.facts)
} else := {
	"result": "DENY",
	"reason": "SEGREGATION_OF_DUTIES",
	"reason_code": "CIP-POL-TRUST",
} if self_approved

else := {
	"result": "STEP_UP",
	"reason": "DEPOSIT_MATURITY_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if not stepped_up

else := {
	"result": "REFER",
	"reason": "DEPOSIT_PAYOUT_APPROVAL_REQUIRED",
	"reason_code": "CIP-POL-LIMIT",
	"obligation_refs": ["REQUIRE_DUAL_CONTROL"],
} if {
	needs_approval
	not approved
} else := {
	"result": "PERMIT",
	"reason": "DEPOSIT_MATURITY_INSTRUCTION_PERMITTED",
}
