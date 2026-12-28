# BRIDGE-ACCOUNT-DETAILS-UPDATE ruleset v3 - a customer's change of mobile number, email or address. v3 = v2 plus email and
# address, and without v2's dev-only default limit: a state that publishes no limit gets no decision.
#
#   MOBILE-UPDATE-INITIATE   as v2: the bank's count of attempts, then the hourly limit.
#   EMAIL-UPDATE-INITIATE    the bank's count of attempts, the hourly limit, then STEP_UP.
#   ADDRESS-UPDATE-INITIATE  a proof of address from the customer, the count and limit, the bank's check of the proof, STEP_UP,
#                            and REFER when the proof does not match the new address.
#   *-CONFIRM, *-STATUS      permitted: the OTP to the new contact and the pending update are the bank's to judge.
#
# How a decision is made: the first matching answer wins, most restrictive business check first, and an operation whose
# limit or fact is missing or mistyped has no decision at all (RULE_UNDEFINED, a non-permit). Rules carry no data: every
# limit is in input.values. NEED_EVIDENCE names the fact in details.fact: the bank adapter supplies it from the bank's
# records, or the customer does. STEP_UP and REFER are lifted only by a completion the PDS has verified
# (docs/rules-contract.md, section 4.4 in the PDS). Input contract: v1. Nothing here reads input.ctx.bank_id.
#
# DEV DEMO ONLY: the Definition Catalogue has no rule for contact updates, so no profile can publish these limits and
# demo_limits below stands in. The rules-check allows these numbers in this one ruleset (devOnlyLiterals). Do not
# promote this version while they are here: a limit belongs in the bank's signed state, and a published one already
# wins.
package cip.pde.bridge_account_details_update.v3

demo_limits := {
	"mobile_update_hourly_limit": 2,
	"contact_update_hourly_limit": 2,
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

needs_approval if input.facts.address_proof_matches == false

decision := mobile_update_initiate if {
	input.ctx.operation == "MOBILE-UPDATE-INITIATE"
	mobile_update_initiate_ok
}

mobile_update_initiate_ok if {
	count_ok(limit("mobile_update_hourly_limit"))
	count_ok(object.get(input.facts, "update_attempts_last_hour", 0))
}

mobile_update_initiate := {
	"result": "NEED_EVIDENCE",
	"reason": "MOBILE_UPDATE_ATTEMPTS_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "update_attempts_last_hour"},
} if {
	not "update_attempts_last_hour" in object.keys(input.facts)
} else := {
	"result": "DENY",
	"reason": "MOBILE_UPDATE_HOURLY_LIMIT_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if input.facts.update_attempts_last_hour + 1 > limit("mobile_update_hourly_limit")

else := {
	"result": "PERMIT",
	"reason": "MOBILE_UPDATE_INITIATE_PERMITTED",
}

decision := email_update_initiate if {
	input.ctx.operation == "EMAIL-UPDATE-INITIATE"
	email_update_initiate_ok
}

email_update_initiate_ok if {
	count_ok(limit("contact_update_hourly_limit"))
	count_ok(object.get(input.facts, "update_attempts_last_hour", 0))
}

email_update_initiate := {
	"result": "NEED_EVIDENCE",
	"reason": "EMAIL_UPDATE_ATTEMPTS_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "update_attempts_last_hour"},
} if {
	not "update_attempts_last_hour" in object.keys(input.facts)
} else := {
	"result": "DENY",
	"reason": "EMAIL_UPDATE_HOURLY_LIMIT_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if input.facts.update_attempts_last_hour + 1 > limit("contact_update_hourly_limit")

else := {
	"result": "STEP_UP",
	"reason": "EMAIL_UPDATE_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if not stepped_up

else := {
	"result": "PERMIT",
	"reason": "EMAIL_UPDATE_INITIATE_PERMITTED",
}

decision := address_update_initiate if {
	input.ctx.operation == "ADDRESS-UPDATE-INITIATE"
	address_update_initiate_ok
}

address_update_initiate_ok if {
	is_string(input.facts.requested_by)
	count_ok(limit("contact_update_hourly_limit"))
	count_ok(object.get(input.facts, "update_attempts_last_hour", 0))
	bool_if_sent("address_proof_matches")
}

address_update_initiate := {
	"result": "NEED_EVIDENCE",
	"reason": "ADDRESS_PROOF_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "address_proof_ref"},
} if {
	object.get(input.facts, "address_proof_ref", "") == ""
} else := {
	"result": "NEED_EVIDENCE",
	"reason": "ADDRESS_UPDATE_ATTEMPTS_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "update_attempts_last_hour"},
} if not "update_attempts_last_hour" in object.keys(input.facts)

else := {
	"result": "DENY",
	"reason": "ADDRESS_UPDATE_HOURLY_LIMIT_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if input.facts.update_attempts_last_hour + 1 > limit("contact_update_hourly_limit")

else := {
	"result": "NEED_EVIDENCE",
	"reason": "ADDRESS_PROOF_CHECK_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "address_proof_matches"},
} if not "address_proof_matches" in object.keys(input.facts)

else := {
	"result": "DENY",
	"reason": "SEGREGATION_OF_DUTIES",
	"reason_code": "CIP-POL-TRUST",
} if self_approved

else := {
	"result": "STEP_UP",
	"reason": "ADDRESS_UPDATE_STEP_UP_REQUIRED",
	"reason_code": "CIP-POL-TRUST",
	"obligation_refs": ["OTP_OR_APPROVED_FACTOR"],
} if not stepped_up

else := {
	"result": "REFER",
	"reason": "ADDRESS_PROOF_MISMATCH",
	"reason_code": "CIP-POL-LIMIT",
	"obligation_refs": ["REQUIRE_DUAL_CONTROL"],
} if {
	needs_approval
	not approved
} else := {
	"result": "PERMIT",
	"reason": "ADDRESS_UPDATE_INITIATE_PERMITTED",
}

decision := mobile_update_confirm if input.ctx.operation == "MOBILE-UPDATE-CONFIRM"

mobile_update_confirm := {
	"result": "PERMIT",
	"reason": "MOBILE_UPDATE_CONFIRM_PERMITTED",
}

decision := mobile_update_status if input.ctx.operation == "MOBILE-UPDATE-STATUS"

mobile_update_status := {
	"result": "PERMIT",
	"reason": "MOBILE_UPDATE_STATUS_PERMITTED",
}

decision := email_update_confirm if input.ctx.operation == "EMAIL-UPDATE-CONFIRM"

email_update_confirm := {
	"result": "PERMIT",
	"reason": "EMAIL_UPDATE_CONFIRM_PERMITTED",
}

decision := email_update_status if input.ctx.operation == "EMAIL-UPDATE-STATUS"

email_update_status := {
	"result": "PERMIT",
	"reason": "EMAIL_UPDATE_STATUS_PERMITTED",
}

decision := address_update_confirm if input.ctx.operation == "ADDRESS-UPDATE-CONFIRM"

address_update_confirm := {
	"result": "PERMIT",
	"reason": "ADDRESS_UPDATE_CONFIRM_PERMITTED",
}

decision := address_update_status if input.ctx.operation == "ADDRESS-UPDATE-STATUS"

address_update_status := {
	"result": "PERMIT",
	"reason": "ADDRESS_UPDATE_STATUS_PERMITTED",
}
