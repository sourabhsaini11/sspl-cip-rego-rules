# BRIDGE-ACCOUNT-DETAILS-UPDATE ruleset v2 - v1 plus an hourly limit on starting a mobile number update.
#
# Operations, spelled exactly as the profile publishes them:
#   MOBILE-UPDATE-INITIATE  (COMMAND) allowed while the account is under its hourly limit.
#   MOBILE-UPDATE-CONFIRM   (COMMAND) allowed, as in v1.
#   MOBILE-UPDATE-STATUS    (QUERY)   allowed, as in v1.
# Any other operation leaves `decision` undefined (RULE_UNDEFINED).
#
# The limit is input.values.mobile_update_hourly_limit, the signed state's parameter. How many updates the
# account started in the last hour is known only to the bank, so it is the fact update_attempts_last_hour. A request
# without it is NEED_EVIDENCE, and details.fact names what is missing: the bank adapter looks the count up and
# asks again, naming this decision as prior_decision_ref. That second evaluation is a new decision.
# The fact is optional in the schema because CONFIRM and STATUS do not need it.
#
# DEV DEMO ONLY: no profile publishes the limit yet, so a state without one gets dev_hourly_limit below. The rules-check
# allows the number 2 in this one ruleset (devOnlyLiterals in the rules-check). Do not promote v2 while it is here: the
# limit belongs in the bank's signed state, and a published one already wins.
#
# Input contract: v1. Nothing here reads input.ctx.bank_id.
# Fail closed: a published limit that is not a whole number, or a negative count, leaves `decision` undefined for INITIATE.
package cip.pde.bridge_account_details_update.v2

whole_number(x) if {
	is_number(x)
	x == round(x)
}

dev_hourly_limit := 2

hourly_limit := object.get(input.values, "mobile_update_hourly_limit", dev_hourly_limit)

limit_ok if {
	whole_number(hourly_limit)
	hourly_limit >= 0
}

has_attempts if "update_attempts_last_hour" in object.keys(input.facts)

attempts_ok if {
	whole_number(input.facts.update_attempts_last_hour)
	input.facts.update_attempts_last_hour >= 0
}

decision := {
	"result": "NEED_EVIDENCE",
	"reason": "MOBILE_UPDATE_ATTEMPTS_REQUIRED",
	"reason_code": "CIP-POL-DENY",
	"details": {"fact": "update_attempts_last_hour"},
} if {
	input.ctx.operation == "MOBILE-UPDATE-INITIATE"
	limit_ok
	not has_attempts
}

decision := {
	"result": "PERMIT",
	"reason": "MOBILE_UPDATE_INITIATE_PERMITTED",
} if {
	input.ctx.operation == "MOBILE-UPDATE-INITIATE"
	limit_ok
	attempts_ok
	input.facts.update_attempts_last_hour + 1 <= hourly_limit
}

decision := {
	"result": "DENY",
	"reason": "MOBILE_UPDATE_HOURLY_LIMIT_EXCEEDED",
	"reason_code": "CIP-POL-LIMIT",
} if {
	input.ctx.operation == "MOBILE-UPDATE-INITIATE"
	limit_ok
	attempts_ok
	input.facts.update_attempts_last_hour + 1 > hourly_limit
}

decision := {
	"result": "PERMIT",
	"reason": "MOBILE_UPDATE_CONFIRM_PERMITTED",
} if input.ctx.operation == "MOBILE-UPDATE-CONFIRM"

decision := {
	"result": "PERMIT",
	"reason": "MOBILE_UPDATE_STATUS_PERMITTED",
} if input.ctx.operation == "MOBILE-UPDATE-STATUS"
