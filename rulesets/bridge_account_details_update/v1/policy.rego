# BRIDGE-ACCOUNT-DETAILS-UPDATE ruleset v1 - a customer's change of registered mobile number (catalogue profile
# BRIDGE-ACCOUNT-DETAILS-UPDATE 1.0, family BRIDGE-Accounts, policy authority POL-CONTACT-UPDATE-STEPUP).
#
# The policy is against the OPERATION and the PROFILE, never the bank: nothing here reads input.ctx.bank_id.
#
# Operations, spelled exactly as the profile publishes them:
#   MOBILE-UPDATE-INITIATE  (COMMAND) allowed: the bank sends an OTP to the new number.
#   MOBILE-UPDATE-CONFIRM   (COMMAND) allowed: the OTP proves the new number and the bank commits the change.
#   MOBILE-UPDATE-STATUS    (QUERY)   allowed: where an update stands.
# Any other operation leaves `decision` undefined: no approved policy applies, so the PDE records REJECT
# RULE_UNDEFINED.
#
# Where the profile's other controls are enforced, and why they are not judged here:
#   - Step-up (catalogue rule R-ACC-STEPUP, "Min OTP", for a CUSTOMER actor): the catalogue names the SWITCH as its
#     enforcement point, reading auth strength from the token's acr claim. No auth strength reaches the PDE (the
#     policy request carries no such fact), so a rule here could only refuse every request or pass every request.
#   - OTP to the new number, single use, attempt lockout, one pending update per customer, same-as-registered
#     number: the bank's two-step challenge (the profile's state model), answered with its own statuses.
#   - No daily or velocity limit: profile 1.0 publishes none. When a version publishes one, a new ruleset version
#     adds it.
#
# Rules carry no data. Input contract: v1. Facts: only optional channel and action; the bank adapter never sends
# the OTP, the new number or the account (SENSITIVE_PERSONAL).
package cip.pde.bridge_account_details_update.v1

decision := {
	"allow": true,
	"reason": "MOBILE_UPDATE_INITIATE_PERMITTED",
	"details": {},
	"obligations": {},
} if input.ctx.operation == "MOBILE-UPDATE-INITIATE"

decision := {
	"allow": true,
	"reason": "MOBILE_UPDATE_CONFIRM_PERMITTED",
	"details": {},
	"obligations": {},
} if input.ctx.operation == "MOBILE-UPDATE-CONFIRM"

decision := {
	"allow": true,
	"reason": "MOBILE_UPDATE_STATUS_PERMITTED",
	"details": {},
	"obligations": {},
} if input.ctx.operation == "MOBILE-UPDATE-STATUS"
