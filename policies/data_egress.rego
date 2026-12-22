# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sagar Jadhav
# data_egress.rego — enforced at PEP 4 (gateway, after execution, before the
# result is returned).
#
# Input shape (built by the gateway):
#   input.agent      { id, role }                 from the verified token
#   input.principal  { sub, tenant_id }
#   input.tool       { name }
#   input.result     { classification }           from the tool's manifest
#
# Data:
#   data.agent_zones[role]   "internal" | "external"
#
# The destination zone is a fact about the caller's role, never something the
# request asserts. A role with no zone is external.
package valkyrie.data_egress

import rego.v1

default allow := false

allow if count(deny_reason) == 0

zone := object.get(data.agent_zones, input.agent.role, "external")

# Confidential results never leave the trust boundary.
deny_reason contains "confidential_egress_blocked" if {
	zone == "external"
	input.result.classification == "confidential"
}

# Fail closed: a result nobody classified does not leave it either.
deny_reason contains "unclassified_egress_blocked" if {
	zone == "external"
	not input.result.classification
}

decision := {"allow": allow, "deny_reason": [r | some r in deny_reason], "policy_version": data.policy_version}
