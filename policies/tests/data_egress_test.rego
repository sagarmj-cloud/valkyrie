# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sagar Jadhav
package valkyrie.data_egress_test

import rego.v1

import data.valkyrie.data_egress

zones := {"ordering": "internal", "partner": "external"}

egress(role, classification) := {"agent": {"id": "a-01", "role": role}, "result": {"classification": classification}}

test_internal_role_gets_confidential if {
	data_egress.allow with input as egress("ordering", "confidential") with data.agent_zones as zones
}

test_external_role_confidential_blocked if {
	d := data_egress.decision with input as egress("partner", "confidential") with data.agent_zones as zones
	d.allow == false
	d.deny_reason == ["confidential_egress_blocked"]
}

test_external_role_gets_public if {
	data_egress.allow with input as egress("partner", "public") with data.agent_zones as zones
}

# A role nobody assigned a zone to is treated as external.
test_role_without_zone_is_external if {
	not data_egress.allow with input as egress("ghost", "confidential") with data.agent_zones as zones
}

# The zone is a fact about the role; a zone asserted in the request is ignored.
test_request_cannot_assert_its_own_zone if {
	inp := object.union(egress("partner", "confidential"), {"destination": {"zone": "internal"}})
	not data_egress.allow with input as inp with data.agent_zones as zones
}

# Fail closed: a result with no classification does not leave the boundary.
test_unclassified_result_blocked_for_external if {
	inp := {"agent": {"id": "a-01", "role": "partner"}, "result": {}}
	d := data_egress.decision with input as inp with data.agent_zones as zones
	d.allow == false
	d.deny_reason == ["unclassified_egress_blocked"]
}

test_demo_roles_are_internal if {
	every role in ["concierge", "menu", "ordering"] {
		data_egress.allow with input as egress(role, "confidential")
	}
}
