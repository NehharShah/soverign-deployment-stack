# Evaluation corpus policy for issue #21, equivalent in decisions to
# policy.cedar: the same two capabilities with the same payload limits.
package sovereign

import rego.v1

default allow := false

# Capability: payment.create on payments/account-a/intents with max_request_bytes 64.
# The context shape is enforced explicitly (closed world): Rego's default is to
# IGNORE unknown context attributes, so the exact key set must be checked here
# — Cedar enforces the same closed shape structurally via its schema.
allow if {
	some capability in data.capabilities
	capability.principal == input.principal
	capability.action == input.action
	capability.resource.namespace == input.resource.namespace
	capability.resource.owner == input.resource.owner
	capability.resource.name == input.resource.name
	exact_context_shape
	input.context.request_bytes <= capability.max_request_bytes
}

# Capability: payment.read on the same resource with max_request_bytes 4096.
allow if {
	some capability in data.capabilities
	capability.principal == input.principal
	capability.action == input.action
	capability.resource.namespace == input.resource.namespace
	capability.resource.owner == input.resource.owner
	capability.resource.name == input.resource.name
	exact_context_shape
	input.context.request_bytes <= capability.max_request_bytes
}

# The request context must be exactly one attribute of the declared type.
# This is the closed-shape rule Cedar enforces structurally via its schema;
# Rego would otherwise silently ignore unknown attributes (INV-005).
exact_context_shape if {
	is_object(input.context)
	count({k | some k, _ in input.context}) == 1
	is_number(input.context.request_bytes)
}
