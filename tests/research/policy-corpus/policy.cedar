// Evaluation corpus policy for issue #21. It encodes the authority model in
// cases.json: one workload with two exact capabilities and payload constraints.
// Cedar has no default-allow and no network or file built-ins of any kind.

@id("create-payment")
permit (
    principal == Workload::"payments",
    action == Action::"payment.create",
    resource == Resource::"intents"
)
when { context.request_bytes <= 64 };

@id("read-payment")
permit (
    principal == Workload::"payments",
    action == Action::"payment.read",
    resource == Resource::"intents"
)
when { context.request_bytes <= 4096 };

// No permit means deny: everything else in the corpus is denied by the absence
// of a matching policy, not by an explicit catch-all.
