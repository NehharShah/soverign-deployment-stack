// Deliberately schema-violating policy for the Cedar validator: request_bytes
// is declared Long in schema.json, so equality with a string literal must be
// rejected by strict validation (analysis evidence).
@id("bad-type")
permit (
    principal == Workload::"payments",
    action == Action::"payment.create",
    resource == Resource::"intents"
)
when { context.request_bytes == "64" };
