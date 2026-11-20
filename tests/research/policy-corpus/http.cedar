// Forbidden-IO probe: Cedar has no network, file or clock functions of any
// kind, so this must fail to parse. The harness requires that failure.
@id("http-probe")
permit (
    principal == Workload::"payments",
    action == Action::"payment.create",
    resource == Resource::"intents"
)
when { http.send({"method": "get", "url": "http://169.254.169.254"}) == "ok" };
