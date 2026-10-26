#![forbid(unsafe_code)]
use sovereign_protocol::ingress::{AppReply, AppRequest};
#[test]
fn app_records_require_exact_version_schema_and_utf8_byte_bounds() {
    for body in ["".into(), "λ".repeat(64), "\0".repeat(128)] {
        let bytes = AppRequest { version: 1, body }.encode().unwrap();
        assert!(bytes.len() <= 1024);
        let request = AppRequest::decode(&bytes).unwrap();
        let reply = AppReply::decode(
            &AppReply {
                version: 1,
                body: request.body.clone(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(reply.body, request.body);
    }
    for bytes in [
        br#"{"version":2,"body":"x"}"#.as_slice(),
        br#"{"version":1,"version":1,"body":"x"}"#,
        br#"{"version":1,"body":"x","port":7000}"#,
        br#"{"body":"x"}"#,
        b"not json",
    ] {
        assert!(AppRequest::decode(bytes).is_err());
        assert!(AppReply::decode(bytes).is_err());
    }
    assert!(
        AppRequest {
            version: 1,
            body: "λ".repeat(65)
        }
        .encode()
        .is_err()
    );
    assert!(
        AppReply {
            version: 1,
            body: "x".repeat(129)
        }
        .encode()
        .is_err()
    );
}
