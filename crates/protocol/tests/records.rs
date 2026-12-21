#![forbid(unsafe_code)]
use sovereign_protocol::*;

#[test]
fn versions_unknown_fields_and_duplicate_keys_fail_closed() {
    let valid = br#"{"version":1,"principal":"alpha","cid":3,"message":"hello"}"#;
    assert_eq!(decode_request(valid).unwrap().message, "hello");
    for bad in [
        br#"{"principal":"alpha","cid":3,"message":"hello"}"#.as_slice(),
        br#"{"version":2,"principal":"alpha","cid":3,"message":"hello"}"#,
        br#"{"version":true,"principal":"alpha","cid":3,"message":"hello"}"#,
        br#"{"version":1,"version":1,"principal":"alpha","cid":3,"message":"hello"}"#,
        br#"{"version":1,"principal":"alpha","cid":3,"message":"hello","route":"/other"}"#,
    ] {
        assert!(decode_request(bad).is_err());
    }
}

#[test]
fn request_bounds_count_utf8_and_encoded_bytes() {
    let mut request = Request {
        version: VERSION,
        principal: "alpha".into(),
        cid: 3,
        message: "λ".repeat(256),
    };
    assert!(encode_request(&request).is_ok());
    request.message.push('x');
    assert!(encode_request(&request).is_err());
    request.message = "\0".repeat(200);
    assert!(encode_request(&request).is_err());
    request.message = "ok".into();
    request.principal = "x".repeat(65);
    assert!(encode_request(&request).is_err());
    request.principal = "alpha".into();
    request.cid = 2;
    assert!(encode_request(&request).is_err());
}

#[test]
fn replies_require_exact_version_schema_and_host_generation_shape() {
    let mut reply = Reply {
        version: VERSION,
        instance: "alpha".into(),
        generation: "a".repeat(32),
        message: "hello".into(),
    };
    let bytes = encode_reply(&reply).unwrap();
    assert_eq!(decode_reply(&bytes).unwrap(), reply);
    reply.version = 2;
    assert!(decode_reply(&serde_json::to_vec(&reply).unwrap()).is_err());
    reply.version = VERSION;
    reply.generation = "G".repeat(32);
    assert!(encode_reply(&reply).is_err());
    assert_eq!(
        decode_reply(b"DENIED").unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert!(decode_reply(b"{}").is_err());
    assert!(decode_reply(&vec![b'x'; 1025]).is_err());
}
