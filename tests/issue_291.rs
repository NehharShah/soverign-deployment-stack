#![forbid(unsafe_code)]
//! Acceptance tests for issue #291 / work item 291, first tranche: the
//! REAL OIDC ID-token signature verification layer
//! (`sovereign::oidc_verify`) - actual RSA PKCS#1 v1.5/SHA-256
//! signatures over a bounded strict JWKS, `kid`-addressed keys,
//! explicit rotation, expiry, issuer/audience checks at the token
//! layer, and the verified-claims integration into the existing
//! `oidc::Authenticator` policy gate (issuer/audience/nonce/role,
//! replay denied).
//!
//! These are NOT mocked-transport tests: every verdict below is
//! produced by real RSA operations. The two keypairs are DISPOSABLE
//! TEST-ONLY fixtures generated for this work item (2048-bit, never
//! deployed, no external service, no provider named).

use base64::Engine as _;
use base64::engine::general_purpose;
use rsa::PrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::sha2::Sha256;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use sovereign::oidc::{Authenticator, IdpPolicy, OidcError, RoleMap};
use sovereign::oidc_verify::{JwksTrust, OidcVerifyError, verify_id_token};

const ISSUER: &str = "https://idp.lan.example";
const AUDIENCE: &str = "sovereign-operations";
const ARTIFACTISH: &str = "sha256:eeddf1ceff6e6d41bba27de88f777ea49f37b2585cf67d95e5fd80f8b0888d94";
const ROLE: &str = "operator";
const SUBJECT: &str = "operator-lan";
const NONCE: &str = "nonce-291";
const NOW: u64 = 1_000;

// Disposable test-only keypair A (2048-bit RSA; generated for item 291).
const KEY_A: &str = include_str!("issue_291_keys/test-key-a.pem");
// Disposable test-only keypair B (the "other" / rotation / forgery key).
const KEY_B: &str = include_str!("issue_291_keys/test-key-b.pem");

fn token(slot: usize) -> sovereign::grant::OperationToken {
    // Per-process salt, memoized per slot (no hard-coded replay token
    // reaches the token surface; a label always re-presents the SAME
    // committed nonce within one process).
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    thread_local! {
        static TOKENS: RefCell<HashMap<usize, sovereign::grant::OperationToken>> =
            RefCell::new(HashMap::new());
    }
    TOKENS.with(|tokens| {
        let mut tokens = tokens.borrow_mut();
        if let Some(existing) = tokens.get(&slot) {
            return existing.clone();
        }
        let salt = RandomState::new().build_hasher().finish();
        let generated = sovereign::grant::OperationToken::new(format!("issue-291-{salt:x}-{slot}"))
            .expect("token");
        tokens.insert(slot, generated.clone());
        generated
    })
}

fn b64url(data: &[u8]) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn signing_key(pem: &str) -> SigningKey<Sha256> {
    let private = PrivateKey::from_pkcs8_pem(pem).expect("test key parses");
    SigningKey::<Sha256>::new(private)
}

fn b64url_int(bytes: &[u8]) -> String {
    // A conformant JWK integer encoder strips leading zero bytes.
    let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(0);
    b64url(&bytes[first..])
}

fn jwk_for(pem: &str, kid: &str) -> serde_json::Value {
    let private = PrivateKey::from_pkcs8_pem(pem).expect("test key");
    let public = private.to_public_key();
    let n = public.n().to_be_bytes();
    let e = public.e().to_be_bytes();
    serde_json::json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": b64url_int(&n),
        "e": b64url_int(&e),
    })
}

fn jwks_from(pems: &[(&str, &str)]) -> JwksTrust {
    let keys: Vec<serde_json::Value> = pems.iter().map(|(pem, kid)| jwk_for(pem, kid)).collect();
    let document = serde_json::json!({ "keys": keys }).to_string();
    JwksTrust::from_jwks(&document).expect("trust base")
}

/// Sign a claims payload under the given test key, naming the kid.
fn sign_token(pem: &str, kid: &str, payload: &serde_json::Value) -> String {
    let header = serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
    let signing_input = format!(
        "{}.{}",
        b64url(header.to_string().as_bytes()),
        b64url(payload.to_string().as_bytes())
    );
    let signature = signing_key(pem).sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64url(&signature.to_vec()))
}

fn token_payload(issuer: &str, audience: &str, exp: u64) -> serde_json::Value {
    serde_json::json!({
        "iss": issuer, "aud": audience, "sub": SUBJECT,
        "nonce": NONCE, "role": ROLE, "exp": exp,
    })
}

fn good_token(pem: &str, kid: &str) -> String {
    sign_token(pem, kid, &token_payload(ISSUER, AUDIENCE, NOW + 600))
}

fn policy() -> IdpPolicy {
    IdpPolicy::new(
        ISSUER,
        AUDIENCE,
        RoleMap::new(vec![(
            ROLE.to_owned(),
            vec!["deploy-digest".to_owned(), "status".to_owned()],
        )])
        .expect("role map"),
    )
    .expect("policy")
}

// ---------------------------------------------------------------------------
// The composed path: REAL signature verification feeds the policy gate.
// ---------------------------------------------------------------------------

#[test]
fn a_real_signature_verifies_and_the_claims_reach_the_policy_gate() {
    let trust = jwks_from(&[(KEY_A, "kid-A")]);
    let token = good_token(KEY_A, "kid-A");
    let verified = verify_id_token(&trust, &token, ISSUER, AUDIENCE, NOW, 0)
        .expect("the signed token verifies");
    assert_eq!(verified.key_id(), "kid-A");
    assert_eq!(verified.claims().role(), ROLE);
    assert_eq!(verified.claims().nonce(), NONCE);
    // The verified claims authenticate through the EXISTING gate.
    let mut gate = Authenticator::with_policy(policy());
    let session = gate
        .authenticate(verified.claims().clone(), NONCE, NOW)
        .expect("session");
    assert_eq!(session.role(), ROLE);
    // The replay of the SAME nonce - a captured token re-presented;
    // the signature is intact - is DENIED by the gate.
    assert_eq!(
        gate.authenticate(verified.claims().clone(), NONCE, NOW + 1),
        Err(OidcError::ReplayDenied)
    );
    // A replay of the TOKEN is equally denied when re-verified and
    // re-presented (verification does not bypass the nonce ledger).
    let reverified = verify_id_token(&trust, &token, ISSUER, AUDIENCE, NOW + 2, 0)
        .expect("the token still verifies cryptographically");
    assert_eq!(
        gate.authenticate(reverified.claims().clone(), NONCE, NOW + 2),
        Err(OidcError::ReplayDenied)
    );
}

// ---------------------------------------------------------------------------
// Fail-closed classes at the token layer.
// ---------------------------------------------------------------------------

#[test]
fn bad_signature_expired_wrong_issuer_audience_missing_claim_and_unknown_kid_deny() {
    let trust = jwks_from(&[(KEY_A, "kid-A")]);

    // A DIFFERENT key's signature under kid-A (key substitution).
    let forged = sign_token(KEY_B, "kid-A", &token_payload(ISSUER, AUDIENCE, NOW + 600));
    assert_eq!(
        verify_id_token(&trust, &forged, ISSUER, AUDIENCE, NOW, 0),
        Err(OidcVerifyError::BadSignatureDenied)
    );

    // A flipped character in an honest signature.
    let token = good_token(KEY_A, "kid-A");
    let mut flipped = token.clone();
    let last = flipped.pop().expect("signature char");
    flipped.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(
        verify_id_token(&trust, &flipped, ISSUER, AUDIENCE, NOW, 0).err(),
        Some(OidcVerifyError::BadSignatureDenied)
    );

    // A key the approved trust base does not carry.
    let stranger = good_token(KEY_B, "kid-none");
    assert_eq!(
        verify_id_token(&trust, &stranger, ISSUER, AUDIENCE, NOW, 0),
        Err(OidcVerifyError::UnknownKeyIdDenied)
    );

    // Expiry at the token layer.
    let expired = sign_token(KEY_A, "kid-A", &token_payload(ISSUER, AUDIENCE, NOW));
    assert_eq!(
        verify_id_token(&trust, &expired, ISSUER, AUDIENCE, NOW + 1, 0),
        Err(OidcVerifyError::TokenExpiredDenied)
    );

    // Wrong issuer / audience at the TOKEN layer.
    let wrong_issuer = sign_token(
        KEY_A,
        "kid-A",
        &token_payload("https://phish.example", AUDIENCE, NOW + 600),
    );
    assert_eq!(
        verify_id_token(&trust, &wrong_issuer, ISSUER, AUDIENCE, NOW, 0),
        Err(OidcVerifyError::WrongIssuerDenied)
    );
    let wrong_audience = sign_token(
        KEY_A,
        "kid-A",
        &token_payload(ISSUER, "other-app", NOW + 600),
    );
    assert_eq!(
        verify_id_token(&trust, &wrong_audience, ISSUER, AUDIENCE, NOW, 0),
        Err(OidcVerifyError::WrongAudienceDenied)
    );

    // A missing required claim refuses.
    let sparse = sign_token(
        KEY_A,
        "kid-A",
        &serde_json::json!({
            "iss": ISSUER, "aud": AUDIENCE,
            "nonce": NONCE, "role": ROLE, "exp": NOW + 600,
        }),
    );
    assert_eq!(
        verify_id_token(&trust, &sparse, ISSUER, AUDIENCE, NOW, 0),
        Err(OidcVerifyError::MissingClaimDenied)
    );

    // A `none`-algorithm header refuses structurally (no downgrade).
    let header = b64url(br#"{"alg":"none","typ":"JWT","kid":"kid-A"}"#);
    let payload = token_payload(ISSUER, AUDIENCE, NOW + 600).to_string();
    let none_token = format!("{header}.{}.", b64url(payload.as_bytes()));
    assert_eq!(
        verify_id_token(&trust, &none_token, ISSUER, AUDIENCE, NOW, 0),
        Err(OidcVerifyError::AlgorithmRefused)
    );

    // A not-quite-JWS surface refuses as malformed.
    assert_eq!(
        verify_id_token(&trust, "not-a-jws", ISSUER, AUDIENCE, NOW, 0),
        Err(OidcVerifyError::MalformedToken)
    );
}

#[test]
fn rotation_replaces_the_trust_base_and_old_keys_deny_after() {
    let before = jwks_from(&[(KEY_A, "kid-A")]);
    let old_token = good_token(KEY_A, "kid-A");
    let old_digest = before.trust_digest();
    assert_eq!(
        verify_id_token(&before, &old_token, ISSUER, AUDIENCE, NOW, 0)
            .expect("verifies before rotation")
            .trust_digest(),
        old_digest
    );

    // Rotation: the operator replaces the JWKS set (kid-A retired).
    let after = jwks_from(&[(KEY_B, "kid-B")]);
    assert_ne!(after.trust_digest(), old_digest);

    // The OLD token (still a perfect signature) no longer verifies.
    assert_eq!(
        verify_id_token(&after, &old_token, ISSUER, AUDIENCE, NOW, 0),
        Err(OidcVerifyError::UnknownKeyIdDenied)
    );

    // The rotated key's token verifies and carries the NEW trust
    // digest - the rotation is auditable through the digest change.
    let new_token = good_token(KEY_B, "kid-B");
    let verified = verify_id_token(&after, &new_token, ISSUER, AUDIENCE, NOW, 0)
        .expect("the rotated key verifies");
    assert_eq!(verified.key_id(), "kid-B");
    assert_eq!(verified.trust_digest(), after.trust_digest());
}

#[test]
fn policy_gate_boundaries_still_hold_after_verification() {
    let trust = jwks_from(&[(KEY_A, "kid-A")]);
    let token = good_token(KEY_A, "kid-A");
    let verified = verify_id_token(&trust, &token, ISSUER, AUDIENCE, NOW, 0)
        .expect("the operator token verifies");
    let mut gate = Authenticator::with_policy(policy());
    gate.authenticate(verified.claims().clone(), NONCE, NOW)
        .expect("the operator session");

    // An approval-authority role can never enter the operational map:
    // policy-approval authority stays with the separate approval path
    // (INV-006/011/013), no matter what the IdP claims.
    assert!(
        RoleMap::new(vec![(
            "approvals-admin".to_owned(),
            vec!["status".to_owned()],
        )])
        .is_err()
    );
}

#[test]
fn the_identity_config_digest_moves_with_every_identity_configuration_change() {
    let trust_policy = policy();
    let trust_before = jwks_from(&[(KEY_A, "kid-A")]);
    let composed_before =
        sovereign::oidc_verify::identity_config_digest(&trust_policy, &trust_before);

    // An issuer change, an audience change, a role/scope change and a
    // JWKS change EACH move the composed fingerprint (they move the
    // policy digest or the trust digest they bind).
    let other_issuer = IdpPolicy::new(
        "https://other.acme.example",
        AUDIENCE,
        RoleMap::new(vec![(
            ROLE.to_owned(),
            vec!["deploy-digest".to_owned(), "status".to_owned()],
        )])
        .expect("role map"),
    )
    .expect("policy");
    assert_ne!(
        composed_before,
        sovereign::oidc_verify::identity_config_digest(&other_issuer, &trust_before)
    );

    let other_audience = IdpPolicy::new(
        ISSUER,
        "another-app",
        RoleMap::new(vec![(
            ROLE.to_owned(),
            vec!["deploy-digest".to_owned(), "status".to_owned()],
        )])
        .expect("role map"),
    )
    .expect("policy");
    assert_ne!(
        composed_before,
        sovereign::oidc_verify::identity_config_digest(&other_audience, &trust_before)
    );

    let role_change = IdpPolicy::new(
        ISSUER,
        AUDIENCE,
        RoleMap::new(vec![(ROLE.to_owned(), vec!["status".to_owned()])]).expect("role map"),
    )
    .expect("policy");
    assert_ne!(
        composed_before,
        sovereign::oidc_verify::identity_config_digest(&role_change, &trust_before)
    );

    let rotated = jwks_from(&[(KEY_B, "kid-B")]);
    assert_ne!(
        composed_before,
        sovereign::oidc_verify::identity_config_digest(&trust_policy, &rotated)
    );
    // The same configuration is deterministic.
    assert_eq!(
        composed_before,
        sovereign::oidc_verify::identity_config_digest(&trust_policy, &trust_before)
    );
}

#[test]
fn a_submission_bound_to_a_changed_identity_configuration_denies_with_its_own_class_and_cleans_up()
{
    use sovereign::deploy::{DeployError, DeploySubmission, NodeDeployGate};
    use sovereign::grant::{GrantRequest, GrantRequestInput};

    const NODE_291: &str = "node-291";
    // The fingerprint computed over the EXISTING policy + trust: the
    // approval binds the real configuration, not a flat constant.
    let approved_identity = {
        let trust = jwks_from(&[(KEY_A, "kid-A")]);
        sovereign::oidc_verify::identity_config_digest(&policy(), &trust)
    };
    // The SAME configuration METABOLIZED by an IdP/JWKS change.
    let changed_identity = {
        let rotated = jwks_from(&[(KEY_B, "kid-B")]);
        sovereign::oidc_verify::identity_config_digest(&policy(), &rotated)
    };

    let request = GrantRequest::new(GrantRequestInput {
        principal: SUBJECT,
        identity_digest: &approved_identity,
        artifact_digest: ARTIFACTISH,
        policy_digest: "policy-291",
        schema_digest: "schema-291",
        adapter: "adapter-1.2.3",
        provider_account: "provider://account-291",
        credential_reference: "vault://secrets/291",
        node: NODE_291,
        replica_ceiling: 2,
        budget_total: 2,
    })
    .expect("request");
    let mut gate = NodeDeployGate::new(NODE_291).expect("gate");
    let grant = gate.approve(request);
    let grant_id = grant.grant_id();

    let submission = |identity: &str, slot: usize| -> DeploySubmission {
        let token_value = token(slot);
        DeploySubmission::submit(
            grant_id,
            SUBJECT,
            identity,
            ARTIFACTISH,
            "policy-291",
            "schema-291",
            "adapter-1.2.3",
            "provider://account-291",
            "vault://secrets/291",
            NODE_291,
            1,
            token_value,
        )
        .expect("submission")
    };

    // A submission under the UNCHANGED configuration admits; its
    // evidence record carries the identity config (grant/evidence
    // digest binding, issue #291).
    let admitted = gate
        .admit(submission(&approved_identity, 21))
        .expect("admits");
    let rendered = admitted.record_lines().join("\n");
    assert!(rendered.contains(&format!("identity-config: {approved_identity}")));

    // A submission bound to the CHANGED configuration denies with its
    // OWN class (not a masquerading tuple mismatch), before accounting.
    assert_eq!(
        gate.admit(submission(&changed_identity, 22)).err(),
        Some(DeployError::IdentityTrustMismatch)
    );
    assert_eq!(
        gate.grant(grant_id).expect("grant").budget_reserved(),
        1,
        "the refused submission reserves nothing"
    );

    // Failed-launch cleanup: the REFUSED submission released its
    // replay-set entry - the retry with the SAME nonce reaches the
    // replica-ceiling wall (its one principal slot is held by the
    // live admission) instead of a replay refusal, so nothing of the
    // failure survived in the replay set.
    let retry_error = gate.admit(submission(&approved_identity, 22)).err();
    assert_eq!(
        retry_error,
        Some(DeployError::ReplicaCeilingExhausted),
        "the failed submission's nonce was released; the ceiling slot answers"
    );
    let _ = token(23); // slot hygiene: distinct nonces stay distinct.
}
