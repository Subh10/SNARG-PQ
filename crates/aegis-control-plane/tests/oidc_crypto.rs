use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use p256::{SecretKey as EcSecretKey, elliptic_curve::sec1::ToEncodedPoint};
use rand::rngs::OsRng;
use rsa::{RsaPrivateKey, pkcs8::EncodePrivateKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_control_plane::oidc::{OidcVerificationError, OidcVerifier};

const ISSUER: &str = "https://issuer.example";
const AUDIENCE: &str = "aegis-client";
const NONCE: &str = "one-time-auth-nonce";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs()
}

struct Fixture {
    algorithm: Algorithm,
    kid: &'static str,
    encoding_key: EncodingKey,
    jwks: String,
}

fn rsa_fixture() -> Fixture {
    let private = RsaPrivateKey::new(&mut OsRng, 2048).expect("generate RSA test key");
    let public = private.to_public_key();
    let pem = private
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .expect("encode RSA test key");
    let jwks = json!({"keys":[{
        "kty":"RSA", "kid":"rsa-ephemeral", "use":"sig", "alg":"RS256",
        "n":URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
        "e":URL_SAFE_NO_PAD.encode(public.e().to_bytes_be())
    }]});
    Fixture {
        algorithm: Algorithm::RS256,
        kid: "rsa-ephemeral",
        encoding_key: EncodingKey::from_rsa_pem(pem.as_bytes()).expect("RSA PEM"),
        jwks: jwks.to_string(),
    }
}

fn ec_fixture() -> Fixture {
    let private = EcSecretKey::random(&mut OsRng);
    let public = private.public_key().to_encoded_point(false);
    let pem = private
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .expect("encode EC test key");
    let jwks = json!({"keys":[{
        "kty":"EC", "kid":"ec-ephemeral", "use":"sig", "alg":"ES256",
        "crv":"P-256",
        "x":URL_SAFE_NO_PAD.encode(public.x().expect("x coordinate")),
        "y":URL_SAFE_NO_PAD.encode(public.y().expect("y coordinate"))
    }]});
    Fixture {
        algorithm: Algorithm::ES256,
        kid: "ec-ephemeral",
        encoding_key: EncodingKey::from_ec_pem(pem.as_bytes()).expect("EC PEM"),
        jwks: jwks.to_string(),
    }
}

fn claims() -> Value {
    json!({
        "iss": ISSUER,
        "sub": "principal-123",
        "aud": AUDIENCE,
        "exp": now() + 300,
        "iat": now(),
        "nonce": NONCE
    })
}

fn signed(fixture: &Fixture, claims: &Value) -> String {
    let mut header = Header::new(fixture.algorithm);
    header.kid = Some(fixture.kid.to_owned());
    encode(&header, claims, &fixture.encoding_key).expect("sign test ID token")
}

fn verifier(fixture: &Fixture) -> OidcVerifier {
    OidcVerifier::new(ISSUER, AUDIENCE, &fixture.jwks).expect("valid test verifier")
}

#[test]
fn accepts_valid_rs256_id_token() {
    let fixture = rsa_fixture();
    assert!(
        verifier(&fixture)
            .verify_id_token(&signed(&fixture, &claims()), NONCE)
            .is_ok()
    );
}

#[test]
fn accepts_valid_es256_id_token() {
    let fixture = ec_fixture();
    assert!(
        verifier(&fixture)
            .verify_id_token(&signed(&fixture, &claims()), NONCE)
            .is_ok()
    );
}

#[test]
fn rejects_signature_tampering() {
    let fixture = rsa_fixture();
    let mut token = signed(&fixture, &claims());
    token.push('x');
    assert!(matches!(
        verifier(&fixture).verify_id_token(&token, NONCE),
        Err(OidcVerificationError::InvalidToken)
    ));
}

#[test]
fn rejects_wrong_nonce_after_valid_signature() {
    let fixture = rsa_fixture();
    let token = signed(&fixture, &claims());
    assert!(matches!(
        verifier(&fixture).verify_id_token(&token, "different-nonce"),
        Err(OidcVerificationError::InvalidClaims)
    ));
}

#[test]
fn rejects_wrong_issuer_audience_and_expired_tokens() {
    let fixture = rsa_fixture();
    let verify = verifier(&fixture);

    let mut wrong_issuer = claims();
    wrong_issuer["iss"] = json!("https://attacker.example");
    assert!(
        verify
            .verify_id_token(&signed(&fixture, &wrong_issuer), NONCE)
            .is_err()
    );

    let mut wrong_audience = claims();
    wrong_audience["aud"] = json!("another-client");
    assert!(
        verify
            .verify_id_token(&signed(&fixture, &wrong_audience), NONCE)
            .is_err()
    );

    let mut expired = claims();
    expired["exp"] = json!(now().saturating_sub(600));
    assert!(
        verify
            .verify_id_token(&signed(&fixture, &expired), NONCE)
            .is_err()
    );
}

#[test]
fn rejects_multiple_audiences_without_matching_authorized_party() {
    let fixture = rsa_fixture();
    let mut multi_audience = claims();
    multi_audience["aud"] = json!([AUDIENCE, "another-client"]);
    assert!(
        verifier(&fixture)
            .verify_id_token(&signed(&fixture, &multi_audience), NONCE)
            .is_err()
    );
}

#[test]
fn rejects_empty_subject_and_unknown_key_id() {
    let fixture = rsa_fixture();
    let mut empty_subject = claims();
    empty_subject["sub"] = json!(" ");
    assert!(
        verifier(&fixture)
            .verify_id_token(&signed(&fixture, &empty_subject), NONCE)
            .is_err()
    );

    let mut header = Header::new(fixture.algorithm);
    header.kid = Some("not-in-jwks".to_owned());
    let token = encode(&header, &claims(), &fixture.encoding_key).expect("sign token");
    assert!(matches!(
        verifier(&fixture).verify_id_token(&token, NONCE),
        Err(OidcVerificationError::UnknownSigningKey)
    ));
}
