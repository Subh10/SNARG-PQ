//! Claim validation contracts. These functions run only AFTER a separate,
//! audited verifier has checked the JWT signature/JWKS or X.509 SVID chain.
//! They do not parse tokens, fetch keys, verify signatures, or authenticate peers.

use std::collections::BTreeSet;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FederationError {
    InvalidPolicy,
    IssuerMismatch,
    AudienceMismatch,
    AuthorizedPartyMismatch,
    MissingSubject,
    TokenExpired,
    TokenNotYetValid,
    IssuedInFuture,
    TokenTooOld,
    NonceMismatch,
    InvalidSpiffeId,
    TrustDomainMismatch,
    WorkloadNotAllowed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcTrustPolicy {
    pub issuer: String,
    pub audience: String,
    pub allowed_clock_skew_seconds: i64,
    pub maximum_token_age_seconds: i64,
    pub require_nonce: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcClaims {
    pub issuer: String,
    pub subject: String,
    pub audiences: Vec<String>,
    pub authorized_party: Option<String>,
    pub issued_at: i64,
    pub not_before: Option<i64>,
    pub expires_at: i64,
    pub nonce: Option<String>,
    /// SNARG-PQ identity claims are read only from the same signature-verified JWT.
    pub tenant_id: Option<String>,
    pub actor_type: Option<String>,
    pub membership_version: Option<String>,
}

/// Validate decoded claims only after signature verification with an explicit
/// algorithm allowlist and keys bound to the configured issuer.
pub fn validate_oidc_claims_after_signature_verification(
    claims: &OidcClaims,
    policy: &OidcTrustPolicy,
    expected_nonce: Option<&str>,
    now_unix: i64,
) -> Result<(), FederationError> {
    if policy.issuer.trim().is_empty()
        || policy.audience.trim().is_empty()
        || policy.allowed_clock_skew_seconds < 0
        || policy.maximum_token_age_seconds <= 0
        || (policy.require_nonce && expected_nonce.is_none())
    {
        return Err(FederationError::InvalidPolicy);
    }
    if claims.issuer != policy.issuer {
        return Err(FederationError::IssuerMismatch);
    }
    if claims.subject.trim().is_empty() {
        return Err(FederationError::MissingSubject);
    }
    if !claims.audiences.iter().any(|a| a == &policy.audience) {
        return Err(FederationError::AudienceMismatch);
    }
    if claims.audiences.len() > 1
        && claims.authorized_party.as_deref() != Some(policy.audience.as_str())
    {
        return Err(FederationError::AuthorizedPartyMismatch);
    }
    if claims
        .authorized_party
        .as_deref()
        .is_some_and(|a| a != policy.audience)
    {
        return Err(FederationError::AuthorizedPartyMismatch);
    }
    if claims.expires_at <= now_unix.saturating_sub(policy.allowed_clock_skew_seconds) {
        return Err(FederationError::TokenExpired);
    }
    if claims
        .not_before
        .is_some_and(|n| n > now_unix.saturating_add(policy.allowed_clock_skew_seconds))
    {
        return Err(FederationError::TokenNotYetValid);
    }
    if claims.issued_at > now_unix.saturating_add(policy.allowed_clock_skew_seconds) {
        return Err(FederationError::IssuedInFuture);
    }
    if now_unix.saturating_sub(claims.issued_at) > policy.maximum_token_age_seconds {
        return Err(FederationError::TokenTooOld);
    }
    if policy.require_nonce && claims.nonce.as_deref() != expected_nonce {
        return Err(FederationError::NonceMismatch);
    }
    if expected_nonce.is_some() && claims.nonce.as_deref() != expected_nonce {
        return Err(FederationError::NonceMismatch);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpiffeTrustPolicy {
    pub trust_domain: String,
    pub allowed_ids: BTreeSet<String>,
}

/// Validate a URI SAN identity only after X.509 SVID chain and validity
/// verification against the configured SPIFFE trust bundle.
pub fn validate_spiffe_id_after_x509_verification(
    spiffe_id: &str,
    policy: &SpiffeTrustPolicy,
) -> Result<(), FederationError> {
    if policy.trust_domain.trim().is_empty() || policy.allowed_ids.is_empty() {
        return Err(FederationError::InvalidPolicy);
    }
    let prefix = format!("spiffe://{}/", policy.trust_domain);
    if !spiffe_id.starts_with(&prefix) {
        return Err(FederationError::TrustDomainMismatch);
    }
    if spiffe_id.len() <= prefix.len()
        || spiffe_id.contains('?')
        || spiffe_id.contains('#')
        || spiffe_id.contains('@')
        || spiffe_id.bytes().any(|b| b.is_ascii_whitespace())
        || spiffe_id.split('/').any(|p| p == "." || p == "..")
    {
        return Err(FederationError::InvalidSpiffeId);
    }
    if !policy.allowed_ids.contains(spiffe_id) {
        return Err(FederationError::WorkloadNotAllowed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oidc_policy() -> OidcTrustPolicy {
        OidcTrustPolicy {
            issuer: "https://id.example/".into(),
            audience: "snarg-pq-api".into(),
            allowed_clock_skew_seconds: 30,
            maximum_token_age_seconds: 300,
            require_nonce: true,
        }
    }

    fn claims() -> OidcClaims {
        OidcClaims {
            issuer: "https://id.example/".into(),
            subject: "subject-123".into(),
            audiences: vec!["snarg-pq-api".into()],
            authorized_party: None,
            issued_at: 970,
            not_before: Some(970),
            expires_at: 1100,
            nonce: Some("nonce-abc".into()),
            tenant_id: None,
            actor_type: None,
            membership_version: None,
        }
    }

    #[test]
    fn accepts_valid_oidc_claims() {
        assert_eq!(
            validate_oidc_claims_after_signature_verification(
                &claims(),
                &oidc_policy(),
                Some("nonce-abc"),
                1000
            ),
            Ok(())
        );
    }

    #[test]
    fn rejects_wrong_issuer() {
        let mut c = claims();
        c.issuer = "https://evil.example/".into();
        assert_eq!(
            validate_oidc_claims_after_signature_verification(
                &c,
                &oidc_policy(),
                Some("nonce-abc"),
                1000
            ),
            Err(FederationError::IssuerMismatch)
        );
    }

    #[test]
    fn rejects_wrong_audience() {
        let mut c = claims();
        c.audiences = vec!["other".into()];
        assert_eq!(
            validate_oidc_claims_after_signature_verification(
                &c,
                &oidc_policy(),
                Some("nonce-abc"),
                1000
            ),
            Err(FederationError::AudienceMismatch)
        );
    }

    #[test]
    fn requires_azp_for_multiple_audiences() {
        let mut c = claims();
        c.audiences.push("other".into());
        assert_eq!(
            validate_oidc_claims_after_signature_verification(
                &c,
                &oidc_policy(),
                Some("nonce-abc"),
                1000
            ),
            Err(FederationError::AuthorizedPartyMismatch)
        );
    }

    #[test]
    fn rejects_expired_token() {
        let mut c = claims();
        c.expires_at = 900;
        assert_eq!(
            validate_oidc_claims_after_signature_verification(
                &c,
                &oidc_policy(),
                Some("nonce-abc"),
                1000
            ),
            Err(FederationError::TokenExpired)
        );
    }

    #[test]
    fn rejects_future_nbf() {
        let mut c = claims();
        c.not_before = Some(1100);
        assert_eq!(
            validate_oidc_claims_after_signature_verification(
                &c,
                &oidc_policy(),
                Some("nonce-abc"),
                1000
            ),
            Err(FederationError::TokenNotYetValid)
        );
    }

    #[test]
    fn rejects_stale_token() {
        let mut c = claims();
        c.issued_at = 600;
        assert_eq!(
            validate_oidc_claims_after_signature_verification(
                &c,
                &oidc_policy(),
                Some("nonce-abc"),
                1000
            ),
            Err(FederationError::TokenTooOld)
        );
    }

    #[test]
    fn rejects_nonce_mismatch() {
        assert_eq!(
            validate_oidc_claims_after_signature_verification(
                &claims(),
                &oidc_policy(),
                Some("wrong"),
                1000
            ),
            Err(FederationError::NonceMismatch)
        );
    }

    fn spiffe_policy() -> SpiffeTrustPolicy {
        SpiffeTrustPolicy {
            trust_domain: "prod.example.org".into(),
            allowed_ids: ["spiffe://prod.example.org/ns/security/sa/collector".into()]
                .into_iter()
                .collect(),
        }
    }

    #[test]
    fn accepts_allowlisted_spiffe_id_after_chain_verification() {
        assert_eq!(
            validate_spiffe_id_after_x509_verification(
                "spiffe://prod.example.org/ns/security/sa/collector",
                &spiffe_policy()
            ),
            Ok(())
        );
    }

    #[test]
    fn rejects_wrong_spiffe_domain() {
        assert_eq!(
            validate_spiffe_id_after_x509_verification(
                "spiffe://evil.example/ns/security/sa/collector",
                &spiffe_policy()
            ),
            Err(FederationError::TrustDomainMismatch)
        );
    }

    #[test]
    fn rejects_unallowlisted_workload() {
        assert_eq!(
            validate_spiffe_id_after_x509_verification(
                "spiffe://prod.example.org/ns/default/sa/unknown",
                &spiffe_policy()
            ),
            Err(FederationError::WorkloadNotAllowed)
        );
    }

    #[test]
    fn rejects_spiffe_path_traversal() {
        assert_eq!(
            validate_spiffe_id_after_x509_verification(
                "spiffe://prod.example.org/ns/../admin",
                &spiffe_policy()
            ),
            Err(FederationError::InvalidSpiffeId)
        );
    }
}
