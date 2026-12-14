//! Experimental X.509 Subject Alternative Name extraction for the AEGIS
//! workload-identity boundary.
//!
//! This module parses certificate DER and accepts exactly one DNS SAN. It
//! does NOT validate certificate chains, validity, EKU, revocation, trust
//! anchors, or prove that the certificate came from an authenticated TLS
//! peer. Production callers must obtain the DER from the peer certificate
//! exposed by a successfully completed, correctly configured rustls mTLS
//! connection before using this parser.

use x509_parser::prelude::{GeneralName, ParsedExtension, parse_x509_certificate};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum CertificateIdentityReject {
    InvalidDer,
    MissingSubjectAltName,
    MultipleSubjectAltNameExtensions,
    NonDnsSubjectAltName,
    MissingDnsName,
    MultipleDnsNames,
    InvalidDnsName,
}

/// Extracts one canonical DNS identity from the certificate's actual DER SAN
/// extension. URI, IP, email, and other SAN forms are rejected rather than
/// converted or silently ignored.
pub(super) fn extract_single_dns_san(
    certificate_der: &[u8],
) -> Result<String, CertificateIdentityReject> {
    let (remaining, certificate) =
        parse_x509_certificate(certificate_der).map_err(|_| CertificateIdentityReject::InvalidDer)?;
    if !remaining.is_empty() {
        return Err(CertificateIdentityReject::InvalidDer);
    }

    let san_extensions: Vec<_> = certificate
        .extensions()
        .iter()
        .filter(|extension| extension.oid.to_id_string() == "2.5.29.17")
        .collect();

    if san_extensions.is_empty() {
        return Err(CertificateIdentityReject::MissingSubjectAltName);
    }
    if san_extensions.len() != 1 {
        return Err(CertificateIdentityReject::MultipleSubjectAltNameExtensions);
    }

    let san = match san_extensions[0].parsed_extension() {
        ParsedExtension::SubjectAlternativeName(san) => san,
        _ => return Err(CertificateIdentityReject::InvalidDer),
    };

    let mut dns_names = Vec::new();
    for name in &san.general_names {
        match name {
            GeneralName::DNSName(dns_name) => dns_names.push((*dns_name).to_owned()),
            _ => return Err(CertificateIdentityReject::NonDnsSubjectAltName),
        }
    }

    if dns_names.is_empty() {
        return Err(CertificateIdentityReject::MissingDnsName);
    }
    if dns_names.len() != 1 {
        return Err(CertificateIdentityReject::MultipleDnsNames);
    }

    let dns_name = dns_names.pop().expect("one DNS SAN was checked");
    let labels: Vec<&str> = dns_name.split('.').collect();
    if dns_name.is_empty()
        || dns_name.len() > 253
        || dns_name != dns_name.to_ascii_lowercase()
        || labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(CertificateIdentityReject::InvalidDnsName);
    }

    Ok(dns_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_security::{IdentityReject, WorkloadBinding, map_workload_identity, Principal};
    use std::collections::HashMap;

    fn certificate_with_dns_names(names: Vec<String>) -> Vec<u8> {
        let certified = rcgen::generate_simple_self_signed(names)
            .expect("generate test certificate");
        certified.cert.der().to_vec()
    }

    fn registry() -> HashMap<String, WorkloadBinding> {
        HashMap::from([(
            "payments.prod.workloads.example".to_owned(),
            WorkloadBinding {
                principal: Principal {
                    tenant: "tenant-a".to_owned(),
                    subject: "payments-service".to_owned(),
                },
                environment: "prod".to_owned(),
            },
        )])
    }

    #[test]
    fn parses_real_der_san_and_maps_exact_registered_workload() {
        let der = certificate_with_dns_names(vec![
            "payments.prod.workloads.example".to_owned(),
        ]);
        let dns_name = extract_single_dns_san(&der).expect("extract certificate DNS SAN");
        assert_eq!(dns_name, "payments.prod.workloads.example");

        let principal = map_workload_identity(&[dns_name], "prod", &registry())
            .expect("map exact registered workload");
        assert_eq!(
            principal,
            Principal {
                tenant: "tenant-a".to_owned(),
                subject: "payments-service".to_owned(),
            }
        );
    }

    #[test]
    fn rejects_certificate_with_no_san() {
        let der = certificate_with_dns_names(Vec::new());
        assert_eq!(
            extract_single_dns_san(&der),
            Err(CertificateIdentityReject::MissingSubjectAltName)
        );
    }

    #[test]
    fn rejects_certificate_with_multiple_dns_sans() {
        let der = certificate_with_dns_names(vec![
            "payments.prod.workloads.example".to_owned(),
            "payments.staging.workloads.example".to_owned(),
        ]);
        assert_eq!(
            extract_single_dns_san(&der),
            Err(CertificateIdentityReject::MultipleDnsNames)
        );
    }

    #[test]
    fn rejects_malformed_der() {
        assert_eq!(
            extract_single_dns_san(&[0x30, 0x01, 0x00]),
            Err(CertificateIdentityReject::InvalidDer)
        );
    }

    #[test]
    fn rejects_dns_san_that_is_not_in_the_workload_registry() {
        let der = certificate_with_dns_names(vec![
            "unknown.prod.workloads.example".to_owned(),
        ]);
        let dns_name = extract_single_dns_san(&der).expect("parse syntactically valid DNS SAN");
        assert_eq!(
            map_workload_identity(&[dns_name], "prod", &registry()),
            Err(IdentityReject::UnknownWorkload)
        );
    }
}
