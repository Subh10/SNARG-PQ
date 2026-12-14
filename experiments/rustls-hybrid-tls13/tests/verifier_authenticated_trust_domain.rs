//! Tests for the reusable server-owned verifier-profile acceptor boundary.

#[cfg(test)]
mod tests {
    use aegis_pq_rustls_hybrid_tls13_harness::authenticated_workload_connection::{
        AuthenticatedWorkloadConnection, ConnectionReject, VerifierProfile, WorkloadTlsAcceptor,
    };
    use std::{
        net::{TcpListener, TcpStream},
        sync::Arc,
        thread,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, KeyPair, SanType,
    };
    use rustls::{
        ClientConfig, ClientConnection, RootCertStore,
        crypto::CryptoProvider,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };
    use sha2::{Digest, Sha256};

    fn hybrid_provider() -> Arc<CryptoProvider> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        Arc::new(provider)
    }

    struct ClientChain {
        root: CertificateDer<'static>,
        leaf: CertificateDer<'static>,
        intermediate: CertificateDer<'static>,
        leaf_key: PrivateKeyDer<'static>,
    }

    fn make_client_chain() -> ClientChain {
        let root_key = KeyPair::generate().expect("root key");
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).expect("root cert");

        let intermediate_key = KeyPair::generate().expect("intermediate key");
        let mut intermediate_params = CertificateParams::default();
        intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let intermediate = intermediate_params
            .signed_by(&intermediate_key, &root, &root_key)
            .expect("intermediate cert");

        let leaf_key = KeyPair::generate().expect("leaf key");
        let mut leaf_params = CertificateParams::default();
        leaf_params.subject_alt_names = vec![
            SanType::DnsName("worker.prod.workloads.example".try_into().expect("DNS SAN")),
        ];
        let leaf = leaf_params
            .signed_by(&leaf_key, &intermediate, &intermediate_key)
            .expect("leaf cert");

        ClientChain {
            root: root.der().clone(),
            leaf: leaf.der().clone(),
            intermediate: intermediate.der().clone(),
            leaf_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        }
    }

    fn server_identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("server identity");
        (
            identity.cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der())),
        )
    }

    fn run_handshake(
        acceptor: WorkloadTlsAcceptor,
        server_cert: CertificateDer<'static>,
        chain: ClientChain,
    ) -> Result<(VerifierProfile, usize), String> {
        // The acceptor uses its own independently configured single root.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || -> Result<(VerifierProfile, usize), String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut conn = acceptor.accept().map_err(|e| format!("{e:?}"))?;
            while conn.is_handshaking() {
                conn.complete_io(&mut stream).map_err(|e| e.to_string())?;
            }
            conn.validate_hybrid_mtls().map_err(|e| format!("{e:?}"))?;
            let len = conn.peer_chain_len().map_err(|e| format!("{e:?}"))?;
            Ok((conn.verifier_profile().clone(), len))
        });

        // Server cert is self-signed for this local harness.
        let mut server_roots = RootCertStore::empty();
        server_roots.add(server_cert.clone()).expect("server root");
        let provider = hybrid_provider();
        let client_config = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_root_certificates(server_roots)
                .with_client_auth_cert(
                    vec![chain.leaf, chain.intermediate],
                    chain.leaf_key,
                )
                .expect("client chain"),
        );
        let mut stream = TcpStream::connect(address).expect("connect");
        let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
        let mut client = ClientConnection::new(client_config, server_name).expect("client");
        let client_result = (|| -> Result<(), String> {
            while client.is_handshaking() {
                client.complete_io(&mut stream).map_err(|e| e.to_string())?;
            }
            Ok(())
        })();
        drop(client);
        drop(stream);
        let server_result = server.join().expect("server thread");
        match (client_result, server_result) {
            (Ok(()), Ok(value)) => Ok(value),
            (Err(error), _) => Err(error),
            (_, Err(error)) => Err(error),
        }
    }

    fn acceptor(root: CertificateDer<'static>, tenant: &str) -> (WorkloadTlsAcceptor, CertificateDer<'static>) {
        let (server_cert, server_key) = server_identity();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        let acceptor = WorkloadTlsAcceptor::new(
            "profile-prod-root-a".to_owned(),
            1,
            tenant.to_owned(),
            "prod".to_owned(),
            root,
            vec![server_cert.clone()],
            server_key,
            Arc::new(provider),
        )
        .expect("acceptor");
        (acceptor, server_cert)
    }

    #[test]
    fn binds_configured_root_when_client_omits_root_certificate() {
        let chain = make_client_chain();
        let expected_root: [u8; 32] = Sha256::digest(chain.root.as_ref()).into();
        let (acceptor, server_cert) = acceptor(chain.root.clone(), "tenant-a");
        let result = run_handshake(acceptor, server_cert, chain)
            .expect("root-omission chain must validate");
        assert_eq!(result.0.id(), "profile-prod-root-a");
        assert_eq!(result.0.version(), 1);
        assert_eq!(result.0.tenant_id(), "tenant-a");
        assert_eq!(result.0.environment(), "prod");
        assert_eq!(result.0.trust_anchor_sha256(), &expected_root);
        assert_eq!(result.1, 2, "client sends leaf + intermediate, not root");
    }

    #[test]
    fn rejects_chain_when_acceptor_uses_wrong_trust_root() {
        let chain = make_client_chain();
        let unrelated = make_client_chain();
        let (wrong_acceptor, server_cert) = acceptor(unrelated.root, "tenant-a");
        assert!(
            run_handshake(wrong_acceptor, server_cert, chain).is_err(),
            "untrusted chain must fail closed"
        );
    }
}
