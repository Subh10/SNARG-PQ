# HAProxy TCP pass-through reference gateway experiment

**Status:** Proposed lab candidate; not a production deployment selection.

This experiment places HAProxy in front of the existing Rustls TLS 1.3 test server. HAProxy operates in TCP mode and forwards the byte stream. The client and Rustls destination server must remain the only TLS endpoints.

## Why HAProxy first

HAProxy's documented `tcp` mode is Layer 4 bidirectional forwarding; its `http` mode performs Layer 7 request/response processing. The first AEGIS-PQ gateway experiment deliberately uses only TCP mode so that HAProxy does not terminate TLS.

Official reference: [HAProxy Configuration Manual — TCP and HTTP modes](https://www.haproxy.com/documentation/haproxy-configuration-manual/new/latest/).

## Minimal configuration template

Replace `aegis-rustls-server:8443` with the reachable address of the destination TLS server in the test environment.

```haproxy
global
    log stdout format raw local0

defaults
    log global
    mode tcp
    option tcplog
    timeout connect 5s
    timeout client  60s
    timeout server  60s

frontend aegis_tls_passthrough
    bind :443
    mode tcp
    default_backend aegis_tls_destination

backend aegis_tls_destination
    mode tcp
    server destination aegis-rustls-server:8443 check
```

This is intentionally a single-destination TCP forwarding profile. It contains no TLS certificate, no `ssl` option on the frontend bind, and no `ssl` option on the backend server line. Do not add TLS termination, HTTP mode, HTTP routing, TLS re-encryption, or a PROXY-protocol header unless a separately reviewed endpoint design explicitly requires it.

The TCP health check above only checks backend TCP reachability; it does not prove TLS correctness, hybrid key negotiation, or application health.

## Automated integration path

The dedicated workflow .github/workflows/rustls-hybrid-tls13-experiment.yml now starts the official haproxy:3.2-alpine image, resolves and records its immutable repository digest, and runs the Rustls handshake test through a host-network TCP-only frontend. The test binds the Rustls destination at 127.0.0.1:18443 and connects the client only to HAProxy at 127.0.0.1:19443. The client validates the destination certificate for localhost, and both Rustls endpoints assert X25519MLKEM768.

The digest is resolved at workflow execution time from the pulled version tag and used for the actual container run; retain the workflow log's digest for exact reproduction. This is a pinned-by-digest execution, not a preselected immutable digest committed to source control. A successful workflow run is still required before marking the integration gate passed.

## Required lab acceptance tests

1. Start the pinned Rustls client and destination server from the existing harness, with the destination listening on the configured backend port.
2. Start a pinned HAProxy container/binary with this configuration and expose the frontend port to the test client.
3. Connect the client only to HAProxy; validate the destination certificate and expected service identity.
4. Assert programmatically at the TLS endpoints that TLS 1.3 negotiated `X25519MLKEM768`; fail closed if it did not.
5. Confirm the TLS handshake and protected application exchange succeed through HAProxy.
6. Capture traffic on both sides of HAProxy and compare the forwarded TLS byte stream/handshake evidence. Do not treat a packet capture alone as proof of the cryptographic implementation's internal correctness.
7. Prove the destination, not HAProxy, presents the server certificate and owns the corresponding private key.
8. Negative tests: wrong destination name/certificate, unreachable backend, unsupported required group, and a deliberately TLS-terminating configuration must fail the pass-through acceptance test.
9. Record exact HAProxy image/binary version, digest, Rustls/OpenSSL versions, config hash, test command, logs, and immutable CI run.

## Boundaries and operational trade-offs

- This first profile supports one TCP destination. It intentionally does not provide HTTP path routing, WAF inspection, HTTP header rewriting, or application-layer observability at the gateway.
- If multiple TLS destinations are later required, evaluate SNI-based TCP routing separately. Routing based on visible ClientHello metadata still does not require TLS termination, but it must not be confused with decrypting or modifying application traffic.
- Use network-layer controls, connection limits, timeouts, logging that excludes secrets, and destination-side authorization. Do not weaken TLS or move endpoint private keys to HAProxy to gain gateway features.
- The candidate is not yet selected for production. Deployment platform, HAProxy version, DNS/service discovery, high availability, health checks, resource limits, and operational ownership remain open.

## Exit status

**OPEN — configuration template and test plan only.** No HAProxy binary/container has been run by this change, no integration test has passed, and no production gateway has been selected. Independent cryptographic/protocol review remains mandatory.
