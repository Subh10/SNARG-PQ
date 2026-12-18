# SNARG-PQ Active Telemetry — Kubernetes ingress boundary

These manifests define a **deployment boundary example**, not a turnkey production
installation. Replace the example hostname and provision the TLS Secret through
your approved certificate-management process before applying the Ingress.

## Intended traffic path

`client -- HTTPS --> ingress-nginx -- HTTP/private cluster network --> telemetry pod`

- The Ingress terminates external TLS using the `snarg-telemetry-tls` Secret.
- The Service is ClusterIP-only; it is not exposed as a NodePort or LoadBalancer.
- The NetworkPolicy permits TCP/9090 only from controller pods in the
  `ingress-nginx` namespace.
- Keep the telemetry listener bound to the pod's private IP (not
  `0.0.0.0`) and configure the host's validated
  `TelemetryListenerExposure::PrivateNetwork` policy with TLS termination
  declared at the trusted ingress.
- Keep bearer authentication enabled. The ingress must preserve the
  `Authorization` header and must not log bearer credentials.

## Required operator checks

1. Confirm the cluster CNI enforces Kubernetes NetworkPolicy. A manifest alone
   does not provide isolation if the CNI ignores NetworkPolicy.
2. Confirm the ingress controller namespace and pod labels match the selectors
   in `network-policy.yaml`; change them to the actual trusted controller.
3. Provision and rotate the TLS Secret using your certificate authority or
   cert-manager. Do not commit private keys or Secret values.
4. Restrict who can create or modify the Ingress, Service, NetworkPolicy, and
   TLS Secret. The ingress controller is part of the telemetry trust boundary.
5. Verify that direct pod access and access from an unrelated namespace are
   blocked, while ingress traffic succeeds.
6. Verify HTTPS certificate validation, bearer-token enforcement, readiness,
   and graceful shutdown in the target cluster before production use.

## Apply

After replacing the example hostname and aligning namespace/selector values:

```sh
kubectl apply -f deploy/telemetry/kubernetes/service.yaml
kubectl apply -f deploy/telemetry/kubernetes/network-policy.yaml
kubectl apply -f deploy/telemetry/kubernetes/ingress.yaml
```

The application Deployment, container image, certificate Secret, DNS, CNI
enforcement, and live-cluster acceptance tests are intentionally not fabricated
here; they must be supplied and verified by the deployment owner.

## Security limitations

This setup terminates TLS at ingress; the in-cluster ingress-to-pod hop is
private-network HTTP, not end-to-end TLS. Use an authenticated service mesh or
listener-level TLS if the cluster threat model requires encryption and peer
authentication on that hop. NetworkPolicy is an additional boundary, not a
replacement for bearer authentication, RBAC, or node/cluster hardening.


## Deployment-level probes (M34)

`kubernetes/deployment.yaml` is an operator template for a two-replica Deployment.
Replace the image placeholder with an immutable, scanned image digest before
applying it. The image must include `/bin/sh` and `curl` for the readiness probe;
if your production image is distroless, replace this probe with a purpose-built
in-container probe binary rather than weakening endpoint authentication.

- **Startup:** TCP probe allows bounded startup time before liveness begins.
- **Liveness:** TCP probe detects a process that is no longer accepting connections.
- **Readiness:** authenticated `/readyz` probe checks the worker's readiness state;
  the bearer token is read from the pre-created `snarg-telemetry-auth` Secret.
- **Termination:** the pod receives a 45-second grace period for application
  graceful shutdown. Confirm the container entrypoint handles SIGTERM and drains
  work within this budget.

Create the Secret out-of-band using your approved secret manager. Do not commit
a Secret manifest containing credentials. Ensure the application host reads
`SNARG_TELEMETRY_BEARER_TOKEN` and uses the same token authority as its router.

Apply the Deployment after provisioning the image and Secret:

```sh
kubectl apply -f deploy/telemetry/kubernetes/deployment.yaml
kubectl rollout status deployment/snarg-telemetry -n snarg-system
kubectl get pods -n snarg-system -l app.kubernetes.io/name=snarg-telemetry
```

### Live-cluster acceptance gate

CI can validate repository-level manifests and code, but cannot prove your
cluster's CNI enforcement, ingress controller selectors, certificate chain,
DNS, secret delivery, or runtime probe behavior. Before production, verify:

1. `/readyz` returns success only with the configured bearer token and when
   the worker is ready; invalid/missing token returns unauthorized.
2. Pods remain NotReady while the worker is starting or unhealthy and become
   Ready only after readiness is reported.
3. Liveness recovers a deliberately non-listening process; startup timing does
   not cause premature restarts.
4. HTTPS through the Ingress succeeds with a valid certificate; expired or
   untrusted certificates fail client verification.
5. Direct Service/pod access from an untrusted namespace is denied by the
   enforced NetworkPolicy, while ingress-controller traffic succeeds.
6. SIGTERM drains workers and exits inside the configured grace period.

No live Kubernetes cluster or deployment credentials are available to this
repository CI job; these checks must be executed against the operator's target
cluster and recorded as release evidence.
