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
