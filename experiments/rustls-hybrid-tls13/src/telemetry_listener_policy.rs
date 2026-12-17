//! Explicit exposure policy for an embedding telemetry HTTP service.
//!
//! This validates a proposed bind address before the host opens a socket. It
//! does not create a listener or prove that network controls are correctly
//! configured; deployments must still enforce firewall and TLS policy.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelemetryListenerExposure {
    /// Bind only to a loopback interface on the local host.
    LoopbackOnly,
    /// Bind to a private address only when TLS is terminated at the listener
    /// or a trusted ingress immediately in front of it.
    PrivateNetwork,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TelemetryListenerPolicy {
    bind_address: SocketAddr,
    exposure: TelemetryListenerExposure,
    tls_terminated: bool,
}

impl TelemetryListenerPolicy {
    pub fn new(
        bind_address: SocketAddr,
        exposure: TelemetryListenerExposure,
        tls_terminated: bool,
    ) -> Result<Self, TelemetryListenerPolicyError> {
        let ip = bind_address.ip();
        if ip.is_unspecified() {
            return Err(TelemetryListenerPolicyError::UnspecifiedBindAddress);
        }

        match exposure {
            TelemetryListenerExposure::LoopbackOnly if !ip.is_loopback() => {
                return Err(TelemetryListenerPolicyError::LoopbackAddressRequired);
            }
            TelemetryListenerExposure::PrivateNetwork => {
                if ip.is_loopback() {
                    return Err(TelemetryListenerPolicyError::PrivateAddressRequired);
                }
                if !is_private_address(ip) {
                    return Err(TelemetryListenerPolicyError::NonPrivateAddress);
                }
                if !tls_terminated {
                    return Err(TelemetryListenerPolicyError::TlsTerminationRequired);
                }
            }
            TelemetryListenerExposure::LoopbackOnly => {}
        }

        Ok(Self { bind_address, exposure, tls_terminated })
    }

    pub fn bind_address(&self) -> SocketAddr {
        self.bind_address
    }

    pub fn exposure(&self) -> TelemetryListenerExposure {
        self.exposure
    }

    pub fn tls_terminated(&self) -> bool {
        self.tls_terminated
    }
}

fn is_private_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => address.is_private(),
        IpAddr::V6(address) => is_ipv6_unique_local(address),
    }
}

fn is_ipv6_unique_local(address: Ipv6Addr) -> bool {
    (address.segments()[0] & 0xfe00) == 0xfc00
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelemetryListenerPolicyError {
    UnspecifiedBindAddress,
    LoopbackAddressRequired,
    PrivateAddressRequired,
    NonPrivateAddress,
    TlsTerminationRequired,
}

impl std::fmt::Display for TelemetryListenerPolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::UnspecifiedBindAddress => "telemetry listener cannot bind an unspecified address",
            Self::LoopbackAddressRequired => "loopback-only telemetry listener requires a loopback address",
            Self::PrivateAddressRequired => "private-network telemetry listener requires a non-loopback private address",
            Self::NonPrivateAddress => "telemetry listener address is not private",
            Self::TlsTerminationRequired => "private-network telemetry listener requires TLS termination",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for TelemetryListenerPolicyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_loopback_without_network_exposure() {
        let policy = TelemetryListenerPolicy::new(
            "127.0.0.1:9090".parse().unwrap(),
            TelemetryListenerExposure::LoopbackOnly,
            false,
        ).unwrap();
        assert_eq!(policy.bind_address(), "127.0.0.1:9090".parse().unwrap());
    }

    #[test]
    fn rejects_unspecified_and_non_loopback_loopback_bindings() {
        assert_eq!(
            TelemetryListenerPolicy::new(
                "0.0.0.0:9090".parse().unwrap(),
                TelemetryListenerExposure::LoopbackOnly,
                false,
            ),
            Err(TelemetryListenerPolicyError::UnspecifiedBindAddress),
        );
        assert_eq!(
            TelemetryListenerPolicy::new(
                "192.168.1.10:9090".parse().unwrap(),
                TelemetryListenerExposure::LoopbackOnly,
                false,
            ),
            Err(TelemetryListenerPolicyError::LoopbackAddressRequired),
        );
    }

    #[test]
    fn private_network_requires_private_address_and_tls() {
        assert_eq!(
            TelemetryListenerPolicy::new(
                "192.168.1.10:9090".parse().unwrap(),
                TelemetryListenerExposure::PrivateNetwork,
                false,
            ),
            Err(TelemetryListenerPolicyError::TlsTerminationRequired),
        );
        assert_eq!(
            TelemetryListenerPolicy::new(
                "203.0.113.10:9090".parse().unwrap(),
                TelemetryListenerExposure::PrivateNetwork,
                true,
            ),
            Err(TelemetryListenerPolicyError::NonPrivateAddress),
        );
        assert!(TelemetryListenerPolicy::new(
            "192.168.1.10:9090".parse().unwrap(),
            TelemetryListenerExposure::PrivateNetwork,
            true,
        ).is_ok());
    }

    #[test]
    fn accepts_ipv6_unique_local_only_with_tls() {
        assert!(TelemetryListenerPolicy::new(
            "[fd12:3456:789a::1]:9090".parse().unwrap(),
            TelemetryListenerExposure::PrivateNetwork,
            true,
        ).is_ok());
    }
}
