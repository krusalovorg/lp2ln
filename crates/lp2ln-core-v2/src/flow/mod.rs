mod realtime;
mod scheduler;
pub use realtime::circuit;
pub(crate) mod security;

use serde::{Deserialize, Serialize};

pub use realtime::streams::{
    DirectStreamSession, FlowStream, FlowStreamReader, FlowStreamWriter, STREAM_PAYLOAD,
};
pub use scheduler::{DatagramRequirements, Dispatch, FlowScheduler, ScheduledFlow, TrafficClass};

/// Permission to use a path. Callers supply explicit authenticated candidates.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RoutingPolicy {
    DirectPreferred,
    DirectOnly,
    RelayAllowed,
    RelayOnly,
    MultiHopRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteKind {
    Direct,
    SingleRelay,
}

impl RoutingPolicy {
    /// Selects from locally provisioned candidates in caller preference order.
    /// Selection never discovers peers, shares addresses or initiates a connection.
    pub fn select(self, available: &[RouteKind]) -> Result<RouteKind, FlowError> {
        use RouteKind::{Direct, SingleRelay};
        let candidate = match self {
            Self::DirectOnly => available.contains(&Direct).then_some(Direct),
            Self::RelayOnly => available.contains(&SingleRelay).then_some(SingleRelay),
            Self::DirectPreferred if available.contains(&Direct) => Some(Direct),
            Self::DirectPreferred | Self::RelayAllowed => available.first().copied(),
            Self::MultiHopRequired => None,
        };
        candidate.ok_or(FlowError::Unsupported)
    }
}

pub use realtime::{
    Flow, FlowBatchError, FlowCapabilities, FlowControl, FlowError, FlowLink, FlowMetrics,
    FlowSecurityMetrics, FlowSender, FlowUdpStats, MAX_DATAGRAM_BATCH,
};

/// Stable identifier for a logical application Flow. No address or transport
/// handle is part of the end-to-end cryptographic identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowId(pub [u8; 16]);

pub(crate) use realtime::{
    DATAGRAM_BUFFER, DEFAULT_FLOW_PPS, FlowLifetime, FlowRequest, HANDSHAKE_TIMEOUT, establish,
};

#[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
pub use realtime::{LocalBatch, LocalDatagramFlow, LocalDatagramOptions, LocalDatagramSender};

#[cfg(test)]
mod route_tests {
    use super::*;
    #[test]
    fn selects_only_eligible_provisioned_routes() {
        use RouteKind::*;
        let both = [SingleRelay, Direct];
        assert_eq!(RoutingPolicy::DirectPreferred.select(&both), Ok(Direct));
        assert_eq!(RoutingPolicy::RelayAllowed.select(&both), Ok(SingleRelay));
        assert_eq!(
            RoutingPolicy::RelayOnly.select(&[Direct]),
            Err(FlowError::Unsupported)
        );
        assert_eq!(
            RoutingPolicy::MultiHopRequired.select(&both),
            Err(FlowError::Unsupported)
        );
        assert_eq!(
            RoutingPolicy::DirectOnly.select(&[SingleRelay]),
            Err(FlowError::Unsupported)
        );
    }
}
