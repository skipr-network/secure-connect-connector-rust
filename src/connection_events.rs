//! Private Gateway connection events (TT-2250, spec §B.22). The Connector reports one fact per
//! connection - one device's admitted access to one service (port rule) of one Private Gateway
//! within one session (TT-4064) - so the Enterprise sees it in its Audit Trail and SIEM:
//! `established` when the first flow of the connection is admitted, with the addresses of that
//! flow, `ended` when the Connector observes the access end, and `denied` at once on the first
//! refusal of a device, gateway and reason, with one follow-up row for its repeats when the window
//! closes (TT-2250 comment 71741). An admitted flow to a port no rule opens is a `port_not_open`
//! denial, never an establishment. DNS lookups, requests, packets and bytes create nothing, and no
//! periodic message is added: the events ride the existing heartbeat. The one exception is
//! `name_not_found` (TT-4065, §B.22 point 9): a device looked up an undefined name under the
//! Enterprise's own domains, which the node tells the Connector over the long poll; it is
//! collapsed like a denial, in windows of its own.
//!
//! Everything lives in one state file next to the local audit log - the open connections, the
//! queued reports, the held denial and name windows and the lost counter - written whole to a
//! temporary file and renamed over the old one, so a crash never leaves a connection without its
//! establishment in the queue or the other way round (§B.22 point 5). A report leaves the queue
//! only on the Portal's result for it (`accepted` or `rejected`); anything else is sent again.
//!
//! The pure bookkeeping is in [`State`], which takes the time as an argument so it can be tested
//! without a clock; [`ConnectionEvents`] wraps it with the lock and the file. Callers change memory
//! only and never wait for the disk: an admission's reply must not wait for a disk write (TT-2514).
//! A background writer ([`ConnectionEvents::run_writer`]) saves one consistent snapshot of the whole
//! state, taken under the lock and written after it is released, whenever a [`State`] method reports
//! a change.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::warn;

use crate::dto::PortRule;
use crate::flow_table::Dialled;
use crate::gateway_end::new_report_id;

/// The denial reason of an admitted flow whose transport and dialled port no port rule of its
/// gateway opens (§B.22 point 3, TT-4064). The flow is still admitted and its packets dropped; only
/// the report is new.
pub const REASON_PORT_NOT_OPEN: &str = "port_not_open";

/// The denial reason of a device the gateway's entitlement list does not hold (§B.22 point 3). Its
/// report carries the addresses of the window's first refusal (TT-4234).
pub const REASON_NOT_ENTITLED: &str = "not_entitled";

/// How many internal endpoints a `not_entitled` denial lists; further ones are only counted
/// (§B.22 point 5, TT-4234).
pub const MAX_LISTED_ENDPOINTS: usize = 5;

/// How long a report waits for the Portal before it is dropped and counted as lost (§B.22 point 5).
pub const RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// The most reports the queue holds; over it, `name_not_found` reports go first, then denials,
/// then the oldest establishment with its end (§B.22 points 5 and 9).
pub const MAX_QUEUED: usize = 10_000;
/// The most connection events one heartbeat carries (§B.22 point 5). The largest report is a
/// `not_entitled` denial with its addresses at their longest (a 253-character hostname, an IPv6
/// tunnel address, five endpoints with 255-character hosts and the count of the rest): about 2,300
/// bytes, so 200 of them come to about 450 KiB. An established report at its longest is about
/// 1,100 bytes, and a `name_not_found` report about 940. A full batch can therefore pass the
/// Agent's 256 KiB limit, so the heartbeat takes only as many from the front of the batch as keep
/// the whole request, the unresolved-host list included, within `dto::HEARTBEAT_BODY_BUDGET_BYTES`
/// (`main::connection_events_within_body_limit`), and the rest wait for the next heartbeat. Every
/// name the node supplies is checked against `MAX_NAME_LEN` before it is queued, so no single report
/// can be larger than that budget.
pub const MAX_PER_HEARTBEAT: usize = 200;
/// The most denials held at once; a new one beyond that closes the oldest early (§B.22 point 3). A refusal to an
/// internal address that has no window of its own joins its device's window for the whole gateway instead (TT-4248
/// review), so at most one window per device, gateway and reason is closed early for it - two where an older node's
/// refusal, which names its dialled port, opened one already.
pub const MAX_HELD_DENIALS: usize = 1_000;
/// TT-4265 review: the most connections one session keeps open on one Internal addresses gateway,
/// one per internal address, transport and port dialled. A flow past that belongs to the session's
/// connection to the whole gateway instead (no rule, as for a node that sends no dialled identity),
/// so a scan of many addresses and ports opens at most this many connections plus that one - the
/// open list and the report queue stay bounded as the gateway's port rules bound them otherwise.
pub const MAX_ADDRESS_CONNECTIONS: usize = 100;
/// The most `name_not_found` windows held at once, a pool apart from the denial windows (§B.22
/// point 9). When all are open, a note that would open another is dropped and counted for the
/// local audit log: no window is closed early, so repeats stay collapsed and the Audit Trail does
/// not flood, and these notes are the first dropped under load. A device of any Enterprise can
/// look up names under another's domains, so these must not crowd out denials either.
pub const MAX_HELD_NAMES: usize = 1_000;
/// The longest `name` or `domain` a report carries: a DNS name in canonical form (§B.22 point 9).
pub const MAX_NAME_LEN: usize = 253;

/// Whether a name the node supplied may go into a report: not empty, and no longer than a DNS name
/// (§B.22 points 5 and 9). Every such name is checked before it is queued, so no report can grow
/// past a heartbeat and hold up the reports behind it.
pub fn is_reportable_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_LEN
}
/// A denial's window closes once no repeat has come for this long... (TT-2250 comment 71741).
/// `name_not_found` windows use the same timers (§B.22 point 9).
pub const DENIAL_QUIET_MS: i64 = 10 * 60 * 1000;
/// ...or this long after its first refusal at the latest (TT-2250 comment 71741).
pub const DENIAL_MAX_MS: i64 = 60 * 60 * 1000;
/// A repeat of a held denial only updates memory; such updates reach the file within this long, so
/// a crash loses at most those repeat counts (§B.22 point 5). Also the retry delay after a failed
/// write.
pub const REPEAT_FLUSH: Duration = Duration::from_secs(10);

/// How soon a change of the state must reach the file (§B.22 point 5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Change {
    #[default]
    None,
    /// Memory only for now, written within [`REPEAT_FLUSH`]: a repeat of a held denial, or the node
    /// of a connection's latest flow.
    Deferred,
    /// Written at once: a connection opened or ended, a denial window opened or closed, a report
    /// queued or removed, the lost counter changed.
    Prompt,
}

/// The kind of a report; field values are part of the heartbeat contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Established,
    Ended,
    Denied,
    /// A device looked up an undefined name under the Enterprise's own domains (TT-4065, §B.22
    /// point 9). It carries no gateway: the name is no gateway.
    NameNotFound,
}

/// What the Connector saw end a connection (§B.22 point 2) - never a reason the user sees; the
/// Portal turns it into one. When one heartbeat gives a connection more than one, the first in
/// declaration order counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    GatewayRemoved,
    EntitlementRemoved,
    SessionEnded,
    NodeRemoved,
    ConnectorRestart,
}

impl Observation {
    /// A removal of access: its end is also the §B.18 gateway-end report, from which the Portal
    /// makes the device's notice, and it goes ahead of every other report.
    pub fn is_removal(self) -> bool {
        matches!(self, Self::GatewayRemoved | Self::EntitlementRemoved)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GatewayRemoved => "gateway_removed",
            Self::EntitlementRemoved => "entitlement_removed",
            Self::SessionEnded => "session_ended",
            Self::NodeRemoved => "node_removed",
            Self::ConnectorRestart => "connector_restart",
        }
    }
}

/// The port rule a connection is keyed by (§B.22 point 1, TT-4064): the rule's transport as the
/// bundle names it (`TCP`, `UDP` or `TCP_UDP`) and its external port. A TCP+UDP rule is one
/// service, so its TCP and UDP flows share one connection; a TCP rule and a UDP rule on the same
/// port are two.
///
/// TT-4265: for an Internal addresses gateway the key also holds the internal address dialled - its
/// flows have no shared rule, and each internal address reached is its own connection, so SSH to
/// 10.6.20.30 and then 10.6.20.31 in one session is two connections. Absent for a port rule, so a
/// connection saved before is read as before.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleKey {
    pub transport: String,
    pub external_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_address: Option<String>,
}

impl RuleKey {
    pub fn of(rule: &PortRule) -> Self {
        Self {
            transport: rule.transport.as_wire().to_string(),
            external_port: rule.external_port,
            internal_address: None,
        }
    }

    /// TT-4265: a flow to an Internal addresses gateway, by what it dialled.
    pub fn of_address(dialled: crate::flow_table::Dialled) -> Self {
        Self {
            transport: dialled.transport.as_report_str().to_string(),
            external_port: dialled.destination_port,
            internal_address: Some(dialled.gateway_address.to_string()),
        }
    }
}

/// What a connection is keyed by (§B.22 point 1). `rule` is `None` for a flow from a node that sends
/// no dialled identity (§B.8, Compatibility): no rule is matched for it, and its connection is keyed
/// by session, device key and gateway, as before connections were per port rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionKey {
    pub gateway_id: String,
    pub device_public_key: String,
    pub session_digest: Option<String>,
    pub rule: Option<RuleKey>,
}

/// The addresses of a connection's first flow, of a `port_not_open` denial's first refusal
/// (§B.22 point 5, TT-4064), or of a `not_entitled` denial's first refusal (TT-4234). Each is left out when it is not known: a node that predates the
/// dialled identity sends no transport or port, so no rule and no internal address is known for its
/// flow, and one that predates `assigned_vpn_ip` sends none.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Addresses {
    /// The gateway's hostname in the policy bundle that admitted the flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_hostname: Option<String>,
    /// The flow's transport, `TCP` or `UDP`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    /// The port the user dialled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_port: Option<u16>,
    /// The matching port rule's internal host, as configured: an address or a name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_port: Option<u16>,
    /// When `internal_host` is a name: the address the DNS cache held for it when the flow was
    /// admitted. Read from the cache, never looked up here (connector decision
    /// no-lookup-in-the-packet-path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_ip: Option<String>,
    /// The tunnel address the node's connection tracking reports as the flow's source: the address
    /// SecureConnect assigned to the device for its session (§B.8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_vpn_ip: Option<String>,
    /// For `not_entitled` (TT-4234): where the gateway leads, at most [`MAX_LISTED_ENDPOINTS`]
    /// different internal endpoints of its port rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_endpoints: Option<Vec<InternalEndpoint>>,
    /// For `not_entitled` (TT-4234): how many further endpoints the gateway has; left out when the
    /// list holds them all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_endpoints_more: Option<u32>,
}

/// One place a gateway leads: a port rule's internal host and port (§B.22 point 5, TT-4234).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternalEndpoint {
    pub internal_host: String,
    pub internal_port: u16,
}

impl Addresses {
    /// The addresses of a `not_entitled` refusal (§B.22 point 5, TT-4234). `addressed` is what the
    /// user addressed: the looked-up hostname without a port, or the dialled gateway address with
    /// the dialled port. `rules` are the gateway's port rules in the bundle that refused the device:
    /// all of them, also when one port was dialled, since the refusal is for the gateway. Ordered by
    /// external port, then transport; a host and port two rules share is one endpoint.
    pub fn of_not_entitled(
        addressed: Option<(String, Option<u16>)>,
        rules: &[PortRule],
        assigned_vpn_ip: Option<String>,
    ) -> Self {
        let mut ordered: Vec<&PortRule> = rules.iter().collect();
        ordered.sort_by_key(|rule| (rule.external_port, transport_rank(&rule.transport)));
        let mut endpoints: Vec<InternalEndpoint> = Vec::new();
        for rule in ordered {
            let endpoint = InternalEndpoint {
                internal_host: rule.internal_host.clone(),
                internal_port: rule.internal_port,
            };
            if !endpoints.contains(&endpoint) {
                endpoints.push(endpoint);
            }
        }
        let more = endpoints.len().saturating_sub(MAX_LISTED_ENDPOINTS);
        endpoints.truncate(MAX_LISTED_ENDPOINTS);
        let (gateway_hostname, destination_port) = match addressed {
            Some((address, port)) => (Some(address), port),
            None => (None, None),
        };
        Self {
            gateway_hostname,
            destination_port,
            assigned_vpn_ip,
            internal_endpoints: (!endpoints.is_empty()).then_some(endpoints),
            internal_endpoints_more: (more > 0).then(|| u32::try_from(more).unwrap_or(u32::MAX)),
            ..Self::default()
        }
    }

    /// The addresses of an admitted flow: `dialled` is what the node said the user dialled, `rule`
    /// the one port rule that serves it, `internal_ip` the cached address of its internal host.
    pub fn of_flow(
        gateway_hostname: &str,
        dialled: Option<Dialled>,
        rule: Option<&PortRule>,
        internal_ip: Option<std::net::Ipv4Addr>,
        assigned_vpn_ip: Option<String>,
    ) -> Self {
        let host_is_a_name =
            |rule: &PortRule| rule.internal_host.parse::<std::net::IpAddr>().is_err();
        Self {
            // TT-4265: an Internal addresses gateway has no hostname (sent as ""): left out.
            gateway_hostname: Some(gateway_hostname.to_string()).filter(|name| !name.is_empty()),
            transport: dialled.map(|dialled| dialled.transport.as_report_str().to_string()),
            destination_port: dialled.map(|dialled| dialled.destination_port),
            internal_host: rule.map(|rule| rule.internal_host.clone()),
            internal_port: rule.map(|rule| rule.internal_port),
            internal_ip: rule
                .filter(|rule| host_is_a_name(rule))
                .and(internal_ip)
                .map(|ip| ip.to_string()),
            assigned_vpn_ip,
            ..Self::default()
        }
    }
}

/// The order of a rule's transport among rules on one external port (§B.22 point 5, TT-4234).
fn transport_rank(transport: &crate::dto::RuleTransport) -> u8 {
    use crate::dto::RuleTransport;
    match transport {
        RuleTransport::Tcp => 0,
        RuleTransport::Udp => 1,
        RuleTransport::TcpUdp => 2,
        RuleTransport::Unknown(_) => 3,
    }
}

/// One admitted flow, as its connection sees it (§B.22 points 1 and 5).
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionFlow {
    pub key: ConnectionKey,
    /// From the entitlement row that admitted it, never from the caller.
    pub user_id: String,
    pub node_id: String,
    pub addresses: Addresses,
}

/// One report on the heartbeat (`connection_events`, §B.22 point 5). Identifiers and a technical
/// outcome only: names and snapshots are the Portal's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionEvent {
    pub report_id: String,
    pub kind: Kind,
    /// Every kind but `name_not_found` (§B.22 point 9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_id: Option<String>,
    pub device_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Epoch milliseconds: when the connection was established or ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<Observation>,
    /// For a removal end: how many flows the end closed (0 when none was open).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flows_ended: Option<usize>,
    /// True only for the removal end of an unreported connection: the Portal makes the device's
    /// notice from it and no Audit Trail record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_only: Option<bool>,
    /// For a denial: the normalised refusal reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_at: Option<i64>,
    /// For a denial or `name_not_found`: 1 on the first row; on the follow-up row, the repeats
    /// after the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// On a follow-up row: the `report_id` of the window's first row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_of: Option<String>,
    /// On an establishment, the addresses of the connection's first flow; on a `port_not_open`
    /// denial and its follow-up, those of the window's first refusal (TT-4064). Empty otherwise.
    #[serde(flatten)]
    pub addresses: Addresses,
    /// For `name_not_found`: the name looked up, in canonical form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// For `name_not_found`: the own domain the name falls under, in canonical form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

impl ConnectionEvent {
    /// The time retention is measured from.
    fn time(&self) -> i64 {
        self.at.or(self.last_at).unwrap_or(0)
    }

    fn is_removal_end(&self) -> bool {
        self.kind == Kind::Ended && self.observation.is_some_and(Observation::is_removal)
    }
}

/// The frozen count of reports this Connector had to drop (`connection_events_lost`). Frozen when
/// sent, so a resend never changes a report the Portal may already have; drops after that start a
/// new counter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostReport {
    pub report_id: String,
    pub count: u64,
    pub first_at: i64,
    pub last_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Establishment {
    /// Its establishment is queued or in flight.
    Pending,
    Accepted,
    /// Its establishment was rejected or dropped: it reports nothing more, except a removal end
    /// as a notice-only end.
    Unreported,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenConnection {
    pub connection_id: String,
    pub gateway_id: String,
    pub device_public_key: String,
    pub session_digest: Option<String>,
    pub user_id: String,
    /// The node of its last admitted flow.
    pub node_id: String,
    pub established_at: i64,
    establishment: Establishment,
    /// The port rule it is keyed by, or for an Internal addresses gateway the internal address,
    /// transport and port dialled; `None` for a flow without the dialled identity, for a session's
    /// connection to a whole Internal addresses gateway past `MAX_ADDRESS_CONNECTIONS`, and in a
    /// connection saved before connections were per port rule (ended at start anyway).
    #[serde(default)]
    pub rule: Option<RuleKey>,
    /// The addresses of its first flow (§B.22 point 1). A later change of the rule's internal
    /// address does not change them.
    #[serde(default)]
    pub addresses: Addresses,
}

impl OpenConnection {
    pub fn key(&self) -> ConnectionKey {
        ConnectionKey {
            gateway_id: self.gateway_id.clone(),
            device_public_key: self.device_public_key.clone(),
            session_digest: self.session_digest.clone(),
            rule: self.rule.clone(),
        }
    }

    fn has_key(&self, key: &ConnectionKey) -> bool {
        self.gateway_id == key.gateway_id
            && self.device_public_key == key.device_public_key
            && self.session_digest == key.session_digest
            && self.rule == key.rule
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct HeldDenial {
    gateway_id: String,
    device_public_key: String,
    session_digest: Option<String>,
    reason: String,
    /// For `port_not_open` and `not_entitled`, the addresses of the window's first refusal, repeated
    /// on the follow-up. For `port_not_open` its transport and dialled port are part of the window's
    /// key (§B.22 point 3); for `not_entitled` they are no part of it (TT-4234), except on an Internal
    /// addresses gateway, whose transport, internal address and port are (TT-4248). Empty for every
    /// other reason, and in a `not_entitled` window saved before TT-4234.
    #[serde(default)]
    addresses: Addresses,
    /// The window's first row, already queued.
    first_report_id: String,
    /// The first refusal: the 60-minute cap counts from it.
    first_at: i64,
    /// The first repeat, the follow-up's first time (TT-3900, TT-2250 comment 71985). `None`
    /// until a repeat arrives, and in a window saved before this field existed: that window's
    /// follow-up is sent without a first time.
    #[serde(default)]
    first_repeat_at: Option<i64>,
    last_at: i64,
    /// Repeats after the first refusal.
    repeats: u64,
}

/// An open `name_not_found` window (§B.22 point 9): one per device key, name and session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct HeldName {
    device_public_key: String,
    session_digest: Option<String>,
    name: String,
    /// The own domain of the first lookup; the follow-up reports the same.
    domain: String,
    /// The first lookup's assigned VPN IP, repeated on the follow-up (TT-4234); `None` when the node
    /// did not send it, and in a window saved before TT-4234.
    #[serde(default)]
    assigned_vpn_ip: Option<String>,
    /// The window's first row, already queued.
    first_report_id: String,
    first_at: i64,
    /// The first repeat, the follow-up's first time; `None` until a repeat arrives.
    first_repeat_at: Option<i64>,
    last_at: i64,
    /// Repeats after the first lookup.
    repeats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LostCounter {
    count: u64,
    first_at: i64,
    last_at: i64,
}

/// A connection the Connector ended, for the local audit log (`connection_ended`).
#[derive(Debug, Clone, PartialEq)]
pub struct EndedConnection {
    pub connection_id: String,
    pub gateway_id: String,
    pub device_public_key: String,
    pub observation: Observation,
    /// The report queued for it; `None` when an unreported connection ends without one.
    pub report_id: Option<String>,
}

/// What one heartbeat sends: the connection events and, when anything was dropped, the frozen
/// lost count.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Batch {
    pub events: Vec<ConnectionEvent>,
    pub lost: Option<LostReport>,
}

/// What applying the Portal's results did, for the local audit log.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ResultsApplied {
    pub rejected: Vec<String>,
}

/// The bookkeeping, without the file or the lock.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct State {
    open: Vec<OpenConnection>,
    queue: Vec<ConnectionEvent>,
    held: Vec<HeldDenial>,
    /// The open `name_not_found` windows (§B.22 point 9); absent in a file from before TT-4171.
    #[serde(default)]
    held_names: Vec<HeldName>,
    lost: Option<LostCounter>,
    frozen_lost: Option<LostReport>,
    /// Drops not yet written to the local audit log (`connection_events_dropped`).
    #[serde(default)]
    unlogged_drops: u64,
    /// `name_not_found` notes dropped because every name window was open, not yet written to the
    /// local audit log (`name_not_found_notes_dropped`, §B.22 point 9).
    #[serde(default)]
    unlogged_dropped_notes: u64,
    /// Ids of queued `name_not_found` reports not yet written to the local audit log
    /// (`name_not_found_reported`, §B.22 point 9). An id leaves only once its entry is written, so
    /// a failed write or a stop in between logs it later instead of never (TT-4171 review).
    #[serde(default)]
    unlogged_name_reports: Vec<String>,
    /// The strongest change since the wrapper last asked; never saved. Every mutator sets it, so
    /// the file is written only when something changed (TT-2250 review).
    #[serde(skip)]
    change: Change,
}

impl State {
    fn mark(&mut self, change: Change) {
        self.change = self.change.max(change);
    }

    fn take_change(&mut self) -> Change {
        std::mem::take(&mut self.change)
    }

    #[cfg(test)]
    pub fn open_connections(&self) -> &[OpenConnection] {
        &self.open
    }

    #[cfg(test)]
    pub fn queued(&self) -> &[ConnectionEvent] {
        &self.queue
    }

    #[cfg(test)]
    pub fn lost_count(&self) -> u64 {
        self.lost.as_ref().map_or(0, |lost| lost.count)
    }

    /// TT-4265 review: the connection a flow to an Internal addresses gateway belongs to - the one of
    /// the address it dialled (`Some(rule)`) when that is open already or the session has fewer than
    /// [`MAX_ADDRESS_CONNECTIONS`] such connections open on the gateway, otherwise the session's
    /// connection to the whole gateway (`None`).
    pub fn address_connection(
        &self,
        gateway_id: &str,
        device_public_key: &str,
        session_digest: Option<&str>,
        rule: RuleKey,
    ) -> Option<RuleKey> {
        let of_session = |c: &&OpenConnection| {
            c.gateway_id == gateway_id
                && c.device_public_key == device_public_key
                && c.session_digest.as_deref() == session_digest
        };
        let mut by_address = 0;
        for connection in self.open.iter().filter(of_session) {
            match &connection.rule {
                Some(open) if *open == rule => return Some(rule),
                Some(open) if open.internal_address.is_some() => by_address += 1,
                _ => {}
            }
        }
        (by_address < MAX_ADDRESS_CONNECTIONS).then_some(rule)
    }

    /// A flow of this connection key was admitted and entered in the flow table, served by its port
    /// rule (or without the dialled identity, by no rule). Opens a connection, and queues its
    /// establishment with the flow's addresses, when none of this key is open; otherwise only
    /// remembers the node. Returns the new connection's id.
    pub fn flow_admitted(&mut self, flow: &ConnectionFlow, now_ms: i64) -> Option<String> {
        if let Some(open) = self.open.iter_mut().find(|c| c.has_key(&flow.key)) {
            if open.node_id != flow.node_id {
                open.node_id = flow.node_id.clone();
                self.mark(Change::Deferred);
            }
            return None;
        }
        let key = &flow.key;
        let connection_id = new_report_id();
        self.open.push(OpenConnection {
            connection_id: connection_id.clone(),
            gateway_id: key.gateway_id.clone(),
            device_public_key: key.device_public_key.clone(),
            session_digest: key.session_digest.clone(),
            user_id: flow.user_id.clone(),
            node_id: flow.node_id.clone(),
            established_at: now_ms,
            establishment: Establishment::Pending,
            rule: key.rule.clone(),
            addresses: flow.addresses.clone(),
        });
        self.push(
            ConnectionEvent {
                connection_id: Some(connection_id.clone()),
                user_id: Some(flow.user_id.clone()),
                at: Some(now_ms),
                addresses: flow.addresses.clone(),
                ..event(
                    Kind::Established,
                    &key.gateway_id,
                    &key.device_public_key,
                    key.session_digest.as_deref(),
                )
            },
            now_ms,
        );
        Some(connection_id)
    }

    /// A refusal the event covers (§B.22 point 3). The first refusal of a key queues its row at
    /// once and opens a window; a repeat within the window only counts. Returns true when a row
    /// was queued (the file must be written), false for a repeat (memory only).
    pub fn denied(
        &mut self,
        gateway_id: &str,
        device_public_key: &str,
        session_digest: Option<&str>,
        reason: &str,
        now_ms: i64,
    ) -> bool {
        self.deny(
            gateway_id,
            device_public_key,
            session_digest,
            reason,
            Addresses::default(),
            now_ms,
        )
    }

    /// An admitted flow whose transport and dialled port no port rule of its gateway opens
    /// (§B.22 points 1 and 3): a `port_not_open` denial, never an establishment, with the addresses
    /// of the window's first refusal. One window per device, gateway, dialled transport and dialled
    /// port, so two closed ports are two windows. Returns as [`State::denied`].
    pub fn port_not_open(
        &mut self,
        gateway_id: &str,
        device_public_key: &str,
        session_digest: Option<&str>,
        addresses: Addresses,
        now_ms: i64,
    ) -> bool {
        self.deny(
            gateway_id,
            device_public_key,
            session_digest,
            REASON_PORT_NOT_OPEN,
            addresses,
            now_ms,
        )
    }

    /// A device the gateway's entitlement list does not hold (§B.22 point 3), with the addresses of
    /// its refusal (TT-4234). One window per device, gateway and reason, whatever was addressed: a
    /// refused lookup and refused flows to one port or several stay one window, and the follow-up
    /// repeats the first refusal's addresses. TT-4248: on an Internal addresses gateway, whose
    /// refusal names the internal address dialled, one window per address, transport and port, as
    /// for `port_not_open` and capped the same way. Returns as [`State::denied`].
    pub fn not_entitled(
        &mut self,
        gateway_id: &str,
        device_public_key: &str,
        session_digest: Option<&str>,
        addresses: Addresses,
        now_ms: i64,
    ) -> bool {
        self.deny(
            gateway_id,
            device_public_key,
            session_digest,
            REASON_NOT_ENTITLED,
            addresses,
            now_ms,
        )
    }

    fn deny(
        &mut self,
        gateway_id: &str,
        device_public_key: &str,
        session_digest: Option<&str>,
        reason: &str,
        mut addresses: Addresses,
        now_ms: i64,
    ) -> bool {
        // One window per device, gateway and reason (TT-2250 "Collect repeated denials"), and for
        // `port_not_open` per dialled transport and port (TT-4064); the session is reported but does
        // not split the window. A port rule's `not_entitled` refusal's addresses are no part of its
        // key: what was dialled does not split it (TT-4234). A window already due closes first, so
        // this refusal opens a new one and is queued at once.
        // TT-4265: an Internal addresses gateway's refusal carries the dialled internal address,
        // which splits its window too; a port rule's `port_not_open` carries none, so its windows
        // are as before. TT-4248: so does that gateway's `not_entitled`, so each address, transport
        // and port a device without a role tries is seen; a port rule's `not_entitled` names no
        // internal address and stays one window per gateway (TT-4234).
        let by_address = addresses.internal_host.is_some()
            && (reason == REASON_PORT_NOT_OPEN || reason == REASON_NOT_ENTITLED);
        let by_port = reason == REASON_PORT_NOT_OPEN || by_address;
        // TT-4265 review: like its connections, a device's windows per internal address on one gateway are capped,
        // for each reason - past `MAX_ADDRESS_CONNECTIONS` open ones, a refusal to another address or port joins the
        // device's one window for the whole gateway, which names none, so probing many addresses queues a bounded
        // number of reports. TT-4248 review: and while every denial window is held, such a refusal joins that window too
        // rather than closing another device's or gateway's early (devices without a role reach every rule's prefixes,
        // so their scans could otherwise fill the pool and split other windows into several reports) - the pool's
        // windows already due are closed first, as the next heartbeat would.
        if by_address {
            if self.held.len() >= MAX_HELD_DENIALS
                && self
                    .held
                    .iter()
                    .any(|h| window_due(h.first_at, h.last_at, now_ms))
            {
                self.close_due_denial_windows(now_ms);
            }
            let pool_full = self.held.len() >= MAX_HELD_DENIALS;
            let same = |h: &HeldDenial| {
                h.gateway_id == gateway_id
                    && h.device_public_key == device_public_key
                    && h.reason == reason
            };
            let open_here = self.held.iter().any(|h| {
                same(h)
                    && h.addresses.transport == addresses.transport
                    && h.addresses.destination_port == addresses.destination_port
                    && h.addresses.internal_host == addresses.internal_host
            });
            let by_address = self
                .held
                .iter()
                .filter(|h| same(h) && h.addresses.internal_host.is_some())
                .count();
            if !open_here && (by_address >= MAX_ADDRESS_CONNECTIONS || pool_full) {
                addresses.transport = None;
                addresses.destination_port = None;
                addresses.internal_host = None;
                addresses.internal_port = None;
                addresses.internal_ip = None;
            }
        }
        let in_window = |h: &HeldDenial| {
            h.gateway_id == gateway_id
                && h.device_public_key == device_public_key
                && h.reason == reason
                && if by_port {
                    h.addresses.transport == addresses.transport
                        && h.addresses.destination_port == addresses.destination_port
                        && h.addresses.internal_host == addresses.internal_host
                } else {
                    // TT-4248 review: a refusal that names no internal address - a DNS admission, a
                    // node that sends no dialled identity - never counts in a window of one address.
                    h.addresses.internal_host.is_none()
                }
        };
        if let Some(index) = self.held.iter().position(in_window)
            && window_due(self.held[index].first_at, self.held[index].last_at, now_ms)
        {
            let held = self.held.remove(index);
            self.close_window(held, now_ms);
        }
        if let Some(held) = self.held.iter_mut().find(|h| in_window(h)) {
            held.repeats += 1;
            held.first_repeat_at.get_or_insert(now_ms);
            held.last_at = now_ms;
            self.mark(Change::Deferred);
            return false;
        }
        if self.held.len() >= MAX_HELD_DENIALS {
            let oldest = self
                .held
                .iter()
                .enumerate()
                .min_by_key(|(_, held)| held.first_at)
                .map(|(index, _)| index)
                .expect("the held list is full, so not empty");
            let held = self.held.remove(oldest);
            self.close_window(held, now_ms);
        }
        let first = ConnectionEvent {
            reason: Some(reason.to_string()),
            first_at: Some(now_ms),
            last_at: Some(now_ms),
            count: Some(1),
            addresses: addresses.clone(),
            ..event(Kind::Denied, gateway_id, device_public_key, session_digest)
        };
        let first_report_id = first.report_id.clone();
        self.push(first, now_ms);
        self.held.push(HeldDenial {
            gateway_id: gateway_id.to_string(),
            device_public_key: device_public_key.to_string(),
            session_digest: session_digest.map(str::to_string),
            reason: reason.to_string(),
            addresses,
            first_report_id,
            first_at: now_ms,
            first_repeat_at: None,
            last_at: now_ms,
            repeats: 0,
        });
        true
    }

    /// A verified `name_not_found` note (§B.22 point 9), collapsed like a denial: the first lookup
    /// of a device key, name and session queues its row at once and opens a window; a repeat
    /// within the window only counts. When every name window is open and none is due, the note is
    /// dropped and counted instead. Returns true when a row was queued, false for a repeat or a
    /// dropped note.
    pub fn name_not_found(
        &mut self,
        device_public_key: &str,
        session_digest: Option<&str>,
        name: &str,
        domain: &str,
        assigned_vpn_ip: Option<&str>,
        now_ms: i64,
    ) -> bool {
        let same = |h: &HeldName| {
            h.device_public_key == device_public_key
                && h.name == name
                && h.session_digest.as_deref() == session_digest
        };
        if let Some(index) = self.held_names.iter().position(same)
            && window_due(
                self.held_names[index].first_at,
                self.held_names[index].last_at,
                now_ms,
            )
        {
            let held = self.held_names.remove(index);
            self.close_name_window(held, now_ms);
        }
        if let Some(held) = self.held_names.iter_mut().find(|h| same(h)) {
            held.repeats += 1;
            held.first_repeat_at.get_or_insert(now_ms);
            held.last_at = now_ms;
            self.mark(Change::Deferred);
            return false;
        }
        // A pool of their own (§B.22 point 9): when every name window is open, those already due
        // close first; if none is, this note is dropped and counted. An open window is never
        // closed early, and a denial window is never touched.
        if self.held_names.len() >= MAX_HELD_NAMES {
            self.close_due_name_windows(now_ms);
        }
        if self.held_names.len() >= MAX_HELD_NAMES {
            self.unlogged_dropped_notes += 1;
            self.mark(Change::Deferred);
            return false;
        }
        let first = ConnectionEvent {
            name: Some(name.to_string()),
            domain: Some(domain.to_string()),
            first_at: Some(now_ms),
            last_at: Some(now_ms),
            count: Some(1),
            addresses: name_addresses(assigned_vpn_ip.map(str::to_string)),
            ..report(Kind::NameNotFound, None, device_public_key, session_digest)
        };
        let first_report_id = first.report_id.clone();
        self.push_name_report(first, now_ms);
        self.held_names.push(HeldName {
            device_public_key: device_public_key.to_string(),
            session_digest: session_digest.map(str::to_string),
            name: name.to_string(),
            domain: domain.to_string(),
            assigned_vpn_ip: assigned_vpn_ip.map(str::to_string),
            first_report_id,
            first_at: now_ms,
            first_repeat_at: None,
            last_at: now_ms,
            repeats: 0,
        });
        true
    }

    /// Closes every denial and `name_not_found` window that is due, queuing a follow-up row for
    /// those with repeats. Returns how many windows closed.
    pub fn close_due_windows(&mut self, now_ms: i64) -> usize {
        self.close_due_denial_windows(now_ms) + self.close_due_name_windows(now_ms)
    }

    /// Closes every denial window that is due. Returns how many closed.
    fn close_due_denial_windows(&mut self, now_ms: i64) -> usize {
        let (due, kept): (Vec<HeldDenial>, Vec<HeldDenial>) = std::mem::take(&mut self.held)
            .into_iter()
            .partition(|held| window_due(held.first_at, held.last_at, now_ms));
        self.held = kept;
        let closed = due.len();
        for held in due {
            self.close_window(held, now_ms);
        }
        closed
    }

    /// Closes every `name_not_found` window that is due. Returns how many closed.
    fn close_due_name_windows(&mut self, now_ms: i64) -> usize {
        let (due, kept): (Vec<HeldName>, Vec<HeldName>) = std::mem::take(&mut self.held_names)
            .into_iter()
            .partition(|held| window_due(held.first_at, held.last_at, now_ms));
        self.held_names = kept;
        let closed = due.len();
        for held in due {
            self.close_name_window(held, now_ms);
        }
        closed
    }

    /// Ends every open connection `observe` gives an observation for, with that observation and
    /// the number of flows the end closed, and queues what each one reports (§B.22 points 2 and 5).
    ///
    /// The open list stays in place while the ends are queued (TT-2250 review): queueing an end
    /// can overflow the queue and drop an establishment, and `unreport` must then find that
    /// connection - ending in this heartbeat or not - to mark it unreported.
    pub fn end_connections(
        &mut self,
        at_ms: i64,
        mut observe: impl FnMut(&OpenConnection) -> Option<(Observation, usize)>,
    ) -> Vec<EndedConnection> {
        let observed: Vec<(String, Observation, usize)> = self
            .open
            .iter()
            .filter_map(|connection| {
                observe(connection).map(|(observation, flows_ended)| {
                    (connection.connection_id.clone(), observation, flows_ended)
                })
            })
            .collect();
        if observed.is_empty() {
            return Vec::new();
        }
        let mut ended = Vec::with_capacity(observed.len());
        for (connection_id, observation, flows_ended) in observed {
            // Read afresh: an earlier end in this loop may have left it unreported.
            let Some(connection) = self
                .open
                .iter()
                .find(|c| c.connection_id == connection_id)
                .cloned()
            else {
                continue;
            };
            let report_id = self.queue_end(&connection, observation, flows_ended, at_ms);
            ended.push(EndedConnection {
                connection_id: connection.connection_id,
                gateway_id: connection.gateway_id,
                device_public_key: connection.device_public_key,
                observation,
                report_id,
            });
        }
        let ended_ids: HashSet<&str> = ended.iter().map(|c| c.connection_id.as_str()).collect();
        self.open
            .retain(|c| !ended_ids.contains(c.connection_id.as_str()));
        // A later end's overflow may have dropped an end queued here or made it notice-only under
        // a new id; the local audit log names the report actually queued.
        for connection in &mut ended {
            if connection.report_id.is_some() {
                connection.report_id = self
                    .queue
                    .iter()
                    .find(|e| {
                        e.kind == Kind::Ended
                            && e.connection_id.as_deref() == Some(connection.connection_id.as_str())
                    })
                    .map(|e| e.report_id.clone());
            }
        }
        self.mark(Change::Prompt);
        ended
    }

    /// A removal ended flows of a device that has no open connection here (its flow was admitted
    /// while the connection was still being opened): the notice still needs its end, so a
    /// notice-only removal end is queued (§B.22 point 5). Returns its report id.
    pub fn notice_only_end(
        &mut self,
        gateway_id: &str,
        device_public_key: &str,
        user_id: &str,
        observation: Observation,
        flows_ended: usize,
        at_ms: i64,
    ) -> String {
        let end = ConnectionEvent {
            user_id: Some(user_id.to_string()),
            at: Some(at_ms),
            observation: Some(observation),
            flows_ended: Some(flows_ended),
            notice_only: Some(true),
            ..event(Kind::Ended, gateway_id, device_public_key, None)
        };
        let report_id = end.report_id.clone();
        self.push(end, at_ms);
        report_id
    }

    /// At start: every connection still open ends as `connector_restart` at the start time, and
    /// every held denial and `name_not_found` window closes (§B.22 points 2, 3 and 9).
    pub fn restart(&mut self, now_ms: i64) -> Vec<EndedConnection> {
        let ended = self.end_connections(now_ms, |_| Some((Observation::ConnectorRestart, 0)));
        for held in std::mem::take(&mut self.held) {
            self.close_window(held, now_ms);
        }
        for held in std::mem::take(&mut self.held_names) {
            self.close_name_window(held, now_ms);
        }
        ended
    }

    /// The reports to send on the next heartbeat, after dropping those past the retention
    /// (§B.22 point 5). Order: notice-only ends, then removal ends (each right after its own
    /// establishment when that is still queued), then everything else but `name_not_found` in
    /// queue order, and last the `name_not_found` reports in queue order, in the places left. An
    /// end is sent only after its establishment was accepted, or in the same batch right after it.
    ///
    /// `name_not_found` reports go last (TT-4171 review): they are the least important, dropped
    /// first when the queue is full, and a burst of them must not hold back denials, establishments
    /// and ends for the length of their backlog. The heartbeat cuts a batch from its end to fit the
    /// body limit, so they are also the first to wait for the next heartbeat.
    pub fn batch(&mut self, now_ms: i64) -> Batch {
        self.drop_expired(now_ms);
        if self.frozen_lost.is_none()
            && let Some(lost) = self.lost.take()
        {
            self.frozen_lost = Some(LostReport {
                report_id: new_report_id(),
                count: lost.count,
                first_at: lost.first_at,
                last_at: lost.last_at,
            });
            self.mark(Change::Prompt);
        }

        let establishment_index: HashMap<&str, usize> = self
            .queue
            .iter()
            .enumerate()
            .filter(|(_, e)| e.kind == Kind::Established)
            .filter_map(|(index, e)| e.connection_id.as_deref().map(|id| (id, index)))
            .collect();
        let mut taken: Vec<usize> = Vec::new();
        let mut is_taken = HashSet::new();
        let mut take = |index: usize, taken: &mut Vec<usize>| {
            if is_taken.insert(index) {
                taken.push(index);
            }
        };

        // Notice-only ends need no establishment.
        for (index, event) in self.queue.iter().enumerate() {
            if taken.len() >= MAX_PER_HEARTBEAT {
                break;
            }
            if event.notice_only == Some(true) {
                take(index, &mut taken);
            }
        }
        // Removal ends, each after its establishment when that is still queued.
        for (index, event) in self.queue.iter().enumerate() {
            if !event.is_removal_end() || event.notice_only == Some(true) {
                continue;
            }
            let establishment = event
                .connection_id
                .as_deref()
                .and_then(|id| establishment_index.get(id).copied());
            let needed = if establishment.is_some_and(|e| !taken.contains(&e)) {
                2
            } else {
                1
            };
            if taken.len() + needed > MAX_PER_HEARTBEAT {
                break;
            }
            if let Some(establishment) = establishment {
                take(establishment, &mut taken);
            }
            take(index, &mut taken);
        }
        // Everything else, in queue order: `name_not_found` reports only in the places left.
        for (index, event) in self
            .queue
            .iter()
            .enumerate()
            .filter(|(_, e)| e.kind != Kind::NameNotFound)
            .chain(
                self.queue
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| e.kind == Kind::NameNotFound),
            )
        {
            if taken.len() >= MAX_PER_HEARTBEAT {
                break;
            }
            if taken.contains(&index) {
                continue;
            }
            if event.kind == Kind::Ended
                && let Some(establishment) = event
                    .connection_id
                    .as_deref()
                    .and_then(|id| establishment_index.get(id).copied())
                && !taken.contains(&establishment)
            {
                continue;
            }
            // A follow-up (denial or `name_not_found`) goes only after its first row was answered,
            // or in the same batch right after it, so the Portal can link the two.
            if let Some(first) = event.repeat_of.as_deref()
                && let Some(first_index) = self.queue.iter().position(|e| e.report_id == first)
                && !taken.contains(&first_index)
            {
                continue;
            }
            take(index, &mut taken);
        }

        Batch {
            events: taken
                .iter()
                .map(|&index| self.queue[index].clone())
                .collect(),
            lost: self.frozen_lost.clone(),
        }
    }

    /// Applies the Portal's result for each report `sent` carried (§B.22 point 6): `accepted` and
    /// `rejected` remove it, anything else (`retry`, no result, an unknown value) keeps it. A
    /// result for a report that was not sent is ignored.
    pub fn apply_results(
        &mut self,
        sent: &Batch,
        results: &HashMap<String, String>,
    ) -> ResultsApplied {
        let mut applied = ResultsApplied::default();
        let is_final = |id: &str| {
            matches!(
                results.get(id).map(String::as_str),
                Some("accepted" | "rejected")
            )
        };
        // An end sent with its establishment counts only once the establishment has a final
        // result: until then the Portal could not place the end, whatever it answered for it.
        let undecided_establishments: HashSet<String> = sent
            .events
            .iter()
            .filter(|e| e.kind == Kind::Established && !is_final(&e.report_id))
            .filter_map(|e| e.connection_id.clone())
            .collect();
        for event in &sent.events {
            if event.kind == Kind::Ended
                && event.notice_only != Some(true)
                && event
                    .connection_id
                    .as_ref()
                    .is_some_and(|id| undecided_establishments.contains(id))
            {
                continue;
            }
            let Some(result) = results.get(&event.report_id).map(String::as_str) else {
                continue;
            };
            let accepted = match result {
                "accepted" => true,
                "rejected" => false,
                _ => continue,
            };
            let Some(index) = self
                .queue
                .iter()
                .position(|e| e.report_id == event.report_id)
            else {
                continue;
            };
            let event = self.queue.remove(index);
            self.mark(Change::Prompt);
            if !accepted {
                applied.rejected.push(event.report_id.clone());
            }
            if event.kind == Kind::Established
                && let Some(connection_id) = event.connection_id.as_deref()
            {
                if accepted {
                    if let Some(open) = self
                        .open
                        .iter_mut()
                        .find(|c| c.connection_id == connection_id)
                    {
                        open.establishment = Establishment::Accepted;
                    }
                } else {
                    self.unreport(connection_id, None);
                }
            }
        }
        if let (Some(lost), Some(frozen)) = (&sent.lost, &self.frozen_lost)
            && lost.report_id == frozen.report_id
            && matches!(
                results.get(&lost.report_id).map(String::as_str),
                Some("accepted" | "rejected")
            )
        {
            self.frozen_lost = None;
            self.mark(Change::Prompt);
        }
        applied
    }

    /// A closed window with repeats gets its follow-up row; one without repeats needs none.
    fn close_window(&mut self, held: HeldDenial, now_ms: i64) {
        self.mark(Change::Prompt);
        if held.repeats == 0 {
            return;
        }
        self.push(
            ConnectionEvent {
                reason: Some(held.reason),
                // The repeats' own first time (§B.22 point 3). A window saved before the field
                // existed does not know it, so it is left out rather than guessed (SIEM spec §9.1a).
                first_at: held.first_repeat_at,
                last_at: Some(held.last_at),
                count: Some(held.repeats),
                repeat_of: Some(held.first_report_id),
                addresses: held.addresses,
                ..event(
                    Kind::Denied,
                    &held.gateway_id,
                    &held.device_public_key,
                    held.session_digest.as_deref(),
                )
            },
            now_ms,
        );
    }

    /// A closed `name_not_found` window with repeats gets its follow-up row (§B.22 point 9).
    fn close_name_window(&mut self, held: HeldName, now_ms: i64) {
        self.mark(Change::Prompt);
        if held.repeats == 0 {
            return;
        }
        self.push_name_report(
            ConnectionEvent {
                name: Some(held.name),
                domain: Some(held.domain),
                addresses: name_addresses(held.assigned_vpn_ip),
                first_at: held.first_repeat_at,
                last_at: Some(held.last_at),
                count: Some(held.repeats),
                repeat_of: Some(held.first_report_id),
                ..report(
                    Kind::NameNotFound,
                    None,
                    &held.device_public_key,
                    held.session_digest.as_deref(),
                )
            },
            now_ms,
        );
    }

    /// Queues a `name_not_found` row and, when it stayed in the queue, notes it for the local
    /// audit log. A full queue drops these first, oldest first, so a new row is dropped itself only
    /// when it is the only one: it was then never reported.
    fn push_name_report(&mut self, event: ConnectionEvent, now_ms: i64) {
        let report_id = event.report_id.clone();
        self.push(event, now_ms);
        if self.queue.last().is_some_and(|e| e.report_id == report_id) {
            self.unlogged_name_reports.push(report_id);
            // Bounded like the queue, should the audit log stay unwritable for long.
            if self.unlogged_name_reports.len() > MAX_QUEUED {
                self.unlogged_name_reports.remove(0);
            }
        }
    }

    /// Queues what an ended connection reports, returning the report's id.
    fn queue_end(
        &mut self,
        connection: &OpenConnection,
        observation: Observation,
        flows_ended: usize,
        at_ms: i64,
    ) -> Option<String> {
        let notice_only = match connection.establishment {
            Establishment::Pending | Establishment::Accepted => false,
            // Its establishment never reached the Portal: only a removal still reports, for the notice.
            Establishment::Unreported if observation.is_removal() => true,
            Establishment::Unreported => return None,
        };
        let report_id = new_report_id();
        self.push(
            ConnectionEvent {
                report_id: report_id.clone(),
                connection_id: Some(connection.connection_id.clone()),
                user_id: Some(connection.user_id.clone()),
                at: Some(at_ms),
                observation: Some(observation),
                flows_ended: observation.is_removal().then_some(flows_ended),
                notice_only: notice_only.then_some(true),
                ..event(
                    Kind::Ended,
                    &connection.gateway_id,
                    &connection.device_public_key,
                    connection.session_digest.as_deref(),
                )
            },
            at_ms,
        );
        Some(report_id)
    }

    /// An establishment was rejected or dropped: the connection, if still open, reports nothing
    /// more; a queued removal end becomes notice-only, any other queued end is dropped (and counted
    /// as lost when `lost_at` is given).
    fn unreport(&mut self, connection_id: &str, lost_at: Option<i64>) {
        if let Some(open) = self
            .open
            .iter_mut()
            .find(|c| c.connection_id == connection_id)
        {
            open.establishment = Establishment::Unreported;
        }
        self.mark(Change::Prompt);
        let mut dropped = 0;
        self.queue.retain_mut(|event| {
            if event.kind != Kind::Ended || event.connection_id.as_deref() != Some(connection_id) {
                return true;
            }
            if event.is_removal_end() {
                // A new id: the Portal keeps its final result per report_id, so the notice-only end
                // must not reuse the id of an end it has already answered.
                if event.notice_only != Some(true) {
                    event.notice_only = Some(true);
                    event.report_id = new_report_id();
                }
                true
            } else {
                dropped += 1;
                false
            }
        });
        if let Some(now_ms) = lost_at {
            self.count_lost(dropped, now_ms);
        }
    }

    fn push(&mut self, event: ConnectionEvent, now_ms: i64) {
        self.mark(Change::Prompt);
        self.queue.push(event);
        while self.queue.len() > MAX_QUEUED {
            self.drop_one_for_room(now_ms);
        }
    }

    /// Over the limit: the oldest `name_not_found` report first, then the oldest denial, then the
    /// oldest establishment with its end (§B.22 points 5 and 9).
    fn drop_one_for_room(&mut self, now_ms: i64) {
        if let Some(index) = self.queue.iter().position(|e| e.kind == Kind::NameNotFound) {
            self.queue.remove(index);
            self.count_lost(1, now_ms);
            return;
        }
        if let Some(index) = self.queue.iter().position(|e| e.kind == Kind::Denied) {
            self.queue.remove(index);
            self.count_lost(1, now_ms);
            return;
        }
        if let Some(index) = self.queue.iter().position(|e| e.kind == Kind::Established) {
            let event = self.queue.remove(index);
            self.count_lost(1, now_ms);
            if let Some(connection_id) = event.connection_id.as_deref() {
                self.unreport(connection_id, Some(now_ms));
            }
            return;
        }
        // Only ends left: the oldest.
        self.queue.remove(0);
        self.count_lost(1, now_ms);
    }

    fn drop_expired(&mut self, now_ms: i64) {
        let mut dropped = 0;
        let mut unreported = Vec::new();
        self.queue.retain(|e| {
            if now_ms - e.time() < RETENTION_MS {
                return true;
            }
            dropped += 1;
            if e.kind == Kind::Established
                && let Some(connection_id) = &e.connection_id
            {
                unreported.push(connection_id.clone());
            }
            false
        });
        self.count_lost(dropped, now_ms);
        for connection_id in unreported {
            self.unreport(&connection_id, Some(now_ms));
        }
    }

    fn count_lost(&mut self, count: u64, now_ms: i64) {
        if count == 0 {
            return;
        }
        let lost = self.lost.get_or_insert(LostCounter {
            count: 0,
            first_at: now_ms,
            last_at: now_ms,
        });
        lost.count += count;
        lost.last_at = now_ms;
        self.unlogged_drops += count;
        self.mark(Change::Prompt);
    }

    /// The drops not yet written to the local audit log, now taken.
    fn take_unlogged_drops(&mut self) -> u64 {
        let drops = std::mem::take(&mut self.unlogged_drops);
        if drops > 0 {
            self.mark(Change::Prompt);
        }
        drops
    }

    /// The `name_not_found` reports not yet written to the local audit log, oldest first. They stay
    /// until [`State::name_reports_logged`] is told their entries are written.
    fn unlogged_name_reports(&self) -> Vec<String> {
        self.unlogged_name_reports.clone()
    }

    /// The local audit log now counts `count` of the dropped notes.
    fn dropped_notes_logged(&mut self, count: u64) {
        if count > 0 {
            self.unlogged_dropped_notes = self.unlogged_dropped_notes.saturating_sub(count);
            self.mark(Change::Prompt);
        }
    }

    /// The local audit log now holds an entry for each of `ids`.
    fn name_reports_logged(&mut self, ids: &[String]) {
        let before = self.unlogged_name_reports.len();
        self.unlogged_name_reports.retain(|id| !ids.contains(id));
        if self.unlogged_name_reports.len() != before {
            self.mark(Change::Prompt);
        }
    }
}

/// Whether a window (denial or `name_not_found`) is due to close: no repeat for the quiet period,
/// or the maximum period since its first row.
fn window_due(first_at: i64, last_at: i64, now_ms: i64) -> bool {
    now_ms - last_at >= DENIAL_QUIET_MS || now_ms - first_at >= DENIAL_MAX_MS
}

/// A report about a gateway (every kind but `name_not_found`).
fn event(
    kind: Kind,
    gateway_id: &str,
    device_public_key: &str,
    session_digest: Option<&str>,
) -> ConnectionEvent {
    report(kind, Some(gateway_id), device_public_key, session_digest)
}

/// A `name_not_found` report's only address: the first lookup's assigned VPN IP (TT-4234). The name
/// is no gateway, so no gateway or internal address.
fn name_addresses(assigned_vpn_ip: Option<String>) -> Addresses {
    Addresses {
        assigned_vpn_ip,
        ..Addresses::default()
    }
}

fn report(
    kind: Kind,
    gateway_id: Option<&str>,
    device_public_key: &str,
    session_digest: Option<&str>,
) -> ConnectionEvent {
    ConnectionEvent {
        report_id: new_report_id(),
        kind,
        gateway_id: gateway_id.map(str::to_string),
        device_public_key: device_public_key.to_string(),
        session_digest: session_digest.map(str::to_string),
        connection_id: None,
        user_id: None,
        at: None,
        observation: None,
        flows_ended: None,
        notice_only: None,
        reason: None,
        first_at: None,
        last_at: None,
        count: None,
        repeat_of: None,
        addresses: Addresses::default(),
        name: None,
        domain: None,
    }
}

/// [`State`] behind a lock, kept in its file by a background writer.
pub struct ConnectionEvents {
    path: PathBuf,
    // A std mutex, never held across an await: every caller only changes memory under it.
    inner: Mutex<Inner>,
    /// Wakes the writer: a prompt change, or a new deadline for a deferred one.
    wake: Notify,
    /// One file write at a time. A snapshot is taken only once this is held, so the file is never
    /// replaced by an older snapshot than the one it holds.
    writing: tokio::sync::Mutex<()>,
    /// One writer of `name_not_found_reported` entries at a time, so the poll loop's background
    /// write and the heartbeat's never log the same report twice.
    name_audit: tokio::sync::Mutex<()>,
}

struct Inner {
    state: State,
    /// Bumped by every change; `saved` is the generation the file holds.
    generation: u64,
    saved: u64,
    /// A change the writer must save at once.
    prompt: bool,
    /// When unsaved deferred changes (or a failed write) must be written at the latest.
    due: Option<Instant>,
}

impl ConnectionEvents {
    /// Reads the state a previous run left. A missing file is the first run; an unreadable or
    /// corrupt one is logged and treated as empty, since no access decision depends on it.
    pub async fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let state = match tokio::fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice::<State>(&bytes).unwrap_or_else(|error| {
                warn!(%error, path = %path.display(), "connection-event state file is corrupt - starting empty");
                State::default()
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(error) => {
                warn!(%error, path = %path.display(), "could not read the connection-event state file - starting empty");
                State::default()
            }
        };
        Self {
            path,
            inner: Mutex::new(Inner {
                state,
                generation: 0,
                saved: 0,
                prompt: false,
                due: None,
            }),
            wake: Notify::new(),
            writing: tokio::sync::Mutex::new(()),
            name_audit: tokio::sync::Mutex::new(()),
        }
    }

    /// See [`State::restart`]; called once at start.
    pub fn restart(&self, now_ms: i64) -> Vec<EndedConnection> {
        self.update(|state| state.restart(now_ms))
    }

    /// See [`State::flow_admitted`]. Memory only: the writer saves a new connection at once, in
    /// the background, so the admission's reply never waits for the disk (TT-2514).
    pub fn flow_admitted(&self, flow: &ConnectionFlow, now_ms: i64) -> Option<String> {
        self.update(|state| state.flow_admitted(flow, now_ms))
    }

    /// See [`State::address_connection`]. Asked before the flow-table lock is taken, never under it.
    pub fn address_connection(
        &self,
        gateway_id: &str,
        device_public_key: &str,
        session_digest: Option<&str>,
        rule: RuleKey,
    ) -> Option<RuleKey> {
        self.lock()
            .state
            .address_connection(gateway_id, device_public_key, session_digest, rule)
    }

    /// See [`State::port_not_open`]. Memory only, like [`ConnectionEvents::denied`].
    pub fn port_not_open(
        &self,
        gateway_id: &str,
        device_public_key: &str,
        session_digest: Option<&str>,
        addresses: Addresses,
        now_ms: i64,
    ) {
        self.update(|state| {
            state.port_not_open(
                gateway_id,
                device_public_key,
                session_digest,
                addresses,
                now_ms,
            )
        });
    }

    /// See [`State::not_entitled`]. Memory only, as [`ConnectionEvents::denied`].
    pub fn not_entitled(
        &self,
        gateway_id: &str,
        device_public_key: &str,
        session_digest: Option<&str>,
        addresses: Addresses,
        now_ms: i64,
    ) {
        self.update(|state| {
            state.not_entitled(
                gateway_id,
                device_public_key,
                session_digest,
                addresses,
                now_ms,
            )
        });
    }

    /// See [`State::denied`]. Memory only: the writer saves a first denial at once and a repeat
    /// within [`REPEAT_FLUSH`] (§B.22 point 5).
    pub fn denied(
        &self,
        gateway_id: &str,
        device_public_key: &str,
        session_digest: Option<&str>,
        reason: &str,
        now_ms: i64,
    ) {
        self.update(|state| {
            state.denied(
                gateway_id,
                device_public_key,
                session_digest,
                reason,
                now_ms,
            )
        });
    }

    /// See [`State::name_not_found`]. Memory only: the writer saves a first row at once and a
    /// repeat within [`REPEAT_FLUSH`], as for a denial.
    pub fn name_not_found(
        &self,
        device_public_key: &str,
        session_digest: Option<&str>,
        name: &str,
        domain: &str,
        assigned_vpn_ip: Option<&str>,
        now_ms: i64,
    ) -> bool {
        self.update(|state| {
            state.name_not_found(
                device_public_key,
                session_digest,
                name,
                domain,
                assigned_vpn_ip,
                now_ms,
            )
        })
    }

    /// See [`State::notice_only_end`].
    pub fn notice_only_end(
        &self,
        gateway_id: &str,
        device_public_key: &str,
        user_id: &str,
        observation: Observation,
        flows_ended: usize,
        at_ms: i64,
    ) -> String {
        self.update(|state| {
            state.notice_only_end(
                gateway_id,
                device_public_key,
                user_id,
                observation,
                flows_ended,
                at_ms,
            )
        })
    }

    /// See [`State::end_connections`].
    pub fn end_connections(
        &self,
        at_ms: i64,
        observe: impl FnMut(&OpenConnection) -> Option<(Observation, usize)>,
    ) -> Vec<EndedConnection> {
        self.update(|state| state.end_connections(at_ms, observe))
    }

    /// Closes due windows, then returns what the next heartbeat sends.
    pub fn batch(&self, now_ms: i64) -> Batch {
        self.update(|state| {
            state.close_due_windows(now_ms);
            state.batch(now_ms)
        })
    }

    /// The drops since the last call, for the local audit log.
    pub fn take_unlogged_drops(&self) -> u64 {
        self.update(State::take_unlogged_drops)
    }

    /// See [`State::unlogged_name_reports`]. Hold [`ConnectionEvents::name_audit`] while writing them.
    pub fn unlogged_name_reports(&self) -> Vec<String> {
        self.lock().state.unlogged_name_reports()
    }

    /// See [`State::name_reports_logged`].
    pub fn name_reports_logged(&self, ids: &[String]) {
        self.update(|state| state.name_reports_logged(ids));
    }

    /// The `name_not_found` notes dropped and not yet counted in the local audit log. Hold
    /// [`ConnectionEvents::name_audit`] while writing them.
    pub fn unlogged_dropped_notes(&self) -> u64 {
        self.lock().state.unlogged_dropped_notes
    }

    /// See [`State::dropped_notes_logged`].
    pub fn dropped_notes_logged(&self, count: u64) {
        self.update(|state| state.dropped_notes_logged(count));
    }

    /// Held by the one writer of `name_not_found_reported` entries.
    pub async fn name_audit(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.name_audit.lock().await
    }

    /// See [`State::apply_results`].
    pub fn apply_results(&self, sent: &Batch, results: &HashMap<String, String>) -> ResultsApplied {
        self.update(|state| state.apply_results(sent, results))
    }

    /// Saves whatever is not saved yet and returns once it is written; for a graceful shutdown.
    pub async fn flush(&self) {
        self.save().await;
    }

    /// The background writer: saves a prompt change at once and deferred changes once due. Runs
    /// for the life of the process.
    pub async fn run_writer(&self) {
        loop {
            let (ready, due) = {
                let inner = self.lock();
                (
                    inner.prompt || inner.due.is_some_and(|due| due <= Instant::now()),
                    inner.due,
                )
            };
            if ready {
                self.save().await;
                continue;
            }
            // A wake that comes between the check above and this wait is kept by `Notify`.
            match due {
                Some(due) => {
                    tokio::select! {
                        _ = self.wake.notified() => {}
                        _ = tokio::time::sleep_until(due) => {}
                    }
                }
                None => self.wake.notified().await,
            }
        }
    }

    /// Applies `change` to the state in memory and tells the writer what it changed.
    fn update<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        let mut inner = self.lock();
        let result = change(&mut inner.state);
        let wake = match inner.state.take_change() {
            Change::None => false,
            Change::Deferred => {
                inner.generation += 1;
                // Only a new deadline needs the writer's attention; an existing one stands.
                let new_deadline = inner.due.is_none();
                if new_deadline {
                    inner.due = Some(Instant::now() + REPEAT_FLUSH);
                }
                new_deadline
            }
            Change::Prompt => {
                inner.generation += 1;
                inner.prompt = true;
                true
            }
        };
        drop(inner);
        if wake {
            self.wake.notify_one();
        }
        result
    }

    /// Writes one consistent snapshot of the whole state, serialised under the lock and written
    /// after it is released, so an establishment and the queue never get out of step in the file
    /// (§B.22 point 5) and no caller waits for the disk.
    ///
    /// The whole state is serialised under the lock: with a full queue (10,000 reports, a few MB)
    /// that holds admissions for milliseconds per save, which is bounded (one save at a time) and
    /// far less than the disk write the admission used to wait for.
    async fn save(&self) {
        let _writing = self.writing.lock().await;
        let (bytes, generation) = {
            let mut inner = self.lock();
            inner.prompt = false;
            if inner.generation == inner.saved {
                inner.due = None;
                return;
            }
            match serde_json::to_vec(&inner.state) {
                Ok(bytes) => (bytes, inner.generation),
                Err(error) => {
                    warn!(%error, "failed to serialize the connection-event state - kept in memory only");
                    inner.due = Some(Instant::now() + REPEAT_FLUSH);
                    return;
                }
            }
        };
        let written = crate::state_file::write_atomically(&self.path, &bytes).await;
        let mut inner = self.lock();
        match written {
            Ok(()) => {
                inner.saved = generation;
                // Changes made while this was written keep their own deadline or wake.
                if inner.generation == generation {
                    inner.due = None;
                }
            }
            Err(error) => {
                warn!(error = %format!("{error:#}"), "failed to save the connection-event state - kept in memory, retrying");
                let retry = Instant::now() + REPEAT_FLUSH;
                inner.due = Some(inner.due.map_or(retry, |due| due.min(retry)));
            }
        }
    }

    /// The state is plain data, so a panic elsewhere while the lock was held leaves nothing half
    /// done that matters more than keeping admissions answered: a poisoned lock is taken as is.
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_700_000_000_000;

    fn results(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// A flow of `user-1` on `node`, keyed by `rule` (`None`: no dialled identity).
    fn flow(
        gateway: &str,
        device: &str,
        digest: Option<&str>,
        rule: Option<RuleKey>,
        node: &str,
    ) -> ConnectionFlow {
        ConnectionFlow {
            key: ConnectionKey {
                gateway_id: gateway.to_string(),
                device_public_key: device.to_string(),
                session_digest: digest.map(str::to_string),
                rule,
            },
            user_id: "user-1".to_string(),
            node_id: node.to_string(),
            addresses: Addresses::default(),
        }
    }

    fn admit(
        state: &mut State,
        gateway: &str,
        device: &str,
        digest: Option<&str>,
        at: i64,
    ) -> Option<String> {
        state.flow_admitted(&flow(gateway, device, digest, None, "node-1"), at)
    }

    fn rule_key(transport: &str, external_port: u16) -> RuleKey {
        RuleKey {
            transport: transport.to_string(),
            external_port,
            internal_address: None,
        }
    }

    #[test]
    fn the_first_flow_of_a_key_establishes_a_connection_and_further_flows_do_not() {
        let mut state = State::default();
        assert!(admit(&mut state, "gw-1", "dev-A", Some("d1"), T0).is_some());
        assert!(admit(&mut state, "gw-1", "dev-A", Some("d1"), T0 + 1).is_none());
        assert_eq!(state.queued().len(), 1);
        let established = &state.queued()[0];
        assert_eq!(established.kind, Kind::Established);
        assert_eq!(established.user_id.as_deref(), Some("user-1"));
        assert_eq!(established.at, Some(T0));
        assert_eq!(established.session_digest.as_deref(), Some("d1"));
    }

    #[test]
    fn another_session_or_gateway_is_another_connection() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", Some("d1"), T0);
        admit(&mut state, "gw-1", "dev-A", Some("d2"), T0);
        admit(&mut state, "gw-2", "dev-A", Some("d1"), T0);
        assert_eq!(state.open_connections().len(), 3);
    }

    #[test]
    fn an_end_carries_the_connection_id_and_a_new_flow_after_it_is_a_new_connection() {
        let mut state = State::default();
        let id = admit(&mut state, "gw-1", "dev-A", Some("d1"), T0).unwrap();
        let ended = state.end_connections(T0 + 5, |_| Some((Observation::SessionEnded, 0)));
        assert_eq!(ended.len(), 1);
        let end = state.queued().last().unwrap();
        assert_eq!(end.kind, Kind::Ended);
        assert_eq!(end.connection_id.as_deref(), Some(id.as_str()));
        assert_eq!(end.observation, Some(Observation::SessionEnded));
        assert_eq!(
            end.flows_ended, None,
            "only a removal end carries flows_ended"
        );
        let again = admit(&mut state, "gw-1", "dev-A", Some("d1"), T0 + 6).unwrap();
        assert_ne!(again, id);
    }

    #[test]
    fn a_removal_end_carries_the_flows_it_closed() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", Some("d1"), T0);
        state.end_connections(T0 + 5, |_| Some((Observation::EntitlementRemoved, 3)));
        assert_eq!(state.queued().last().unwrap().flows_ended, Some(3));
    }

    #[test]
    fn the_first_denial_is_queued_at_once_and_its_repeats_in_one_follow_up_row() {
        let mut state = State::default();
        assert!(state.denied("gw-1", "dev-A", Some("d1"), "not_entitled", T0));
        assert_eq!(
            state.queued().len(),
            1,
            "the first row is written straight away"
        );
        let first = state.queued()[0].clone();
        assert_eq!(
            (
                first.count,
                first.first_at,
                first.last_at,
                first.repeat_of.clone()
            ),
            (Some(1), Some(T0), Some(T0), None)
        );
        assert!(!state.denied("gw-1", "dev-A", Some("d1"), "not_entitled", T0 + 1_000));
        assert!(!state.denied("gw-1", "dev-A", Some("d1"), "not_entitled", T0 + 2_000));
        assert!(
            state.denied("gw-1", "dev-A", Some("d1"), "unknown_gateway", T0),
            "another reason is another window"
        );
        assert!(
            !state.denied("gw-1", "dev-A", Some("d2"), "not_entitled", T0 + 2_000),
            "another session is the same window"
        );
        assert_eq!(state.queued().len(), 2);
        assert_eq!(state.close_due_windows(T0 + DENIAL_QUIET_MS - 1), 0);
        assert_eq!(state.close_due_windows(T0 + 2_000 + DENIAL_QUIET_MS), 2);
        // Only the window with repeats gets a follow-up row.
        assert_eq!(state.queued().len(), 3);
        let follow_up = state.queued().last().unwrap();
        assert_eq!(
            follow_up.repeat_of.as_deref(),
            Some(first.report_id.as_str())
        );
        assert_eq!(
            (follow_up.count, follow_up.first_at, follow_up.last_at),
            (Some(3), Some(T0 + 1_000), Some(T0 + 2_000)),
            "the follow-up starts at the first repeat, not the first denial (TT-3900)"
        );
        // A repeat after the window starts a new one, with a first row again.
        assert!(state.denied(
            "gw-1",
            "dev-A",
            Some("d1"),
            "not_entitled",
            T0 + 2_000 + DENIAL_QUIET_MS + 1
        ));
        assert_eq!(state.queued().last().unwrap().count, Some(1));
    }

    #[test]
    fn a_denial_that_keeps_repeating_closes_at_its_maximum_period() {
        let mut state = State::default();
        let mut now = T0;
        state.denied("gw-1", "dev-A", None, "not_entitled", now);
        while now + 60_000 < T0 + DENIAL_MAX_MS {
            now += 60_000;
            state.denied("gw-1", "dev-A", None, "not_entitled", now);
            assert_eq!(state.close_due_windows(now), 0);
        }
        now += 60_000;
        assert_eq!(
            now,
            T0 + DENIAL_MAX_MS,
            "the cap counts from the first denial"
        );
        assert_eq!(state.close_due_windows(now), 1);
        let follow_up = state.queued().last().unwrap();
        assert_eq!(
            (follow_up.first_at, follow_up.last_at),
            (Some(T0 + 60_000), Some(now - 60_000)),
            "the follow-up carries the repeats' own first and last time (TT-3900)"
        );
    }

    #[test]
    fn a_window_saved_without_its_first_repeat_time_still_closes() {
        // A held denial written by the previous version has no `first_repeat_at`.
        let mut state: State = serde_json::from_value(serde_json::json!({
            "open": [],
            "queue": [],
            "held": [{
                "gateway_id": "gw-1",
                "device_public_key": "dev-A",
                "session_digest": null,
                "reason": "not_entitled",
                "first_report_id": "r-1",
                "first_at": T0,
                "last_at": T0 + 5_000,
                "repeats": 2
            }],
            "lost": null,
            "frozen_lost": null
        }))
        .expect("the old file shape still loads");
        // The first start after the upgrade closes it, before any new refusal can reach it.
        state.restart(T0 + 6_000);
        let follow_up = state.queued().last().unwrap();
        assert_eq!(
            (follow_up.count, follow_up.first_at, follow_up.last_at),
            (Some(2), None, Some(T0 + 5_000)),
            "the unknown first repeat is left out, not guessed"
        );
        let json = serde_json::to_value(follow_up).unwrap();
        assert!(json.get("first_at").is_none(), "{json}");
    }

    #[test]
    fn the_first_repeat_time_survives_a_save_and_reload() {
        let mut state = State::default();
        state.denied("gw-1", "dev-A", None, "not_entitled", T0);
        state.denied("gw-1", "dev-A", None, "not_entitled", T0 + 1_000);
        state.denied("gw-1", "dev-A", None, "not_entitled", T0 + 2_000);
        let mut reloaded: State =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        reloaded.close_due_windows(T0 + 2_000 + DENIAL_QUIET_MS);
        let follow_up = reloaded.queued().last().unwrap();
        assert_eq!(
            (follow_up.count, follow_up.first_at, follow_up.last_at),
            (Some(2), Some(T0 + 1_000), Some(T0 + 2_000))
        );
    }

    #[test]
    fn a_full_held_list_closes_its_oldest_window_early() {
        let mut state = State::default();
        for i in 0..MAX_HELD_DENIALS {
            state.denied(
                "gw-1",
                &format!("dev-{i}"),
                None,
                "not_entitled",
                T0 + i as i64,
            );
        }
        state.denied("gw-1", "dev-0", None, "not_entitled", T0 + 4_000); // a repeat in the oldest window
        let before = state.queued().len();
        state.denied("gw-1", "dev-new", None, "not_entitled", T0 + 5_000);
        let added: Vec<&ConnectionEvent> = state.queued()[before..].iter().collect();
        assert_eq!(
            added.len(),
            2,
            "the oldest window's follow-up row, then the new first row"
        );
        assert_eq!(
            (
                added[0].device_public_key.as_str(),
                added[0].count,
                added[0].first_at
            ),
            ("dev-0", Some(1), Some(T0 + 4_000)),
            "an early close also carries the repeat's own time"
        );
        assert_eq!(added[1].device_public_key, "dev-new");
    }

    #[test]
    fn a_restart_ends_every_open_connection_and_closes_every_held_denial() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", Some("d1"), T0);
        state.denied("gw-1", "dev-B", None, "not_entitled", T0);
        state.denied("gw-1", "dev-B", None, "not_entitled", T0 + 1);
        let ended = state.restart(T0 + 99);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].observation, Observation::ConnectorRestart);
        assert!(state.open_connections().is_empty());
        let kinds: Vec<Kind> = state.queued().iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![Kind::Established, Kind::Denied, Kind::Ended, Kind::Denied]
        );
        assert_eq!(state.queued()[2].at, Some(T0 + 99));
        assert!(state.queued()[3].repeat_of.is_some());
    }

    #[test]
    fn removal_ends_go_first_right_after_their_own_pending_establishment() {
        let mut state = State::default();
        state.denied("gw-9", "dev-Z", None, "not_entitled", T0);
        admit(&mut state, "gw-1", "dev-A", Some("d1"), T0 + 1);
        admit(&mut state, "gw-2", "dev-B", Some("d1"), T0 + 2);
        state.end_connections(T0 + 3, |c| {
            (c.gateway_id == "gw-2").then_some((Observation::GatewayRemoved, 1))
        });
        let batch = state.batch(T0 + 4);
        let order: Vec<(Kind, &str)> = batch
            .events
            .iter()
            .map(|e| (e.kind, e.gateway_id.as_deref().unwrap_or_default()))
            .collect();
        assert_eq!(
            order,
            vec![
                (Kind::Established, "gw-2"),
                (Kind::Ended, "gw-2"),
                (Kind::Denied, "gw-9"),
                (Kind::Established, "gw-1"),
            ]
        );
    }

    #[test]
    fn an_end_waits_for_its_establishment_when_that_does_not_fit_the_batch() {
        let mut state = State::default();
        for i in 0..MAX_PER_HEARTBEAT {
            admit(&mut state, "gw-1", &format!("dev-{i}"), None, T0);
        }
        admit(&mut state, "gw-1", "dev-last", None, T0);
        state.end_connections(T0 + 1, |c| {
            (c.device_public_key == "dev-last").then_some((Observation::SessionEnded, 0))
        });
        let batch = state.batch(T0 + 2);
        assert_eq!(batch.events.len(), MAX_PER_HEARTBEAT);
        assert!(batch.events.iter().all(|e| e.kind == Kind::Established));
        assert!(
            !batch
                .events
                .iter()
                .any(|e| e.device_public_key == "dev-last")
        );
    }

    #[test]
    fn a_follow_up_waits_for_its_first_denial() {
        let mut state = State::default();
        for i in 0..MAX_PER_HEARTBEAT {
            admit(&mut state, "gw-1", &format!("dev-{i}"), None, T0);
        }
        state.denied("gw-1", "dev-X", None, "not_entitled", T0);
        state.denied("gw-1", "dev-X", None, "not_entitled", T0 + 1);
        state.close_due_windows(T0 + DENIAL_MAX_MS);
        let batch = state.batch(T0 + DENIAL_MAX_MS);
        assert!(
            !batch.events.iter().any(|e| e.kind == Kind::Denied),
            "neither the first nor its follow-up fits"
        );
        let results: HashMap<String, String> = batch
            .events
            .iter()
            .map(|e| (e.report_id.clone(), "accepted".to_string()))
            .collect();
        state.apply_results(&batch, &results);
        let next = state.batch(T0 + DENIAL_MAX_MS + 1);
        let kinds: Vec<Option<u64>> = next.events.iter().map(|e| e.count).collect();
        assert_eq!(
            kinds,
            vec![Some(1), Some(1)],
            "the first denial, then its follow-up"
        );
        assert!(next.events[1].repeat_of.is_some());
    }

    #[test]
    fn a_rejected_establishment_sent_with_its_removal_end_leaves_a_notice_only_end_with_a_new_id() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        state.end_connections(T0 + 1, |_| Some((Observation::EntitlementRemoved, 2)));
        let batch = state.batch(T0 + 2);
        assert_eq!(batch.events.len(), 2);
        let both_rejected: HashMap<String, String> = batch
            .events
            .iter()
            .map(|e| (e.report_id.clone(), "rejected".to_string()))
            .collect();
        state.apply_results(&batch, &both_rejected);
        assert_eq!(state.queued().len(), 1);
        let notice = &state.queued()[0];
        assert_eq!(notice.notice_only, Some(true));
        assert!(batch.events.iter().all(|e| e.report_id != notice.report_id));
    }

    #[test]
    fn an_end_sent_with_an_establishment_that_got_retry_is_kept() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        state.end_connections(T0 + 1, |_| Some((Observation::SessionEnded, 0)));
        let batch = state.batch(T0 + 2);
        let answers = results(&[
            (&batch.events[0].report_id, "retry"),
            (&batch.events[1].report_id, "rejected"),
        ]);
        state.apply_results(&batch, &answers);
        assert_eq!(
            state.queued().len(),
            2,
            "the end waits for its establishment"
        );
    }

    #[test]
    fn a_refusal_after_a_due_window_opens_a_new_one_at_once() {
        let mut state = State::default();
        state.denied("gw-1", "dev-A", None, "not_entitled", T0);
        state.denied("gw-1", "dev-A", None, "not_entitled", T0 + 1);
        // No heartbeat closed the window, but it is due: this refusal is a new first row.
        assert!(state.denied(
            "gw-1",
            "dev-A",
            None,
            "not_entitled",
            T0 + 1 + DENIAL_QUIET_MS
        ));
        let counts: Vec<(Option<u64>, bool)> = state
            .queued()
            .iter()
            .map(|e| (e.count, e.repeat_of.is_some()))
            .collect();
        assert_eq!(
            counts,
            vec![(Some(1), false), (Some(1), true), (Some(1), false)]
        );
    }

    #[test]
    fn a_removal_without_an_open_connection_queues_a_notice_only_end() {
        let mut state = State::default();
        let id = state.notice_only_end(
            "gw-1",
            "dev-A",
            "user-1",
            Observation::EntitlementRemoved,
            1,
            T0,
        );
        let end = &state.queued()[0];
        assert_eq!(
            (end.report_id.as_str(), end.notice_only, end.flows_ended),
            (id.as_str(), Some(true), Some(1))
        );
        assert_eq!(state.batch(T0 + 1).events.len(), 1);
    }

    #[test]
    fn accepted_and_rejected_results_remove_reports_and_retry_keeps_them() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        admit(&mut state, "gw-1", "dev-B", None, T0);
        admit(&mut state, "gw-1", "dev-C", None, T0);
        let batch = state.batch(T0 + 1);
        let ids: Vec<&str> = batch.events.iter().map(|e| e.report_id.as_str()).collect();
        let applied = state.apply_results(
            &batch,
            &results(&[
                (ids[0], "accepted"),
                (ids[1], "rejected"),
                (ids[2], "retry"),
                ("someone-else", "accepted"),
            ]),
        );
        assert_eq!(applied.rejected, vec![ids[1].to_string()]);
        assert_eq!(state.queued().len(), 1);
        assert_eq!(state.queued()[0].report_id, ids[2]);
    }

    #[test]
    fn no_results_keep_every_report() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        let batch = state.batch(T0 + 1);
        state.apply_results(&batch, &HashMap::new());
        assert_eq!(state.queued().len(), 1);
    }

    #[test]
    fn a_rejected_establishment_leaves_the_connection_unreported() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", Some("d1"), T0);
        let batch = state.batch(T0 + 1);
        state.apply_results(
            &batch,
            &results(&[(&batch.events[0].report_id, "rejected")]),
        );
        // Further flows do not establish it again.
        assert!(admit(&mut state, "gw-1", "dev-A", Some("d1"), T0 + 2).is_none());
        assert!(state.queued().is_empty());
        // A session end is dropped silently...
        let ended = state.end_connections(T0 + 3, |_| Some((Observation::SessionEnded, 0)));
        assert_eq!(ended[0].report_id, None);
        assert!(state.queued().is_empty());
        assert_eq!(state.lost_count(), 0, "a rejected report is not lost");
    }

    #[test]
    fn an_unreported_connections_removal_end_is_sent_notice_only_and_first() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", Some("d1"), T0);
        let batch = state.batch(T0 + 1);
        state.apply_results(
            &batch,
            &results(&[(&batch.events[0].report_id, "rejected")]),
        );
        admit(&mut state, "gw-2", "dev-B", None, T0 + 2);
        state.end_connections(T0 + 3, |c| {
            (c.gateway_id == "gw-1").then_some((Observation::EntitlementRemoved, 2))
        });
        let batch = state.batch(T0 + 4);
        assert_eq!(batch.events[0].notice_only, Some(true));
        assert_eq!(batch.events[0].flows_ended, Some(2));
        assert_eq!(batch.events[1].gateway_id.as_deref(), Some("gw-2"));
    }

    #[test]
    fn a_queued_removal_end_becomes_notice_only_when_its_establishment_is_rejected() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        let establishment = state.batch(T0 + 1);
        state.end_connections(T0 + 2, |_| Some((Observation::EntitlementRemoved, 1)));
        state.apply_results(
            &establishment,
            &results(&[(&establishment.events[0].report_id, "rejected")]),
        );
        assert_eq!(state.queued().len(), 1);
        assert_eq!(state.queued()[0].notice_only, Some(true));
    }

    #[test]
    fn reports_past_the_retention_are_dropped_counted_and_frozen_into_one_lost_report() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        state.end_connections(T0 + 1, |_| Some((Observation::SessionEnded, 0)));
        let batch = state.batch(T0 + RETENTION_MS + 2);
        assert!(batch.events.is_empty());
        let lost = batch.lost.clone().expect("a lost report");
        assert_eq!(
            lost.count, 2,
            "the establishment and the end dropped with it"
        );
        // Resent unchanged until the Portal answers it.
        assert_eq!(state.batch(T0 + RETENTION_MS + 3).lost, Some(lost.clone()));
        state.apply_results(&batch, &results(&[(&lost.report_id, "accepted")]));
        assert_eq!(state.batch(T0 + RETENTION_MS + 4).lost, None);
    }

    #[test]
    fn drops_after_freezing_start_a_new_counter() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        let first = state.batch(T0 + RETENTION_MS + 1).lost.unwrap();
        admit(&mut state, "gw-1", "dev-B", None, T0 + 10);
        let resent = state.batch(T0 + RETENTION_MS + 20).lost.unwrap();
        assert_eq!(resent, first, "the frozen report never changes");
        state.apply_results(
            &Batch {
                events: vec![],
                lost: Some(first.clone()),
            },
            &results(&[(&first.report_id, "accepted")]),
        );
        let next = state.batch(T0 + RETENTION_MS + 21).lost.unwrap();
        assert_ne!(next.report_id, first.report_id);
        assert_eq!(next.count, 1);
    }

    #[test]
    fn over_the_limit_denials_are_dropped_before_connections() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        for i in 0..MAX_QUEUED {
            state.denied("gw-1", &format!("dev-{i}"), None, "not_entitled", T0);
            state.close_due_windows(T0 + DENIAL_MAX_MS); // keeps the held list small
        }
        assert_eq!(state.queued().len(), MAX_QUEUED);
        assert_eq!(state.queued()[0].kind, Kind::Established);
        assert_eq!(state.lost_count(), 1);
    }

    #[test]
    fn the_wire_form_leaves_out_fields_a_kind_does_not_have() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        let json = serde_json::to_value(&state.queued()[0]).unwrap();
        let keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut keys = keys;
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "at",
                "connection_id",
                "device_public_key",
                "gateway_id",
                "kind",
                "report_id",
                "user_id"
            ]
        );
        assert_eq!(json["kind"], "established");
    }

    fn name(state: &mut State, device: &str, digest: Option<&str>, name: &str, at: i64) -> bool {
        state.name_not_found(device, digest, name, "acme.internal", None, at)
    }

    #[test]
    fn the_first_name_not_found_is_queued_at_once_and_its_repeats_in_one_follow_up_row() {
        let mut state = State::default();
        assert!(name(
            &mut state,
            "dev-A",
            Some("d1"),
            "crm.acme.internal",
            T0
        ));
        let first = state.queued()[0].clone();
        assert_eq!(
            (
                first.kind,
                first.gateway_id.clone(),
                first.name.as_deref(),
                first.domain.as_deref(),
                first.session_digest.as_deref(),
                first.count,
                first.first_at,
                first.last_at,
                first.repeat_of.clone()
            ),
            (
                Kind::NameNotFound,
                None,
                Some("crm.acme.internal"),
                Some("acme.internal"),
                Some("d1"),
                Some(1),
                Some(T0),
                Some(T0),
                None
            )
        );
        assert!(!name(
            &mut state,
            "dev-A",
            Some("d1"),
            "crm.acme.internal",
            T0 + 1_000
        ));
        assert!(!name(
            &mut state,
            "dev-A",
            Some("d1"),
            "crm.acme.internal",
            T0 + 2_000
        ));
        assert!(
            name(&mut state, "dev-A", Some("d2"), "crm.acme.internal", T0),
            "another session is another window"
        );
        assert!(
            name(&mut state, "dev-A", None, "crm.acme.internal", T0),
            "no session is a window of its own"
        );
        assert!(
            !name(&mut state, "dev-A", None, "crm.acme.internal", T0 + 1),
            "without a session, the device key and the name make the window"
        );
        assert!(
            name(&mut state, "dev-A", Some("d1"), "erp.acme.internal", T0),
            "another name is another window"
        );
        assert!(
            name(&mut state, "dev-B", Some("d1"), "crm.acme.internal", T0),
            "another device is another window"
        );
        assert_eq!(state.queued().len(), 5);
        assert_eq!(state.close_due_windows(T0 + DENIAL_QUIET_MS - 1), 0);
        assert_eq!(state.close_due_windows(T0 + 2_000 + DENIAL_QUIET_MS), 5);
        // Only the windows with repeats get a follow-up row.
        assert_eq!(state.queued().len(), 7);
        let follow_up = state
            .queued()
            .iter()
            .find(|e| e.repeat_of.as_deref() == Some(first.report_id.as_str()))
            .expect("the follow-up of the first window");
        assert_eq!(
            (
                follow_up.kind,
                follow_up.name.as_deref(),
                follow_up.domain.as_deref(),
                follow_up.session_digest.as_deref(),
                follow_up.count,
                follow_up.first_at,
                follow_up.last_at
            ),
            (
                Kind::NameNotFound,
                Some("crm.acme.internal"),
                Some("acme.internal"),
                Some("d1"),
                Some(2),
                Some(T0 + 1_000),
                Some(T0 + 2_000)
            ),
            "the repeats' count, first and last time"
        );
        // Every row queued is noted for the local audit log, once, and stays until written.
        let queued_ids: Vec<String> = state.queued().iter().map(|e| e.report_id.clone()).collect();
        assert_eq!(state.unlogged_name_reports(), queued_ids);
        state.name_reports_logged(&queued_ids[..2]);
        assert_eq!(state.unlogged_name_reports(), queued_ids[2..].to_vec());
        state.name_reports_logged(&queued_ids);
        assert!(state.unlogged_name_reports().is_empty());
    }

    #[test]
    fn a_name_not_found_report_carries_no_gateway_on_the_wire() {
        let mut state = State::default();
        name(&mut state, "dev-A", Some("d1"), "crm.acme.internal", T0);
        let json = serde_json::to_value(&state.queued()[0]).unwrap();
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "count",
                "device_public_key",
                "domain",
                "first_at",
                "kind",
                "last_at",
                "name",
                "report_id",
                "session_digest"
            ]
        );
        assert_eq!(json["kind"], "name_not_found");
    }

    /// TT-4171 review (spec §B.22 point 9): name windows are a pool of 1,000 of their own. When all
    /// are open, a new note is dropped and counted, no open window closes early, and the denial
    /// windows are never touched; repeats in the open windows still count, and a due window makes
    /// room for a new one.
    #[test]
    fn a_full_name_window_pool_drops_new_notes_and_closes_no_window() {
        let mut state = State::default();
        for i in 0..MAX_HELD_DENIALS {
            state.denied("gw-1", &format!("dev-{i}"), None, "not_entitled", T0);
        }
        for i in 0..MAX_HELD_NAMES {
            name(
                &mut state,
                "dev-X",
                None,
                &format!("n{i}.acme.internal"),
                T0 + i as i64,
            );
        }
        let queued = state.queued().len();
        let windows = state.held_names.clone();

        assert!(!name(
            &mut state,
            "dev-X",
            None,
            "new.acme.internal",
            T0 + 5_000
        ));
        assert!(!name(
            &mut state,
            "dev-Y",
            None,
            "other.acme.internal",
            T0 + 5_001
        ));
        assert_eq!(
            state.queued().len(),
            queued,
            "a dropped note queues nothing"
        );
        assert_eq!(state.held_names, windows, "no window closed early");
        assert_eq!(
            state.held.len(),
            MAX_HELD_DENIALS,
            "every denial window stays open"
        );
        assert_eq!(state.unlogged_dropped_notes, 2);

        // A repeat in an open window still counts.
        assert!(!name(
            &mut state,
            "dev-X",
            None,
            "n0.acme.internal",
            T0 + 5_002
        ));
        assert_eq!(state.held_names[0].repeats, 1);
        assert_eq!(state.unlogged_dropped_notes, 2);

        // Once windows are due they close and make room: the note opens a window again.
        let later = T0 + 5_002 + DENIAL_QUIET_MS;
        assert!(name(&mut state, "dev-X", None, "new.acme.internal", later));
        assert_eq!(
            state.queued().last().unwrap().name.as_deref(),
            Some("new.acme.internal")
        );
        assert!(
            state
                .queued()
                .iter()
                .any(|e| e.repeat_of.is_some() && e.name.as_deref() == Some("n0.acme.internal")),
            "the due window closed with its follow-up"
        );

        state.dropped_notes_logged(2);
        assert_eq!(state.unlogged_dropped_notes, 0);
    }

    #[test]
    fn a_restart_closes_every_name_window() {
        let mut state = State::default();
        name(&mut state, "dev-A", None, "crm.acme.internal", T0);
        name(&mut state, "dev-A", None, "crm.acme.internal", T0 + 1);
        name(&mut state, "dev-B", None, "crm.acme.internal", T0);
        state.restart(T0 + 99);
        assert!(state.held_names.is_empty());
        let follow_ups: Vec<&ConnectionEvent> = state
            .queued()
            .iter()
            .filter(|e| e.repeat_of.is_some())
            .collect();
        assert_eq!(follow_ups.len(), 1, "only the window with a repeat");
        assert_eq!(follow_ups[0].device_public_key, "dev-A");
    }

    #[test]
    fn over_the_limit_name_reports_are_dropped_first_then_denials() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        state.denied("gw-1", "dev-A", None, "not_entitled", T0);
        for i in 0..MAX_QUEUED - 2 {
            name(
                &mut state,
                "dev-A",
                None,
                &format!("n{i}.acme.internal"),
                T0 + i as i64,
            );
            // Keeps the name window pool from filling: its windows close without repeats, so
            // without a follow-up, and a full pool would drop new notes instead of queueing them.
            if i % 900 == 899 {
                state.close_due_windows(T0 + DENIAL_MAX_MS + i as i64);
            }
        }
        assert_eq!(state.unlogged_dropped_notes, 0);
        assert_eq!((state.queued().len(), state.lost_count()), (MAX_QUEUED, 0));
        let oldest_name = state.queued()[2].report_id.clone();
        name(
            &mut state,
            "dev-A",
            None,
            "last.acme.internal",
            T0 + MAX_QUEUED as i64,
        );
        assert_eq!(state.queued().len(), MAX_QUEUED);
        assert_eq!(
            (state.queued()[0].kind, state.queued()[1].kind),
            (Kind::Established, Kind::Denied),
            "the establishment and the denial stay"
        );
        assert!(
            state.queued().iter().all(|e| e.report_id != oldest_name),
            "the oldest name_not_found report is the one dropped"
        );
        assert_eq!(state.lost_count(), 1);
        assert_eq!(
            state.queued().last().unwrap().name.as_deref(),
            Some("last.acme.internal")
        );
    }

    /// TT-4171 review: a backlog of `name_not_found` reports never holds back the other kinds.
    /// They take only the places the others leave, oldest first.
    #[test]
    fn name_not_found_reports_take_only_the_places_other_reports_leave() {
        let mut state = State::default();
        for i in 0..250 {
            name(
                &mut state,
                "dev-A",
                None,
                &format!("n{i}.acme.internal"),
                T0 + i as i64,
            );
        }
        for i in 0..10 {
            state.denied("gw-1", &format!("dev-{i}"), None, "not_entitled", T0 + 300);
        }
        admit(&mut state, "gw-1", "dev-B", None, T0 + 301);

        let batch = state.batch(T0 + 302);
        assert_eq!(batch.events.len(), MAX_PER_HEARTBEAT);
        let kinds: Vec<Kind> = batch.events.iter().map(|e| e.kind).collect();
        assert!(
            kinds[..11].iter().all(|k| *k != Kind::NameNotFound),
            "every other report goes first: {:?}",
            &kinds[..11]
        );
        assert_eq!(kinds[10], Kind::Established);
        let names: Vec<&str> = batch.events[11..]
            .iter()
            .map(|e| e.name.as_deref().unwrap())
            .collect();
        assert_eq!(names.len(), MAX_PER_HEARTBEAT - 11);
        assert_eq!(names[0], "n0.acme.internal", "oldest first");
        assert_eq!(names[names.len() - 1], "n188.acme.internal");
    }

    /// A `name_not_found` follow-up still goes only right after its first row, or once that row
    /// was answered, also now that these reports go last.
    #[test]
    fn a_name_follow_up_waits_for_its_first_row() {
        let mut state = State::default();
        name(&mut state, "dev-A", None, "crm.acme.internal", T0);
        name(&mut state, "dev-A", None, "crm.acme.internal", T0 + 1);
        state.close_due_windows(T0 + 1 + DENIAL_QUIET_MS);
        state.denied("gw-1", "dev-B", None, "not_entitled", T0 + 2);
        let batch = state.batch(T0 + 2 + DENIAL_QUIET_MS);
        let order: Vec<(Kind, bool)> = batch
            .events
            .iter()
            .map(|e| (e.kind, e.repeat_of.is_some()))
            .collect();
        assert_eq!(
            order,
            vec![
                (Kind::Denied, false),
                (Kind::NameNotFound, false),
                (Kind::NameNotFound, true)
            ]
        );

        // With the first row cut off by the limit, its follow-up is not sent either.
        let mut state = State::default();
        name(&mut state, "dev-A", None, "crm.acme.internal", T0);
        name(&mut state, "dev-A", None, "crm.acme.internal", T0 + 1);
        state.close_due_windows(T0 + 1 + DENIAL_QUIET_MS);
        for i in 0..MAX_PER_HEARTBEAT {
            state.denied("gw-1", &format!("dev-{i}"), None, "not_entitled", T0 + 2);
        }
        let batch = state.batch(T0 + 2 + DENIAL_QUIET_MS);
        assert!(batch.events.iter().all(|e| e.kind == Kind::Denied));
    }

    #[test]
    fn a_name_report_that_does_not_fit_a_full_queue_of_others_is_not_logged_as_reported() {
        let mut state = State {
            queue: (0..MAX_QUEUED)
                .map(|_| ConnectionEvent {
                    reason: Some("not_entitled".to_string()),
                    last_at: Some(T0),
                    ..event(Kind::Denied, "gw-1", "dev-A", None)
                })
                .collect(),
            ..State::default()
        };
        name(&mut state, "dev-A", None, "crm.acme.internal", T0);
        assert_eq!(state.queued().len(), MAX_QUEUED);
        assert!(state.queued().iter().all(|e| e.kind == Kind::Denied));
        assert_eq!(state.lost_count(), 1);
        assert!(state.unlogged_name_reports().is_empty());
    }

    #[test]
    fn a_state_file_from_before_name_not_found_still_loads() {
        let mut state = State::default();
        state.denied("gw-1", "dev-A", None, "not_entitled", T0);
        let mut json = serde_json::to_value(&state).unwrap();
        let object = json.as_object_mut().unwrap();
        object.remove("held_names");
        object.remove("unlogged_name_reports");
        let loaded: State = serde_json::from_value(json).unwrap();
        assert_eq!(loaded.queued()[0].gateway_id.as_deref(), Some("gw-1"));
        assert!(loaded.held_names.is_empty());
    }

    #[test]
    fn a_name_window_survives_a_save_and_reload() {
        let mut state = State::default();
        name(&mut state, "dev-A", Some("d1"), "crm.acme.internal", T0);
        name(
            &mut state,
            "dev-A",
            Some("d1"),
            "crm.acme.internal",
            T0 + 1_000,
        );
        let mut reloaded: State =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(!name(
            &mut reloaded,
            "dev-A",
            Some("d1"),
            "crm.acme.internal",
            T0 + 2_000
        ));
        reloaded.close_due_windows(T0 + 2_000 + DENIAL_QUIET_MS);
        let follow_up = reloaded.queued().last().unwrap();
        assert_eq!(
            (follow_up.count, follow_up.first_at, follow_up.last_at),
            (Some(2), Some(T0 + 1_000), Some(T0 + 2_000))
        );
    }

    fn sample_addresses(port: u16) -> Addresses {
        Addresses {
            gateway_hostname: Some("crm.acme.internal".to_string()),
            transport: Some("TCP".to_string()),
            destination_port: Some(port),
            internal_host: Some("erp.internal".to_string()),
            internal_port: Some(8443),
            internal_ip: Some("172.30.72.250".to_string()),
            assigned_vpn_ip: Some("10.20.14.37".to_string()),
            internal_endpoints: None,
            internal_endpoints_more: None,
        }
    }

    /// TT-4064 (spec §B.22 point 1): a connection per port rule. :8080 then :443 on one gateway in
    /// one session are two connections, each with its own id and, later, its own end; :8080 again
    /// in that session is none.
    #[test]
    fn each_port_rule_of_a_gateway_is_a_connection_of_its_own() {
        let mut state = State::default();
        let on_8080 = state
            .flow_admitted(
                &flow(
                    "gw-1",
                    "dev-A",
                    Some("d1"),
                    Some(rule_key("TCP", 8080)),
                    "node-1",
                ),
                T0,
            )
            .unwrap();
        let on_443 = state
            .flow_admitted(
                &flow(
                    "gw-1",
                    "dev-A",
                    Some("d1"),
                    Some(rule_key("TCP", 443)),
                    "node-1",
                ),
                T0 + 1,
            )
            .unwrap();
        assert_ne!(on_8080, on_443);
        assert!(
            state
                .flow_admitted(
                    &flow(
                        "gw-1",
                        "dev-A",
                        Some("d1"),
                        Some(rule_key("TCP", 8080)),
                        "node-1"
                    ),
                    T0 + 2,
                )
                .is_none(),
            "the same port again in the session"
        );
        assert!(
            state
                .flow_admitted(
                    &flow(
                        "gw-1",
                        "dev-A",
                        Some("d1"),
                        Some(rule_key("UDP", 8080)),
                        "node-1"
                    ),
                    T0 + 3,
                )
                .is_some(),
            "a UDP rule on the same port is another service"
        );
        assert_eq!(state.open_connections().len(), 3);

        // One observation for the device and gateway ends every connection, each with its own end.
        let ended = state.end_connections(T0 + 9, |_| Some((Observation::EntitlementRemoved, 1)));
        assert_eq!(ended.len(), 3);
        let mut ended_ids: Vec<Option<&str>> = state
            .queued()
            .iter()
            .filter(|e| e.kind == Kind::Ended)
            .map(|e| e.connection_id.as_deref())
            .collect();
        ended_ids.sort_unstable();
        ended_ids.dedup();
        assert_eq!(ended_ids.len(), 3, "one end per connection");
        assert!(state.open_connections().is_empty());
    }

    /// A flow without the dialled identity keeps the per-gateway key, apart from the rule-keyed ones.
    #[test]
    fn a_flow_without_the_dialled_identity_keeps_a_connection_per_gateway() {
        let mut state = State::default();
        assert!(admit(&mut state, "gw-1", "dev-A", Some("d1"), T0).is_some());
        assert!(admit(&mut state, "gw-1", "dev-A", Some("d1"), T0 + 1).is_none());
        assert!(
            state
                .flow_admitted(
                    &flow(
                        "gw-1",
                        "dev-A",
                        Some("d1"),
                        Some(rule_key("TCP", 443)),
                        "node-1"
                    ),
                    T0 + 2,
                )
                .is_some()
        );
        assert_eq!(state.open_connections().len(), 2);
    }

    /// TT-4064 (spec §B.22 point 5): the establishment carries the addresses of the first flow, and
    /// the connection keeps them; a later flow of it changes neither.
    #[test]
    fn an_establishment_carries_the_addresses_of_its_first_flow() {
        let mut state = State::default();
        let first = ConnectionFlow {
            addresses: sample_addresses(8080),
            ..flow(
                "gw-1",
                "dev-A",
                Some("d1"),
                Some(rule_key("TCP", 8080)),
                "node-1",
            )
        };
        state.flow_admitted(&first, T0);
        let later = ConnectionFlow {
            addresses: Addresses {
                assigned_vpn_ip: Some("10.20.14.99".to_string()),
                ..sample_addresses(8080)
            },
            ..first.clone()
        };
        state.flow_admitted(&later, T0 + 1);

        assert_eq!(
            state.open_connections()[0].addresses,
            sample_addresses(8080)
        );
        let json = serde_json::to_value(&state.queued()[0]).unwrap();
        assert_eq!(json["gateway_hostname"], "crm.acme.internal");
        assert_eq!(json["transport"], "TCP");
        assert_eq!(json["destination_port"], 8080);
        assert_eq!(json["internal_host"], "erp.internal");
        assert_eq!(json["internal_port"], 8443);
        assert_eq!(json["internal_ip"], "172.30.72.250");
        assert_eq!(json["assigned_vpn_ip"], "10.20.14.37");
        assert_eq!(
            serde_json::from_value::<ConnectionEvent>(json).unwrap(),
            state.queued()[0],
            "the state file reads its own reports back"
        );
    }

    /// An address the Connector does not know is left out of the report, not sent empty.
    #[test]
    fn unknown_addresses_are_left_out() {
        let mut state = State::default();
        let older_node = ConnectionFlow {
            addresses: Addresses {
                gateway_hostname: Some("crm.acme.internal".to_string()),
                ..Addresses::default()
            },
            ..flow("gw-1", "dev-A", None, None, "node-1")
        };
        state.flow_admitted(&older_node, T0);
        let json = serde_json::to_value(&state.queued()[0]).unwrap();
        assert_eq!(json["gateway_hostname"], "crm.acme.internal");
        for absent in [
            "transport",
            "destination_port",
            "internal_host",
            "internal_port",
            "internal_ip",
            "assigned_vpn_ip",
        ] {
            assert!(json.get(absent).is_none(), "{absent}: {json}");
        }
    }

    /// TT-4064 (spec §B.22 point 5): `internal_ip` only for a host configured by name, from the
    /// cache; a configured address is already the address.
    #[test]
    fn the_resolved_internal_ip_is_reported_only_for_a_host_name() {
        let dialled = Dialled {
            transport: crate::flow_table::Transport::Udp,
            gateway_address: std::net::Ipv4Addr::new(10, 99, 0, 3),
            destination_port: 514,
        };
        let rule = |host: &str| PortRule {
            transport: crate::dto::RuleTransport::TcpUdp,
            external_port: 514,
            internal_host: host.to_string(),
            internal_port: 1514,
        };
        let cached = Some(std::net::Ipv4Addr::new(172, 30, 72, 250));
        let by_name = Addresses::of_flow(
            "logs.acme.internal",
            Some(dialled),
            Some(&rule("syslog.internal")),
            cached,
            Some("10.20.14.37".to_string()),
        );
        assert_eq!(
            by_name,
            Addresses {
                gateway_hostname: Some("logs.acme.internal".to_string()),
                transport: Some("UDP".to_string()),
                destination_port: Some(514),
                internal_host: Some("syslog.internal".to_string()),
                internal_port: Some(1514),
                internal_ip: Some("172.30.72.250".to_string()),
                assigned_vpn_ip: Some("10.20.14.37".to_string()),
                internal_endpoints: None,
                internal_endpoints_more: None,
            }
        );
        let by_address = Addresses::of_flow(
            "logs.acme.internal",
            Some(dialled),
            Some(&rule("10.0.0.7")),
            cached,
            None,
        );
        assert_eq!(by_address.internal_ip, None);
        assert_eq!(by_address.internal_host.as_deref(), Some("10.0.0.7"));
        let unresolved = Addresses::of_flow(
            "logs.acme.internal",
            Some(dialled),
            Some(&rule("syslog.internal")),
            None,
            None,
        );
        assert_eq!(
            unresolved.internal_ip, None,
            "left out when the cache holds none"
        );
    }

    /// TT-4064 (spec §B.22 point 3): `port_not_open` is collapsed like any denial, in a window per
    /// device, gateway, dialled transport and dialled port; the first row and the follow-up carry the
    /// addresses of the first refusal.
    #[test]
    fn port_not_open_is_collapsed_per_dialled_transport_and_port() {
        let mut state = State::default();
        let on = |port: u16, vpn_ip: &str| Addresses {
            gateway_hostname: Some("crm.acme.internal".to_string()),
            transport: Some("TCP".to_string()),
            destination_port: Some(port),
            internal_host: None,
            internal_port: None,
            internal_ip: None,
            assigned_vpn_ip: Some(vpn_ip.to_string()),
            internal_endpoints: None,
            internal_endpoints_more: None,
        };
        assert!(state.port_not_open("gw-1", "dev-A", Some("d1"), on(8081, "10.20.14.37"), T0));
        assert!(!state.port_not_open("gw-1", "dev-A", Some("d1"), on(8081, "10.20.14.38"), T0 + 1));
        assert!(!state.port_not_open("gw-1", "dev-A", Some("d1"), on(8081, "10.20.14.37"), T0 + 2));
        assert!(
            state.port_not_open("gw-1", "dev-A", Some("d1"), on(9090, "10.20.14.37"), T0 + 3),
            "another closed port is another window"
        );
        assert!(
            state.port_not_open(
                "gw-1",
                "dev-A",
                Some("d1"),
                Addresses {
                    transport: Some("UDP".to_string()),
                    ..on(8081, "10.20.14.37")
                },
                T0 + 4,
            ),
            "another transport is another window"
        );
        assert!(
            state.denied("gw-1", "dev-A", Some("d1"), "not_entitled", T0 + 5),
            "another reason is another window"
        );
        assert_eq!(state.queued().len(), 4);
        let first = state.queued()[0].clone();
        assert_eq!(first.kind, Kind::Denied);
        assert_eq!(first.reason.as_deref(), Some(REASON_PORT_NOT_OPEN));
        assert_eq!(first.addresses, on(8081, "10.20.14.37"));
        assert_eq!(first.connection_id, None, "a denial is no connection");
        assert!(
            state.queued()[3].addresses == Addresses::default(),
            "other denials carry no addresses"
        );

        state.close_due_windows(T0 + 5 + DENIAL_QUIET_MS);
        let follow_up = state.queued().last().unwrap();
        assert_eq!(
            follow_up.repeat_of.as_deref(),
            Some(first.report_id.as_str())
        );
        assert_eq!(
            (follow_up.count, follow_up.first_at, follow_up.last_at),
            (Some(2), Some(T0 + 1), Some(T0 + 2))
        );
        assert_eq!(
            follow_up.addresses,
            on(8081, "10.20.14.37"),
            "the first refusal's addresses"
        );
        assert!(state.open_connections().is_empty());
    }

    /// A state file written before connections were per port rule still loads: its open connection
    /// has no rule and no addresses, and ends at start like every open connection; its held denial
    /// still closes.
    #[test]
    fn a_state_saved_before_connections_were_per_port_rule_still_loads() {
        let mut state: State = serde_json::from_value(serde_json::json!({
            "open": [{
                "connection_id": "c-1",
                "gateway_id": "gw-1",
                "device_public_key": "dev-A",
                "session_digest": "d1",
                "user_id": "user-1",
                "node_id": "node-1",
                "established_at": T0,
                "establishment": "accepted"
            }],
            "queue": [{
                "report_id": "r-0",
                "kind": "established",
                "gateway_id": "gw-2",
                "device_public_key": "dev-B",
                "connection_id": "c-0",
                "user_id": "user-2",
                "at": T0
            }],
            "held": [{
                "gateway_id": "gw-1",
                "device_public_key": "dev-C",
                "session_digest": null,
                "reason": "not_entitled",
                "first_report_id": "r-1",
                "first_at": T0,
                "first_repeat_at": T0 + 1,
                "last_at": T0 + 1,
                "repeats": 1
            }],
            "lost": null,
            "frozen_lost": null
        }))
        .expect("the old file shape still loads");
        assert_eq!(state.open_connections()[0].rule, None);
        assert_eq!(state.queued()[0].addresses, Addresses::default());
        let ended = state.restart(T0 + 10);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].connection_id, "c-1");
        assert!(
            state
                .queued()
                .iter()
                .any(|e| e.repeat_of.as_deref() == Some("r-1")),
            "the held denial closed with its follow-up"
        );
    }

    /// TT-2250 review: two ends in one heartbeat on a full queue. Each end drops the oldest queued
    /// establishment; the connections those belong to must be marked unreported even while the
    /// ends are being queued, so their later removal ends go notice-only instead of being sent
    /// without an establishment the Portal could place.
    #[test]
    fn ends_that_overflow_a_full_queue_leave_the_dropped_establishments_connections_unreported() {
        let mut state = State::default();
        for i in 0..MAX_QUEUED {
            admit(&mut state, "gw-1", &format!("dev-{i}"), None, T0 + i as i64);
        }
        assert_eq!(state.queued().len(), MAX_QUEUED);
        let last = MAX_QUEUED - 1;
        let ending = [format!("dev-{}", last - 1), format!("dev-{last}")];
        let ended = state.end_connections(T0 + 20_000, |c| {
            ending
                .contains(&c.device_public_key)
                .then_some((Observation::SessionEnded, 0))
        });
        assert_eq!(ended.len(), 2);
        assert_eq!(state.queued().len(), MAX_QUEUED);
        for device in ["dev-0", "dev-1"] {
            let open = state
                .open_connections()
                .iter()
                .find(|c| c.device_public_key == device)
                .unwrap();
            assert_eq!(
                open.establishment,
                Establishment::Unreported,
                "{device}'s establishment was dropped for room"
            );
        }
        assert_eq!(state.lost_count(), 2);

        // Their later removal ends are sent notice-only, so the device still gets its notice.
        state.end_connections(T0 + 30_000, |c| {
            ["dev-0", "dev-1"]
                .contains(&c.device_public_key.as_str())
                .then_some((Observation::EntitlementRemoved, 1))
        });
        let removal_ends: Vec<&ConnectionEvent> = state
            .queued()
            .iter()
            .filter(|e| e.is_removal_end())
            .collect();
        assert_eq!(removal_ends.len(), 2);
        assert!(removal_ends.iter().all(|e| e.notice_only == Some(true)));
    }

    /// An end queued in a heartbeat whose own establishment a later end of that heartbeat drops is
    /// dropped too, and the local audit log is told no report was queued for it.
    #[test]
    fn an_end_whose_establishment_a_later_end_drops_is_dropped_with_it() {
        let mut state = State::default();
        for i in 0..MAX_QUEUED {
            admit(&mut state, "gw-1", &format!("dev-{i}"), None, T0 + i as i64);
        }
        let last = format!("dev-{}", MAX_QUEUED - 1);
        let ended = state.end_connections(T0 + 20_000, |c| {
            (c.device_public_key == "dev-0" || c.device_public_key == last)
                .then_some((Observation::SessionEnded, 0))
        });
        let dev_0 = ended
            .iter()
            .find(|c| c.device_public_key == "dev-0")
            .unwrap();
        assert_eq!(dev_0.report_id, None);
        assert!(
            !state
                .queued()
                .iter()
                .any(|e| e.device_public_key == "dev-0")
        );
    }

    /// TT-2250 review: the file is written only when a method reports a change; a heartbeat with
    /// nothing new changes nothing, and a repeat or a node update is only a deferred change.
    #[test]
    fn only_a_real_change_asks_for_a_save() {
        let mut state = State::default();
        admit(&mut state, "gw-1", "dev-A", None, T0);
        assert_eq!(state.take_change(), Change::Prompt);
        assert_eq!(state.take_change(), Change::None);

        state.close_due_windows(T0 + 1);
        let batch = state.batch(T0 + 1);
        state.apply_results(&batch, &HashMap::new());
        state.end_connections(T0 + 1, |_| None);
        assert_eq!(state.take_unlogged_drops(), 0);
        assert!(admit(&mut state, "gw-1", "dev-A", None, T0 + 2).is_none());
        assert_eq!(state.take_change(), Change::None, "nothing changed");

        state.flow_admitted(&flow("gw-1", "dev-A", None, None, "node-2"), T0 + 3);
        assert_eq!(state.take_change(), Change::Deferred, "the node only");

        state.denied("gw-1", "dev-B", None, "not_entitled", T0 + 4);
        assert_eq!(state.take_change(), Change::Prompt, "a first denial");
        state.denied("gw-1", "dev-B", None, "not_entitled", T0 + 5);
        assert_eq!(state.take_change(), Change::Deferred, "a repeat");

        state.apply_results(
            &batch,
            &results(&[(&batch.events[0].report_id, "accepted")]),
        );
        assert_eq!(state.take_change(), Change::Prompt, "a report removed");
    }

    fn on_disk(path: &std::path::Path) -> Option<State> {
        std::fs::read(path)
            .ok()
            .map(|bytes| serde_json::from_slice(&bytes).unwrap())
    }

    /// Lets the writer run until the file holds every change made so far.
    async fn settle(events: &ConnectionEvents) {
        for _ in 0..1_000 {
            {
                let inner = events.lock();
                if inner.generation == inner.saved {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("the writer did not save the state");
    }

    #[tokio::test]
    async fn the_state_survives_a_restart_and_the_restart_ends_open_connections() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connection-events.json");
        let events = ConnectionEvents::load(&path).await;
        events.flow_admitted(&flow("gw-1", "dev-A", Some("d1"), None, "node-1"), T0);
        events.flush().await;
        drop(events);

        let events = ConnectionEvents::load(&path).await;
        let ended = events.restart(T0 + 50);
        assert_eq!(ended.len(), 1);
        let batch = events.batch(T0 + 51);
        let kinds: Vec<Kind> = batch.events.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![Kind::Established, Kind::Ended]);
    }

    #[tokio::test]
    async fn a_corrupt_state_file_starts_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connection-events.json");
        tokio::fs::write(&path, b"{not json").await.unwrap();
        let events = ConnectionEvents::load(&path).await;
        assert!(events.lock().state.open_connections().is_empty());
    }

    /// TT-2514 rule (TT-2250 review): an admission changes memory only; the background writer
    /// saves the new connection, with its establishment, promptly and in one snapshot.
    #[tokio::test]
    async fn an_admission_changes_memory_only_and_the_writer_saves_it_promptly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connection-events.json");
        let events = std::sync::Arc::new(ConnectionEvents::load(&path).await);
        events.flow_admitted(&flow("gw-1", "dev-A", None, None, "node-1"), T0);
        assert!(on_disk(&path).is_none(), "no write on the admission path");

        let writer = tokio::spawn({
            let events = events.clone();
            async move { events.run_writer().await }
        });
        settle(&events).await;
        let saved = on_disk(&path).unwrap();
        assert_eq!(saved.open_connections().len(), 1);
        assert_eq!(
            saved.queued().len(),
            1,
            "the establishment with its connection"
        );
        writer.abort();
    }

    /// TT-2250 review (§B.22 point 5): a single repeat of a held denial followed by silence still
    /// reaches the file within 10 seconds, with no later denial or heartbeat to carry it.
    #[tokio::test(start_paused = true)]
    async fn a_single_repeat_followed_by_silence_is_saved_within_ten_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connection-events.json");
        let events = std::sync::Arc::new(ConnectionEvents::load(&path).await);
        let writer = tokio::spawn({
            let events = events.clone();
            async move { events.run_writer().await }
        });
        events.denied("gw-1", "dev-A", None, "not_entitled", T0);
        settle(&events).await;
        assert_eq!(on_disk(&path).unwrap().held[0].repeats, 0);

        events.denied("gw-1", "dev-A", None, "not_entitled", T0 + 1);
        tokio::time::sleep(REPEAT_FLUSH - Duration::from_secs(1)).await;
        assert_eq!(
            on_disk(&path).unwrap().held[0].repeats,
            0,
            "a repeat waits, memory only"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        settle(&events).await;
        assert_eq!(on_disk(&path).unwrap().held[0].repeats, 1);
        writer.abort();
    }

    #[tokio::test]
    async fn flush_saves_what_the_writer_has_not_saved_yet() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connection-events.json");
        let events = ConnectionEvents::load(&path).await;
        events.denied("gw-1", "dev-A", None, "not_entitled", T0);
        events.denied("gw-1", "dev-A", None, "not_entitled", T0 + 1);
        events.flush().await;
        assert_eq!(on_disk(&path).unwrap().held[0].repeats, 1);
    }

    // --- TT-4234: the addresses of a `not_entitled` denial, the assigned IP of a name not found ---

    fn rule_to(
        transport: crate::dto::RuleTransport,
        external_port: u16,
        host: &str,
        internal_port: u16,
    ) -> PortRule {
        PortRule {
            transport,
            external_port,
            internal_host: host.to_string(),
            internal_port,
        }
    }

    fn endpoint(host: &str, port: u16) -> InternalEndpoint {
        InternalEndpoint {
            internal_host: host.to_string(),
            internal_port: port,
        }
    }

    fn lookup_refused() -> Addresses {
        Addresses::of_not_entitled(
            Some(("splunk.customer-c.internal".to_string(), None)),
            &[rule_to(
                crate::dto::RuleTransport::Tcp,
                443,
                "10.0.0.5",
                8443,
            )],
            Some("10.20.14.37".to_string()),
        )
    }

    fn flow_refused(port: u16) -> Addresses {
        Addresses::of_not_entitled(
            Some(("10.99.0.4".to_string(), Some(port))),
            &[rule_to(
                crate::dto::RuleTransport::Tcp,
                443,
                "10.0.0.6",
                9443,
            )],
            Some("10.20.14.38".to_string()),
        )
    }

    /// TT-4234 acceptance: seven rules to seven different internal addresses give five endpoints
    /// and two more, ordered by external port and then transport.
    #[test]
    fn seven_rules_to_seven_addresses_give_five_endpoints_and_two_more() {
        use crate::dto::RuleTransport::{Tcp, TcpUdp, Udp};
        let rules = vec![
            rule_to(Tcp, 9000, "h7.corp", 7),
            rule_to(Udp, 53, "h2.corp", 2),
            rule_to(Tcp, 8000, "h6.corp", 6),
            rule_to(Tcp, 53, "h1.corp", 1),
            rule_to(TcpUdp, 53, "h3.corp", 3),
            rule_to(Tcp, 443, "h4.corp", 4),
            rule_to(Udp, 500, "h5.corp", 5),
        ];
        let addresses = Addresses::of_not_entitled(None, &rules, None);
        assert_eq!(
            addresses.internal_endpoints,
            Some(vec![
                endpoint("h1.corp", 1),
                endpoint("h2.corp", 2),
                endpoint("h3.corp", 3),
                endpoint("h4.corp", 4),
                endpoint("h5.corp", 5),
            ])
        );
        assert_eq!(addresses.internal_endpoints_more, Some(2));
    }

    /// TT-4234 acceptance: a TCP and a UDP rule to the same host and port are one endpoint, and a
    /// list that holds them all has no further count.
    #[test]
    fn a_tcp_and_a_udp_rule_to_one_host_and_port_are_one_endpoint() {
        use crate::dto::RuleTransport::{Tcp, Udp};
        let addresses = Addresses::of_not_entitled(
            None,
            &[
                rule_to(Udp, 514, "syslog.internal", 1514),
                rule_to(Tcp, 514, "syslog.internal", 1514),
            ],
            None,
        );
        assert_eq!(
            addresses.internal_endpoints,
            Some(vec![endpoint("syslog.internal", 1514)])
        );
        assert_eq!(addresses.internal_endpoints_more, None);
        let json = serde_json::to_value(&addresses).unwrap();
        assert!(json.get("internal_endpoints_more").is_none(), "{json}");
    }

    /// TT-4234: a gateway without port rules sends no endpoint list.
    #[test]
    fn a_gateway_without_rules_sends_no_endpoints() {
        let addresses =
            Addresses::of_not_entitled(Some(("crm.acme.internal".to_string(), None)), &[], None);
        let json = serde_json::to_value(&addresses).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"gateway_hostname": "crm.acme.internal"})
        );
    }

    /// TT-4234 acceptance: a refused lookup and then refused flows to two ports in the window are one
    /// report and one follow-up, both with the lookup's addresses.
    #[test]
    fn a_refused_lookup_and_refused_flows_are_one_window_with_the_lookups_addresses() {
        let mut state = State::default();
        assert!(state.not_entitled("gw-1", "dev-A", Some("d1"), lookup_refused(), T0));
        assert!(!state.not_entitled("gw-1", "dev-A", Some("d1"), flow_refused(443), T0 + 1_000));
        assert!(!state.not_entitled("gw-1", "dev-A", Some("d1"), flow_refused(8443), T0 + 2_000));
        state.close_due_windows(T0 + 2_000 + DENIAL_QUIET_MS);
        let queued = state.queued();
        assert_eq!(queued.len(), 2, "{queued:?}");
        for report in queued {
            assert_eq!(report.reason.as_deref(), Some(REASON_NOT_ENTITLED));
            assert_eq!(report.addresses, lookup_refused());
        }
        assert_eq!(queued[1].count, Some(2));
        assert_eq!(queued[1].repeat_of.as_ref(), Some(&queued[0].report_id));
    }

    /// TT-4234: the first refusal's addresses are kept with the window in the state file, so a
    /// reload in the window still gives the follow-up those addresses.
    #[test]
    fn a_not_entitled_windows_addresses_survive_a_save_and_reload() {
        let mut state = State::default();
        state.not_entitled("gw-1", "dev-A", None, flow_refused(443), T0);
        state.not_entitled("gw-1", "dev-A", None, lookup_refused(), T0 + 1_000);
        let mut reloaded: State =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        reloaded.close_due_windows(T0 + 1_000 + DENIAL_QUIET_MS);
        let follow_up = reloaded.queued().last().unwrap();
        assert!(follow_up.repeat_of.is_some());
        assert_eq!(follow_up.addresses, flow_refused(443));
    }

    /// TT-4234 acceptance: a state file from before TT-4234 still loads; its `not_entitled` window
    /// keeps collecting and gives a follow-up without addresses, and its name window one without an
    /// assigned IP.
    #[test]
    fn a_state_file_from_before_tt4234_still_loads() {
        let mut state: State = serde_json::from_value(serde_json::json!({
            "open": [],
            "queue": [],
            "held": [{
                "gateway_id": "gw-1",
                "device_public_key": "dev-A",
                "session_digest": null,
                "reason": "not_entitled",
                "first_report_id": "r-1",
                "first_at": T0,
                "first_repeat_at": T0 + 1_000,
                "last_at": T0 + 1_000,
                "repeats": 1
            }],
            "held_names": [{
                "device_public_key": "dev-A",
                "session_digest": null,
                "name": "crm.acme.internal",
                "domain": "acme.internal",
                "first_report_id": "r-2",
                "first_at": T0,
                "first_repeat_at": T0 + 1_000,
                "last_at": T0 + 1_000,
                "repeats": 1
            }],
            "lost": null,
            "frozen_lost": null
        }))
        .expect("the file shape before TT-4234 still loads");
        assert!(!state.not_entitled("gw-1", "dev-A", None, lookup_refused(), T0 + 2_000));
        state.close_due_windows(T0 + 2_000 + DENIAL_QUIET_MS);
        let queued = state.queued();
        assert_eq!(queued.len(), 2, "{queued:?}");
        for follow_up in queued {
            assert_eq!(follow_up.addresses, Addresses::default());
            let json = serde_json::to_value(follow_up).unwrap();
            assert!(json.get("assigned_vpn_ip").is_none(), "{json}");
            assert!(json.get("internal_endpoints").is_none(), "{json}");
        }
        assert_eq!(queued[0].count, Some(2));
    }

    /// TT-4234: `port_not_open` keeps its window per dialled port; only `not_entitled` stopped
    /// splitting by it.
    #[test]
    fn port_not_open_still_splits_its_window_by_the_dialled_port() {
        let mut state = State::default();
        let closed = |port| Addresses {
            transport: Some("TCP".to_string()),
            destination_port: Some(port),
            ..Addresses::default()
        };
        assert!(state.port_not_open("gw-1", "dev-A", None, closed(8081), T0));
        assert!(state.port_not_open("gw-1", "dev-A", None, closed(9090), T0 + 1));
    }

    /// TT-4234 acceptance: a `name_not_found` window keeps its first lookup's assigned IP and reports
    /// it on the first report and on the follow-up; a lookup without one reports none.
    #[test]
    fn a_name_window_reports_its_first_lookups_assigned_ip() {
        let mut state = State::default();
        let lookup = |state: &mut State, ip: Option<&str>, at| {
            state.name_not_found("dev-A", None, "crm.acme.internal", "acme.internal", ip, at)
        };
        assert!(lookup(&mut state, Some("10.20.14.37"), T0));
        assert!(!lookup(&mut state, Some("10.20.14.99"), T0 + 1_000));
        assert!(!lookup(&mut state, None, T0 + 2_000));
        let mut reloaded: State =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        reloaded.close_due_windows(T0 + 2_000 + DENIAL_QUIET_MS);
        let queued = reloaded.queued();
        assert_eq!(queued.len(), 2, "{queued:?}");
        for report in queued {
            let json = serde_json::to_value(report).unwrap();
            assert_eq!(json["assigned_vpn_ip"], "10.20.14.37", "{json}");
            assert!(json.get("gateway_hostname").is_none(), "{json}");
            assert!(json.get("internal_endpoints").is_none(), "{json}");
        }

        let mut without = State::default();
        lookup(&mut without, None, T0);
        let json = serde_json::to_value(&without.queued()[0]).unwrap();
        assert!(json.get("assigned_vpn_ip").is_none(), "{json}");
    }

    /// TT-4234 (spec §B.22 point 5): a `not_entitled` denial with its addresses at their longest - a
    /// 253-character gateway hostname, five 255-character internal hosts and a further count - stays
    /// within the spec's estimate of about 2,300 bytes, and its follow-up too.
    #[test]
    fn the_longest_not_entitled_denial_is_within_the_spec_estimate() {
        let label = |c: char, len: usize| {
            let mut name = vec![c.to_string().repeat(63); 5].join(".");
            name.truncate(len);
            name
        };
        let rules: Vec<PortRule> = (0..7u16)
            .map(|i| {
                rule_to(
                    crate::dto::RuleTransport::Tcp,
                    60_000 + i,
                    &label(char::from(b'a' + i as u8), 255),
                    65_535,
                )
            })
            .collect();
        let addresses = Addresses::of_not_entitled(
            Some((label('g', 253), None)),
            &rules,
            Some("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".to_string()),
        );
        let mut state = State::default();
        state.not_entitled(
            "gw-1",
            &"k".repeat(64),
            Some(&"d".repeat(64)),
            addresses,
            T0,
        );
        state.not_entitled(
            "gw-1",
            &"k".repeat(64),
            Some(&"d".repeat(64)),
            lookup_refused(),
            T0 + 1,
        );
        state.close_due_windows(T0 + 1 + DENIAL_QUIET_MS);
        for report in state.queued() {
            let bytes = serde_json::to_vec(report).unwrap().len();
            assert!(bytes <= 2_300, "{bytes} bytes");
        }
    }

    /// TT-4265 review: past `MAX_ADDRESS_CONNECTIONS` open address connections, a session's next
    /// address belongs to its connection to the whole gateway; one already open keeps its own, and
    /// another session or gateway counts on its own.
    #[test]
    fn a_sessions_address_connections_are_capped() {
        let address_rule = |i: usize| RuleKey {
            transport: "TCP".to_string(),
            external_port: 22,
            internal_address: Some(format!("10.6.{}.{}", i / 250, i % 250)),
        };
        let mut state = State::default();
        for i in 0..MAX_ADDRESS_CONNECTIONS {
            let rule = state
                .address_connection("gw-1", "dev-A", Some("d1"), address_rule(i))
                .expect("under the cap");
            state.flow_admitted(&flow("gw-1", "dev-A", Some("d1"), Some(rule), "node-1"), T0);
        }
        // A port rule's connection does not count.
        state.flow_admitted(
            &flow(
                "gw-1",
                "dev-A",
                Some("d1"),
                Some(RuleKey {
                    transport: "TCP".to_string(),
                    external_port: 443,
                    internal_address: None,
                }),
                "node-1",
            ),
            T0,
        );

        let next = address_rule(MAX_ADDRESS_CONNECTIONS);
        assert_eq!(
            state.address_connection("gw-1", "dev-A", Some("d1"), next.clone()),
            None
        );
        assert_eq!(
            state.address_connection("gw-1", "dev-A", Some("d1"), address_rule(0)),
            Some(address_rule(0)),
            "an open one keeps its own"
        );
        for (gateway, device, digest) in [
            ("gw-2", "dev-A", Some("d1")),
            ("gw-1", "dev-B", Some("d1")),
            ("gw-1", "dev-A", Some("d2")),
        ] {
            assert_eq!(
                state.address_connection(gateway, device, digest, next.clone()),
                Some(next.clone()),
                "{gateway} {device} {digest:?}"
            );
        }
    }

    /// TT-4265 review: refusals to many internal addresses on one gateway open at most
    /// `MAX_ADDRESS_CONNECTIONS` windows of their own; the rest share one window for the gateway,
    /// which names no address or port, so a probe queues a bounded number of reports.
    #[test]
    fn a_devices_address_refusal_windows_are_capped() {
        let refused = |i: usize| Addresses {
            transport: Some("TCP".to_string()),
            destination_port: Some(22),
            internal_host: Some(format!("10.6.{}.{}", i / 250, i % 250)),
            internal_port: Some(22),
            ..Addresses::default()
        };
        let mut state = State::default();
        let mut queued = 0;
        for i in 0..MAX_ADDRESS_CONNECTIONS + 50 {
            if state.port_not_open("gw-1", "dev-A", Some("d1"), refused(i), T0 + i as i64) {
                queued += 1;
            }
        }
        assert_eq!(queued, MAX_ADDRESS_CONNECTIONS + 1);
        let gateway_wide: Vec<&ConnectionEvent> = state
            .queued()
            .iter()
            .filter(|e| e.addresses.internal_host.is_none())
            .collect();
        assert_eq!(gateway_wide.len(), 1);
        assert_eq!(gateway_wide[0].addresses.destination_port, None);
        // An address with a window of its own keeps it; another device has its own windows.
        assert!(!state.port_not_open("gw-1", "dev-A", Some("d1"), refused(0), T0 + 500));
        assert!(state.port_not_open("gw-1", "dev-B", Some("d1"), refused(500), T0 + 500));
    }

    /// TT-4248: the follow-up of a per-address `not_entitled` window repeats its address, transport
    /// and port, with the count of its refusals.
    #[test]
    fn a_per_address_not_entitled_follow_up_repeats_its_address() {
        let refused = |host: &str| Addresses {
            transport: Some("TCP".to_string()),
            destination_port: Some(22),
            internal_host: Some(host.to_string()),
            internal_port: Some(22),
            assigned_vpn_ip: Some("10.20.14.37".to_string()),
            ..Addresses::default()
        };
        let mut state = State::default();
        state.not_entitled("gw-1", "dev-A", Some("d1"), refused("10.6.20.30"), T0);
        state.not_entitled("gw-1", "dev-A", Some("d1"), refused("10.6.20.31"), T0 + 1);
        state.not_entitled("gw-1", "dev-A", Some("d1"), refused("10.6.20.30"), T0 + 2);
        state.not_entitled("gw-1", "dev-A", Some("d1"), refused("10.6.20.30"), T0 + 3);
        state.close_due_windows(T0 + 3 + DENIAL_QUIET_MS);

        let queued = state.queued();
        assert_eq!(queued.len(), 3, "{queued:?}");
        let follow_up = &queued[2];
        assert_eq!(follow_up.repeat_of.as_ref(), Some(&queued[0].report_id));
        assert_eq!(follow_up.count, Some(2));
        assert_eq!(follow_up.addresses, refused("10.6.20.30"));
    }

    /// TT-4248 review: devices without a role scanning many addresses fill the shared pool of denial windows; past
    /// that, each device's further addresses join its window for the whole gateway, so other devices' windows are not
    /// closed early - at most one per device for the window it then opens.
    #[test]
    fn a_full_denial_pool_makes_new_addresses_join_the_gateway_window() {
        let refused = |i: usize| Addresses {
            transport: Some("TCP".to_string()),
            destination_port: Some(22),
            internal_host: Some(format!("10.6.{}.{}", i / 250, i % 250)),
            internal_port: Some(22),
            ..Addresses::default()
        };
        let device = |d: usize| format!("dev-{d:02}");
        let mut state = State::default();
        // Ten devices fill the pool with 100 address windows each.
        for d in 0..10 {
            for i in 0..MAX_ADDRESS_CONNECTIONS {
                assert!(state.not_entitled("gw-1", &device(d), None, refused(i), T0 + 1));
            }
        }
        assert_eq!(state.held.len(), MAX_HELD_DENIALS);
        let queued_before = state.queued().len();

        // Five more devices try 50 addresses each: one window for the whole gateway each.
        for d in 10..15 {
            for i in 0..50 {
                state.not_entitled("gw-1", &device(d), None, refused(i), T0 + 2);
            }
        }
        let newcomers: Vec<&HeldDenial> = state
            .held
            .iter()
            .filter(|h| h.device_public_key >= device(10))
            .collect();
        assert_eq!(newcomers.len(), 5, "one window each");
        assert!(
            newcomers
                .iter()
                .all(|h| h.addresses.internal_host.is_none() && h.repeats == 49)
        );
        // Five of the first devices' windows closed early, one for each newcomer's window; none more.
        let first_devices = state
            .held
            .iter()
            .filter(|h| h.device_public_key < device(10))
            .count();
        assert_eq!(first_devices, MAX_HELD_DENIALS - 5);
        // Only the newcomers' first refusals were queued: no follow-ups, since the closed windows had no repeats.
        assert_eq!(state.queued().len(), queued_before + 5);

        // A repeat of a first device's open address window still counts there.
        assert!(!state.not_entitled("gw-1", &device(9), None, refused(99), T0 + 3));

        // Once windows are due, they are closed first - each with its follow-up - and a new address opens a window of
        // its own again.
        let queued_before = state.queued().len();
        assert!(state.not_entitled(
            "gw-1",
            &device(15),
            None,
            refused(0),
            T0 + 3 + DENIAL_QUIET_MS + 10
        ));
        let follow_ups: Vec<&ConnectionEvent> = state.queued()[queued_before..]
            .iter()
            .filter(|e| e.repeat_of.is_some())
            .collect();
        assert_eq!(
            follow_ups.len(),
            6,
            "device 9's window and the five gateway windows"
        );
        assert!(follow_ups.iter().any(
            |e| e.count == Some(1) && e.addresses.internal_host.as_deref() == Some("10.6.0.99")
        ));
        assert_eq!(
            follow_ups
                .iter()
                .filter(|e| e.count == Some(49) && e.addresses.internal_host.is_none())
                .count(),
            5
        );
        let own = state
            .held
            .iter()
            .find(|h| h.device_public_key == device(15))
            .unwrap();
        assert_eq!(own.addresses.internal_host.as_deref(), Some("10.6.0.0"));
    }

    /// TT-4248 review: a full pool makes a `port_not_open` refusal to a new address join its device's gateway window
    /// too, and a device that already has that window closes nothing.
    #[test]
    fn a_full_denial_pool_applies_to_port_not_open_and_reuses_an_existing_gateway_window() {
        let refused = |i: usize| Addresses {
            transport: Some("TCP".to_string()),
            destination_port: Some(3389),
            internal_host: Some(format!("10.7.{}.{}", i / 250, i % 250)),
            internal_port: Some(3389),
            ..Addresses::default()
        };
        let mut state = State::default();
        // One device reaches its cap of 100 on ten gateways, then its next address on gw-0 opens its gateway window.
        for g in 0..10 {
            for i in 0..MAX_ADDRESS_CONNECTIONS {
                state.port_not_open(&format!("gw-{g}"), "dev-A", None, refused(i), T0 + 1);
            }
        }
        assert_eq!(state.held.len(), MAX_HELD_DENIALS);
        assert!(state.port_not_open("gw-0", "dev-A", None, refused(500), T0 + 2));
        let held_before = state.held.len();

        // Opening that window closed gw-0's oldest address window, so dev-A is under its cap of 100 there again: the
        // next address joins the gateway window only because the pool is full.
        let dev_a_gw0 = |state: &State| {
            state
                .held
                .iter()
                .filter(|h| {
                    h.gateway_id == "gw-0"
                        && h.device_public_key == "dev-A"
                        && h.addresses.internal_host.is_some()
                })
                .count()
        };
        assert_eq!(dev_a_gw0(&state), MAX_ADDRESS_CONNECTIONS - 1);
        // The pool is full: another new address of dev-A on gw-0 joins that window and closes nothing.
        assert!(!state.port_not_open("gw-0", "dev-A", None, refused(501), T0 + 3));
        assert_eq!(state.held.len(), held_before);
        // Another device's new address on gw-1 opens its own gateway window, closing one window only.
        assert!(state.port_not_open("gw-1", "dev-B", None, refused(0), T0 + 4));
        assert!(!state.port_not_open("gw-1", "dev-B", None, refused(1), T0 + 5));
        let dev_b: Vec<&HeldDenial> = state
            .held
            .iter()
            .filter(|h| h.device_public_key == "dev-B")
            .collect();
        assert_eq!(dev_b.len(), 1);
        assert_eq!(dev_b[0].addresses.internal_host, None);
        assert_eq!(dev_b[0].repeats, 1);
    }

    /// TT-4248: an Internal addresses gateway's `not_entitled` refusals have a window per internal
    /// address, transport and port, capped like `port_not_open`'s and counted apart from them; a
    /// port rule's `not_entitled` stays one window for the gateway (TT-4234).
    #[test]
    fn a_devices_not_entitled_windows_on_an_address_gateway_are_per_address_and_capped() {
        let refused = |i: usize, transport: &str| Addresses {
            transport: Some(transport.to_string()),
            destination_port: Some(22),
            internal_host: Some(format!("10.6.{}.{}", i / 250, i % 250)),
            internal_port: Some(22),
            ..Addresses::default()
        };
        let mut state = State::default();
        assert!(state.not_entitled("gw-1", "dev-A", Some("d1"), refused(0, "TCP"), T0));
        assert!(state.not_entitled("gw-1", "dev-A", Some("d1"), refused(0, "UDP"), T0 + 1));
        assert!(!state.not_entitled("gw-1", "dev-A", Some("d1"), refused(0, "TCP"), T0 + 2));
        // `port_not_open` windows of the same address are their own.
        assert!(state.port_not_open("gw-1", "dev-A", Some("d1"), refused(0, "TCP"), T0 + 3));

        let mut queued = 2;
        for i in 1..MAX_ADDRESS_CONNECTIONS + 50 {
            if state.not_entitled(
                "gw-1",
                "dev-A",
                Some("d1"),
                refused(i, "TCP"),
                T0 + 10 + i as i64,
            ) {
                queued += 1;
            }
        }
        assert_eq!(queued, MAX_ADDRESS_CONNECTIONS + 1);
        let gateway_wide: Vec<&ConnectionEvent> = state
            .queued()
            .iter()
            .filter(|e| e.reason.as_deref() == Some(REASON_NOT_ENTITLED))
            .filter(|e| e.addresses.internal_host.is_none())
            .collect();
        assert_eq!(gateway_wide.len(), 1);
        assert_eq!(gateway_wide[0].addresses.transport, None);

        // A refusal that names no address is not counted in a window of one address.
        let mut mixed = State::default();
        assert!(mixed.not_entitled("gw-1", "dev-A", Some("d1"), refused(0, "TCP"), T0));
        let unaddressed = Addresses {
            gateway_hostname: Some("10.99.0.7".to_string()),
            destination_port: Some(22),
            ..Addresses::default()
        };
        assert!(mixed.not_entitled("gw-1", "dev-A", Some("d1"), unaddressed.clone(), T0 + 1));
        assert!(!mixed.not_entitled("gw-1", "dev-A", Some("d1"), unaddressed, T0 + 2));

        let mut port_rules = State::default();
        let addressed = |port| Addresses {
            gateway_hostname: Some("crm.acme.internal".to_string()),
            destination_port: Some(port),
            ..Addresses::default()
        };
        assert!(port_rules.not_entitled("gw-1", "dev-A", None, addressed(443), T0));
        assert!(!port_rules.not_entitled("gw-1", "dev-A", None, addressed(8080), T0 + 1));
    }
}
