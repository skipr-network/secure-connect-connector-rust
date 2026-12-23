//! Connector<->Gatekeeper flow-admission/release decision logic - the agreed contract from the
//! TT-1732 comment thread (2026-08-24 to 2026-08-26), transport-agnostic on purpose (fully testable
//! without a real socket).
//!
//! **TT-2144: this module no longer runs an HTTP server.** Gatekeeper used to call an axum router
//! exposed here directly, dialing *into* this Connector - which required an inbound firewall rule
//! on the Connector host, silently violating the spec's "no inbound port ever opened on the
//! customer's side" principle (found live: a Connector whose own `ufw` had no rule for the
//! admission port made every flow fail closed with an opaque timeout). The channel is now
//! Connector-initiated instead - see `admission_poller`, which calls [`handle_flow_admission`] and
//! [`handle_flow_release`] directly after receiving a message over its own outbound long-poll to
//! Gatekeeper, rather than these being invoked from an axum handler here. [`ControlPlaneState`]
//! stays as the shared bundle both that module and this one's own tests need.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};

use crate::access::{AccessDecision, RefusalReason, decide_access, record_access_decision};
use crate::audit::{AuditEvent, AuditLog};
use crate::connection_events::is_reportable_name;
use crate::crypto;
use crate::dto::PortRule;
use crate::flow_table::{Dialled, FlowTable, Transport};
use crate::live_sessions::{self, LeaseCheck};
use crate::policy::PolicyStore;

#[derive(Debug, Clone, Deserialize)]
pub struct FlowAdmissionRequest {
    pub flow_id: String,
    pub gateway_id: String,
    /// Which node this flow's traffic arrives on - together with `port`,
    /// identifies the flow for the real packet-forwarding loops to gate on
    /// (`flow_table`, TT-1732 review, Tasneem finding #1).
    pub node_id: String,
    /// The translated source port Gatekeeper's NAT assigned this flow (spec
    /// §B.8) - with `node_id` and the dialled identity below, the flow's key in
    /// `flow_table`; without that identity (an older node), its key alongside
    /// `node_id` alone, as before TT-2639.
    pub port: u16,
    /// All three nullable together (TT-2145): Gatekeeper legitimately sends
    /// `null` for these when a flow's device isn't resolvable yet (spec
    /// §B.9's "relaying without a session signature" case) - typing them as
    /// required `String` made serde reject the entire request with a 422
    /// before any admission logic ever ran, so the intended "no signature ->
    /// refuse this flow" decision (with its own audit entry) was never
    /// reached; a schema-validation failure was masquerading as a real
    /// admission outcome.
    pub user_public_key: Option<String>,
    pub signature: Option<String>,
    pub signed_data: Option<String>,
    /// TT-2639 (spec §B.8): what the user dialled - with `node_id` and `port`, the flow's identity.
    /// Read leniently (`dialled`), never as required or typed fields: a node that predates them
    /// sends none, and one bad value must not reject the whole admission (the TT-2145 lesson above).
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub gateway_address: Option<String>,
    #[serde(default)]
    pub destination_port: Option<u16>,
    /// TT-4064 (spec §B.8): the flow's original source address as the node's connection tracking
    /// reports it - the tunnel address SecureConnect assigned to the device for its session. Only
    /// reported on the flow's connection event, never part of a decision. Read leniently, as the
    /// dialled identity is: an older node sends none, and an unusable value is left out rather than
    /// rejecting the admission.
    #[serde(default)]
    pub assigned_vpn_ip: Option<serde_json::Value>,
}

impl FlowAdmissionRequest {
    /// `assigned_vpn_ip` when it is an IP address, in its canonical form; `None` otherwise.
    pub fn assigned_vpn_ip(&self) -> Option<String> {
        lenient_assigned_vpn_ip(self.assigned_vpn_ip.as_ref(), Carrier::Flow(&self.flow_id))
    }

    /// The dialled identity, if the admission carries all of it in a usable form; `None` for a node
    /// that predates it (or sent something unusable), whose flow is then handled as before.
    pub fn dialled(&self) -> Option<Dialled> {
        Some(Dialled {
            transport: Transport::from_wire(self.transport.as_deref()?)?,
            gateway_address: self.gateway_address.as_deref()?.parse().ok()?,
            destination_port: self.destination_port?,
        })
    }
}

/// The message an `assigned_vpn_ip` came in, named in the warning about an unusable one so an
/// operator can tell which flow or lookup carried it (TT-4064, TT-4234).
#[derive(Clone, Copy)]
pub(crate) enum Carrier<'a> {
    /// A flow admission, by its `flow_id`.
    Flow(&'a str),
    /// A DNS admission, by its `correlation_id`.
    Dns(&'a str),
    /// A `name_not_found` note, which carries no id of its own.
    NameNote,
}

impl Carrier<'_> {
    fn warn_unusable(self, problem: &str) {
        match self {
            Carrier::Flow(flow_id) => tracing::warn!(
                %flow_id,
                "admission carries an assigned_vpn_ip that {problem} - leaving it out of the connection event"
            ),
            Carrier::Dns(correlation_id) => tracing::warn!(
                %correlation_id,
                "DNS admission carries an assigned_vpn_ip that {problem} - leaving it out of the connection event"
            ),
            Carrier::NameNote => tracing::warn!(
                "name_not_found note carries an assigned_vpn_ip that {problem} - leaving it out of the connection event"
            ),
        }
    }
}

/// An `assigned_vpn_ip` read leniently (TT-4064, TT-4234): an IP address in its canonical form, or
/// `None` when it is absent, null or unusable - never a reason to refuse what carries it. The value
/// itself is never logged (TT-2882).
pub(crate) fn lenient_assigned_vpn_ip(
    value: Option<&serde_json::Value>,
    carrier: Carrier<'_>,
) -> Option<String> {
    match value? {
        serde_json::Value::String(value) => match value.trim().parse::<std::net::IpAddr>() {
            Ok(address) => Some(address.to_string()),
            Err(_) => {
                carrier.warn_unusable("is not an IP address");
                None
            }
        },
        serde_json::Value::Null => None,
        _ => {
            carrier.warn_unusable("is not a string");
            None
        }
    }
}

/// What recording an allowed flow in the flow table came to (`handle_flow_admission`).
enum Recorded {
    Admitted,
    AdmittedWithoutDialledIdentity,
    AlreadyReleased,
    /// TT-3893: past `ADMISSION_DEADLINE` by the time the table was locked: a release handled while it
    /// waited may already have left the released-flow memory, so it is refused and not recorded.
    PastDeadline,
    /// TT-3770: a heartbeat accepted a snapshot without this flow's session between its lease check
    /// and here - that heartbeat's reconcile has already run, so admitting it now would outlive it.
    SessionEnded,
    /// TT-4265: a heartbeat applied address rules that no longer allow this flow between its check
    /// at admission and here - that heartbeat's reconcile has already run, so it is refused.
    AddressRuleRemoved,
    /// TT-4265 review: a heartbeat removed the gateway between the decision and here - its reconcile
    /// has already ended the gateway's flows, so this one is refused as an unknown gateway.
    GatewayRemoved,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FlowAdmissionResponse {
    pub flow_id: String,
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FlowReleaseRequest {
    pub flow_id: String,
    pub gateway_id: String,
    #[allow(dead_code)]
    pub port: u16,
}

/// Relayed from Gatekeeper's DNS resolver (spec §B.13, TT-2227) to ask whether a query for one of
/// this Connector's Private Gateway hostnames may be resolved for the querying session.
/// Deliberately shaped like `FlowAdmissionRequest` minus the flow-specific fields (`flow_id`,
/// `node_id`, `port`) - this is a resolve/don't-resolve decision against the same entitlement
/// data, not a NAT admission, so there is no flow to track. `hostname` isn't consulted by the
/// entitlement check itself (only `gateway_id` is - see `authenticate_and_decide`); it rides
/// along purely for this Connector's own logging, since Gatekeeper already resolved it to a
/// `gateway_id` before this request was ever sent.
#[derive(Debug, Clone, Deserialize)]
pub struct DnsAdmissionRequest {
    /// Gatekeeper-generated opaque id that must be echoed back in the admission-result POST so
    /// Gatekeeper can match the decision to the waiting DNS query. Keyed on the same
    /// `/api/connector/{connector_id}/admission-result` endpoint that flow admission uses.
    pub correlation_id: String,
    pub gateway_id: String,
    pub hostname: String,
    pub user_public_key: Option<String>,
    pub signature: Option<String>,
    pub signed_data: Option<String>,
    /// TT-4234 (spec §B.13 point 4): the query's source address, the tunnel address SecureConnect
    /// assigned to the device for its session. Only reported on a `not_entitled` denial, never part
    /// of the decision; read leniently, as a flow admission's is.
    #[serde(default)]
    pub assigned_vpn_ip: Option<serde_json::Value>,
}

/// TT-4065 (spec §B.13 point 6, §B.22 point 9): the node's note that a device looked up a name
/// under the Enterprise's own domains that is no Private Gateway hostname and that the public
/// resolver says does not exist. Needs no answer and is never waited for. Every field is optional
/// on the wire so a malformed note is dropped on its own instead of failing the whole poll response.
#[derive(Debug, Clone, Deserialize)]
pub struct NameNotFoundNote {
    pub name: Option<String>,
    pub domain: Option<String>,
    pub user_public_key: Option<String>,
    pub signature: Option<String>,
    pub signed_data: Option<String>,
    /// TT-4234 (spec §B.13 point 6): the lookup's source address, kept with the window of its
    /// first lookup and reported with it. Read leniently: a bad value is left out, never the note.
    #[serde(default)]
    pub assigned_vpn_ip: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DnsAdmissionResponse {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone)]
pub struct ControlPlaneState {
    pub policy_store: Arc<PolicyStore>,
    pub audit_log: Arc<AuditLog>,
    pub flow_table: Arc<Mutex<FlowTable>>,
    /// Hands a packet `admission_poller` reclaimed via `FlowTable::take_pending` back to
    /// `main::run_wireguard_receive_loop` - the only task allowed to write to the TUN device (see
    /// its own doc comment) - for forwarding, instead of that poller task needing TUN write access
    /// it was never given. `(node_id, packet_bytes)`. Tests that don't exercise this path construct
    /// this from an `unbounded_channel()` and just drop the receiver half - sending into a channel
    /// with no live receiver is a harmless no-op error this code ignores.
    pub recovered_packet_tx: tokio::sync::mpsc::UnboundedSender<(String, Vec<u8>)>,
    /// TT-2250 (spec §B.22): where admissions record connections and denials. `None` in tests that
    /// do not exercise connection events.
    pub connection_events: Option<Arc<crate::connection_events::ConnectionEvents>>,
    /// TT-4064 (spec §B.22 point 5): the cached address of a port rule's internal host name, for
    /// the connection event of a flow it serves. Read only; `main`'s heartbeat refreshes it.
    pub dns_cache: Arc<crate::dns_cache::DnsCache>,
}

/// What `authenticate_and_decide` resolves to - shared between flow admission and DNS admission,
/// since both are "prove who's asking, then check the same entitlement list" against the same
/// `gateway_id`, just with a different thing to do once admitted (track a flow vs. answer a DNS
/// query).
enum AdmissionOutcome {
    Allowed {
        device_public_key: String,
        /// TT-2250: from the matched entitlement row, never from the caller.
        user_id: String,
        rules: Vec<PortRule>,
        /// TT-4064: the gateway's hostname in the bundle that admitted it.
        gateway_hostname: String,
        /// TT-3770: the digest of the session token the signed data carried, if any.
        session_digest: Option<String>,
        /// TT-3893: the latest moment the flow may still be recorded - `ADMISSION_DEADLINE` after it
        /// arrived. Checked again under the flow-table lock, so an admission delayed after it took its
        /// slot back (an audit write, say) is never recorded past the released-flow memory.
        admit_by: std::time::Instant,
    },
    Refused(&'static str),
    /// TT-3770 (spec §B.9 point 1), DNS only: no decision - the session's digest did not turn up
    /// within the DNS wait, or the kept snapshot is too old. Nothing is posted, so the node answers
    /// SERVFAIL on its own timeout, which clients do not cache as "does not exist" (§B.13 points 4
    /// and 5).
    Undecided(&'static str),
}

/// What the user addressed with an admission, for the report of a `not_entitled` refusal (TT-4234,
/// spec §B.22 point 5). Never part of the decision.
#[derive(Default)]
struct Addressed {
    /// The looked-up hostname with no port, or the dialled gateway address with the dialled port.
    address: Option<(String, Option<u16>)>,
    assigned_vpn_ip: Option<String>,
    /// TT-4265: a flow's dialled identity, which an Internal addresses gateway's rules decide on.
    /// `None` for a DNS admission and from a node that predates the identity.
    dialled: Option<Dialled>,
}

/// TT-4265: the local audit reason of a flow to an Internal addresses gateway that no address rule
/// allows - also when the node sent no dialled identity to decide on. On the wire it is
/// `not_entitled`: the four-value vocabulary of the TT-1732 contract has no other fit.
pub(crate) const REASON_NO_MATCHING_ADDRESS_RULE: &str = "no_matching_address_rule";

/// Which admission the lease check is for: a flow waits up to `flow_wait` for a fresher snapshot, a
/// DNS check up to the shorter `dns_wait`, below the node's DNS admission timeout.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AdmissionKind {
    Flow,
    Dns,
}

/// The lease binding's answer for a key the entitlement check allowed (TT-3770, spec §B.9 point 1).
enum LeaseOutcome {
    Admit,
    Refuse(&'static str),
    Undecided(&'static str),
}

/// TT-3770 (spec §B.9 point 1): the lease check, after the signature and entitlement checks. A digest
/// not in the snapshot asks for one off-schedule heartbeat. A flow then waits, until `flow_wait` after
/// it arrived, and is re-checked on every snapshot change: admitted once its digest is there, refused
/// once a snapshot requested after it arrived still lacks it - with no second fetch. A DNS check waits
/// the same way until `dns_wait` after it arrived, and gets no decision instead of a refusal. Either
/// drops its admission `slot` while it waits, so waiting admissions never stall the node's other
/// admissions and releases.
async fn lease_decision(
    policy_store: &PolicyStore,
    device_public_key: &str,
    digest: Option<&str>,
    arrived: std::time::Instant,
    kind: AdmissionKind,
    slot: &mut Option<AdmissionSlot>,
) -> LeaseOutcome {
    let sessions = policy_store.live_sessions();
    let wait = match kind {
        AdmissionKind::Flow => sessions.settings().flow_wait,
        AdmissionKind::Dns => sessions.settings().dns_wait,
    };
    let deadline = tokio::time::Instant::from_std(arrived + wait);
    let mut changes = sessions.subscribe();
    let mut asked = false;
    loop {
        // Read before the check: a change landing in between is seen on the next round.
        let latest_requested_at = *changes.borrow_and_update();
        match sessions.check(device_public_key, digest) {
            LeaseCheck::Admit => return LeaseOutcome::Admit,
            LeaseCheck::Refuse(reason)
                if kind == AdmissionKind::Dns
                    && reason == live_sessions::REASON_SNAPSHOT_TOO_OLD =>
            {
                return LeaseOutcome::Undecided(reason);
            }
            LeaseCheck::Refuse(reason) => return LeaseOutcome::Refuse(reason),
            LeaseCheck::Unknown => {}
        }
        // Absent from a snapshot fetched after the admission arrived: decided, nothing to fetch.
        if latest_requested_at.is_some_and(|requested_at| requested_at > arrived) {
            return match kind {
                AdmissionKind::Flow => LeaseOutcome::Refuse(live_sessions::REASON_NOT_IN_SNAPSHOT),
                AdmissionKind::Dns => {
                    LeaseOutcome::Undecided(live_sessions::REASON_NOT_IN_SNAPSHOT)
                }
            };
        }
        if !asked {
            asked = true;
            sessions.request_refresh();
            if let Some(slot) = slot.as_mut() {
                slot.release();
            }
        }
        let changed = tokio::time::timeout_at(deadline, changes.changed()).await;
        if !matches!(changed, Ok(Ok(()))) {
            return match kind {
                AdmissionKind::Flow => {
                    LeaseOutcome::Refuse(live_sessions::REASON_NO_SNAPSHOT_IN_TIME)
                }
                AdmissionKind::Dns => {
                    LeaseOutcome::Undecided(live_sessions::REASON_NO_SNAPSHOT_IN_TIME)
                }
            };
        }
    }
}

/// The node's admission slot an admission holds (`admission_poller`, TT-2298). A flow waiting for a
/// fresher live-session snapshot gives it back while it waits and takes one again before it goes
/// on, so waiting flows never stall the node's other admissions and releases (TT-3770).
pub(crate) struct AdmissionSlot {
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl AdmissionSlot {
    pub(crate) fn new(
        semaphore: std::sync::Arc<tokio::sync::Semaphore>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        Self {
            semaphore,
            permit: Some(permit),
        }
    }

    fn release(&mut self) {
        self.permit = None;
    }

    /// Takes a slot back unless `deadline` passes first; false when no slot came free in time.
    async fn reacquire_until(&mut self, deadline: tokio::time::Instant) -> bool {
        if self.permit.is_some() {
            return true;
        }
        match tokio::time::timeout_at(deadline, self.semaphore.clone().acquire_owned()).await {
            Ok(Ok(permit)) => {
                self.permit = Some(permit);
                true
            }
            _ => false,
        }
    }
}

/// TT-3893: the latest an admission may take its slot back, counted from its arrival. Above
/// Gatekeeper's own admission-result timeout (10 s by default), and below `RELEASED_FLOW_MEMORY`,
/// so a release handled while the admission waited is still remembered when the admission would
/// record the flow - a later one would record a flow already released, and the address's next
/// owner (whose allow the release's confirmation unblocks) would send under it.
pub(crate) const ADMISSION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);
const _: () =
    assert!(ADMISSION_DEADLINE.as_secs() < crate::flow_table::RELEASED_FLOW_MEMORY.as_secs());

/// `ADMISSION_DEADLINE`, which a test may shorten for its own thread.
fn admission_deadline() -> std::time::Duration {
    #[cfg(test)]
    if let Some(deadline) = tests::ADMISSION_DEADLINE_OVERRIDE.with(std::cell::Cell::get) {
        return deadline;
    }
    ADMISSION_DEADLINE
}

/// The reason logged for an admission dropped at `ADMISSION_DEADLINE`.
const REASON_NO_SLOT_IN_TIME: &str = "no_admission_slot_in_time";

/// The fixed wire reason (TT-1732 contract) for a lease-binding refusal: a missing token is an
/// authentication failure; a session whose lease is not live is an expired entitlement.
fn lease_wire_reason(reason: &str) -> &'static str {
    if reason == live_sessions::REASON_NO_TOKEN {
        "invalid_signature"
    } else {
        "expired_entitlement"
    }
}

/// Authentication and entitlement decision shared by `handle_flow_admission` and
/// `handle_dns_admission` - the exact same proof-of-identity and entitlement check spec §B.9
/// describes, independent of what's being admitted (a flow's NAT'd port vs. a DNS answer).
/// Extracted from `handle_flow_admission` (TT-2227) rather than duplicated, so the two admission
/// paths can never drift on what counts as a valid signature or a matching entitlement.
#[allow(clippy::too_many_arguments)]
async fn authenticate_and_decide(
    policy_store: &PolicyStore,
    audit_log: &AuditLog,
    gateway_id: &str,
    user_public_key: Option<String>,
    signature: Option<String>,
    signed_data: Option<String>,
    kind: AdmissionKind,
    slot: &mut Option<AdmissionSlot>,
    events: Option<&crate::connection_events::ConnectionEvents>,
    addressed: Addressed,
) -> AdmissionOutcome {
    let arrived = std::time::Instant::now();
    // TT-2145: a null signature triple is a normal, anticipated input (spec
    // §B.9), not a malformed request - handle it as a considered "no
    // signature presented -> refuse" decision, with its own audit entry,
    // before ever touching decoding/verification. Deliberately not folded
    // into the invalid_signature branch below: that one always has a
    // device_public_key to record, this one usually doesn't.
    let audit_key_if_missing = user_public_key.clone().unwrap_or_default();
    let (Some(user_public_key), Some(signature), Some(signed_data)) =
        (user_public_key, signature, signed_data)
    else {
        if let Err(error) = audit_log
            .record(AuditEvent::AccessRefused {
                gateway_id: gateway_id.to_string(),
                device_public_key: audit_key_if_missing,
                reason: "no_signature_presented".to_string(),
            })
            .await
        {
            tracing::error!(%error, "failed to write no-signature audit entry");
        }
        // Fixed four-value wire vocabulary (TT-1732 contract) has no
        // dedicated "no signature" value - same bucket as any other
        // authentication failure from the caller's perspective.
        return AdmissionOutcome::Refused("invalid_signature");
    };

    // Authentication first (spec §B.9): proves possession of user_public_key,
    // not a claimed name. A request that fails this never reaches the
    // entitlement lookup below, regardless of what gateway_id it names.
    //
    // `signed_data` on the wire is itself the base64 *encoding* of the JSON
    // payload the device actually signed (TT-2107) - not the signed bytes
    // themselves, the way `heartbeat.rs`'s `body_bytes` already are for
    // Agent's own signature. Passing the wire string's own bytes straight
    // through (the bug this replaces) verifies against the wrong message
    // every time, regardless of how correct the key/curve/signature parsing
    // otherwise is - confirmed live: a real captured (key, signature,
    // signed_data) triple only verifies once signed_data is base64-decoded
    // first. A decode failure here is treated the same as any other
    // malformed-signature input - refused, not propagated.
    //
    // A failed signature is itself a deny decision (acceptance criteria:
    // "Connector... makes an allow/deny decision... a local audit entry is
    // recorded"), not just an early exit - best-effort, same as
    // decide_access_and_audit.
    let Some(signed_message) = verified_signed_message(&user_public_key, &signature, &signed_data)
    else {
        if let Err(error) = audit_log
            .record(AuditEvent::AccessRefused {
                gateway_id: gateway_id.to_string(),
                device_public_key: user_public_key.clone(),
                reason: "invalid_signature".to_string(),
            })
            .await
        {
            tracing::error!(%error, "failed to write invalid-signature audit entry");
        }
        return AdmissionOutcome::Refused("invalid_signature");
    };

    // A cryptographically valid signature proves possession of
    // user_public_key (spec §B.9); which gateway_id it's presented for is
    // not something the Connector restricts here. TT-1732's original
    // cross-gateway-replay guard (Tasneem's finding) bound a session
    // signature to only the *first* gateway_id it touched, but the spec
    // (§B.5/§B.9, and TT-1732's own acceptance criteria - "it stores
    // policies, entitlement lists, and node list for all attached
    // gateways") requires one session to reach every Private Gateway at
    // this Connector's single Location without reconnecting; a Connector
    // process never serves more than one Location, so there is nothing to
    // gain security-wise from refusing a valid signature reused across
    // gateways it's already legitimately presenting to on this same
    // Connector. Authorization is still decided per request below, against
    // the current entitlement list for the named gateway_id specifically -
    // this only removes a same-Connector restriction the spec never called
    // for.
    // TT-3770: the session the signed data was made for; TT-2250 reports it with a denial too.
    let session_digest = live_sessions::session_digest(&signed_message);
    let decision = decide_access(policy_store, gateway_id, &user_public_key);
    let (rules, user_id, gateway_hostname, address_rules) = match &decision {
        AccessDecision::Allowed {
            rules,
            user_id,
            gateway_hostname,
            address_rules,
        } => (
            rules.clone(),
            user_id.clone(),
            gateway_hostname.clone(),
            address_rules.clone(),
        ),
        AccessDecision::NotEntitled {
            rules,
            address_gateway,
        } => {
            let reason = RefusalReason::NotEntitled;
            record_access_decision(
                audit_log,
                gateway_id,
                &user_public_key,
                &decision,
                Some(reason.as_audit_str()),
            )
            .await;
            // TT-4234 (spec §B.22 point 5): what the user addressed, and where the gateway leads by
            // the rules of the bundle that refused the device. TT-4248: a flow to an Internal
            // addresses gateway is reported as a refusal by its address rules is - the transport and
            // the internal address and port dialled - so each one the device tries is seen.
            if let Some(events) = events {
                let addresses = match addressed.dialled {
                    Some(dialled) if *address_gateway => {
                        address_refusal(dialled, addressed.assigned_vpn_ip)
                    }
                    _ => crate::connection_events::Addresses::of_not_entitled(
                        addressed.address,
                        rules,
                        addressed.assigned_vpn_ip,
                    ),
                };
                events.not_entitled(
                    gateway_id,
                    &user_public_key,
                    session_digest.as_deref(),
                    addresses,
                    chrono::Utc::now().timestamp_millis(),
                );
            }
            return AdmissionOutcome::Refused(reason.as_wire_str());
        }
        AccessDecision::Refused(reason) => {
            let reason = *reason;
            record_access_decision(
                audit_log,
                gateway_id,
                &user_public_key,
                &decision,
                Some(reason.as_audit_str()),
            )
            .await;
            record_denial(
                events,
                gateway_id,
                &user_public_key,
                session_digest.as_deref(),
                reason.as_audit_str(),
            );
            return AdmissionOutcome::Refused(reason.as_wire_str());
        }
    };

    // TT-4265: an Internal addresses gateway admits a flow only when one of its rules allows the
    // dialled address, transport and port - refused here, at admission, before the lease check so a
    // refused flow never costs a heartbeat. No dialled identity (an older node) leaves nothing to
    // decide on: refused too (fail closed).
    // Review finding: an Internal addresses gateway has no name, so no DNS admission is ever for it;
    // one that arrives anyway is refused rather than answered without any rule checked.
    if kind == AdmissionKind::Dns && address_rules.is_some() {
        record_access_decision(
            audit_log,
            gateway_id,
            &user_public_key,
            &decision,
            Some(REASON_NO_MATCHING_ADDRESS_RULE),
        )
        .await;
        return AdmissionOutcome::Refused(RefusalReason::NotEntitled.as_wire_str());
    }
    if kind == AdmissionKind::Flow
        && let Some(address_rules) = &address_rules
        && !addressed.dialled.is_some_and(|dialled| {
            address_rules.allows(
                dialled.transport,
                dialled.gateway_address,
                dialled.destination_port,
            )
        })
    {
        refuse_by_address_rules(
            audit_log,
            events,
            gateway_id,
            &user_public_key,
            session_digest.as_deref(),
            addressed.dialled,
            addressed.assigned_vpn_ip,
        )
        .await;
        return AdmissionOutcome::Refused(RefusalReason::NotEntitled.as_wire_str());
    }

    // TT-3770 (spec §B.9 point 1): with the Zero Trust module on, the proof counts only while the
    // lease of the session it was signed for lives. Checked after the entitlement, so an unknown
    // digest only ever costs a heartbeat for a key that is entitled; audited once decided.
    let lease = lease_decision(
        policy_store,
        &user_public_key,
        session_digest.as_deref(),
        arrived,
        kind,
        slot,
    )
    .await;
    // An undecided DNS check posts nothing, so it needs no slot back. An admission that cannot get one
    // back by its deadline is not decided: nothing is recorded, and a flow is refused (fail closed).
    if !matches!(lease, LeaseOutcome::Undecided(_))
        && let Some(slot) = slot.as_mut()
        && !slot
            .reacquire_until(tokio::time::Instant::from_std(
                arrived + admission_deadline(),
            ))
            .await
    {
        tracing::warn!(%gateway_id, "admission dropped: no admission slot came free before its deadline");
        return AdmissionOutcome::Undecided(REASON_NO_SLOT_IN_TIME);
    }
    match lease {
        LeaseOutcome::Admit => {
            record_access_decision(audit_log, gateway_id, &user_public_key, &decision, None).await;
            AdmissionOutcome::Allowed {
                device_public_key: user_public_key,
                user_id,
                rules,
                gateway_hostname,
                session_digest,
                admit_by: arrived + admission_deadline(),
            }
        }
        LeaseOutcome::Refuse(reason) => {
            record_access_decision(
                audit_log,
                gateway_id,
                &user_public_key,
                &decision,
                Some(reason),
            )
            .await;
            record_denial(
                events,
                gateway_id,
                &user_public_key,
                session_digest.as_deref(),
                reason,
            );
            AdmissionOutcome::Refused(lease_wire_reason(reason))
        }
        LeaseOutcome::Undecided(reason) => AdmissionOutcome::Undecided(reason),
    }
}

/// TT-4265: records a flow no address rule of its Internal addresses gateway allows - the local audit
/// entry and a `port_not_open` denial with the dialled internal address and port (spec §B.22 point 3;
/// TT-4248 refines how the Portal shows it). Without a dialled identity there is nothing to report
/// but the audit entry.
async fn refuse_by_address_rules(
    audit_log: &AuditLog,
    events: Option<&crate::connection_events::ConnectionEvents>,
    gateway_id: &str,
    device_public_key: &str,
    session_digest: Option<&str>,
    dialled: Option<Dialled>,
    assigned_vpn_ip: Option<String>,
) {
    if dialled.is_none() {
        tracing::warn!(%gateway_id, "refused a flow to an Internal addresses gateway: the node sent no dialled address to decide on");
    }
    if let Err(error) = audit_log
        .record(AuditEvent::AccessRefused {
            gateway_id: gateway_id.to_string(),
            device_public_key: device_public_key.to_string(),
            reason: REASON_NO_MATCHING_ADDRESS_RULE.to_string(),
        })
        .await
    {
        tracing::error!(%error, "failed to write address-rule refusal audit entry");
    }
    if let (Some(events), Some(dialled)) = (events, dialled) {
        events.port_not_open(
            gateway_id,
            device_public_key,
            session_digest,
            address_refusal(dialled, assigned_vpn_ip),
            chrono::Utc::now().timestamp_millis(),
        );
    }
}

/// The addresses a refused flow to an Internal addresses gateway is reported with: the transport,
/// the internal address and port dialled, and the device's assigned address - for a refusal by the
/// address rules (TT-4265) and for a device without a role on the gateway (TT-4248).
fn address_refusal(
    dialled: Dialled,
    assigned_vpn_ip: Option<String>,
) -> crate::connection_events::Addresses {
    let mut addresses = crate::connection_events::Addresses::of_flow(
        "",
        Some(dialled),
        None,
        None,
        assigned_vpn_ip,
    );
    addresses.internal_host = Some(dialled.gateway_address.to_string());
    addresses.internal_port = Some(dialled.destination_port);
    addresses
}

/// The signed message, once `signature` over the base64-decoded `signed_data` verifies with
/// `user_public_key` (spec §B.9 point 1); `None` when either step fails. Shared by every admission
/// and the `name_not_found` note (TT-4065), so they can never drift on what counts as valid.
fn verified_signed_message(
    user_public_key: &str,
    signature: &str,
    signed_data: &str,
) -> Option<Vec<u8>> {
    let signed_message = BASE64.decode(signed_data).ok()?;
    crypto::verify_base64(user_public_key, &signed_message, signature).then_some(signed_message)
}

/// TT-4065 (spec §B.22 point 9): a `name_not_found` note becomes a report, collapsed like a denial.
/// The signature is checked as for any admission; a note that fails it, or that lacks a field, is
/// dropped without a report. No entitlement or lease check: the name is no gateway. Memory only
/// (TT-2514): the poll loop never waits for the disk. Returns true when a row was queued.
///
/// The name and the device key are a browsing record (TT-2882): never logged above DEBUG, and a
/// dropped note logs neither.
pub fn handle_name_not_found(
    note: NameNotFoundNote,
    events: Option<&crate::connection_events::ConnectionEvents>,
) -> bool {
    let Some(events) = events else {
        return false;
    };
    let (Some(name), Some(domain), Some(user_public_key), Some(signature), Some(signed_data)) = (
        note.name,
        note.domain,
        note.user_public_key,
        note.signature,
        note.signed_data,
    ) else {
        tracing::debug!("name_not_found note without all its fields - dropped");
        return false;
    };
    // The Portal rejects an empty name or domain; one longer than a DNS name could never fit a
    // heartbeat and would hold up every report behind it.
    if !is_reportable_name(&name) || !is_reportable_name(&domain) {
        tracing::debug!("name_not_found note with an empty or over-long name or domain - dropped");
        return false;
    }
    let Some(signed_message) = verified_signed_message(&user_public_key, &signature, &signed_data)
    else {
        tracing::debug!("name_not_found note whose signature does not verify - dropped");
        return false;
    };
    let session_digest = live_sessions::session_digest(&signed_message);
    let assigned_vpn_ip = lenient_assigned_vpn_ip(note.assigned_vpn_ip.as_ref(), Carrier::NameNote);
    events.name_not_found(
        &user_public_key,
        session_digest.as_deref(),
        &name,
        &domain,
        assigned_vpn_ip.as_deref(),
        chrono::Utc::now().timestamp_millis(),
    )
}

/// Writes `name_not_found_reported` (TT-4065, spec §B.22 point 9) for every `name_not_found`
/// report not logged yet: the report id only, never the name or the device key. Then writes
/// `name_not_found_notes_dropped` with the count of notes dropped since, if any. An id is
/// forgotten only once its entry is written; after a failed write the rest wait for the next call
/// (every heartbeat makes one), and a stop in between can at worst log one report twice, never
/// lose it (TT-4171 review).
pub async fn record_name_reports(
    audit_log: &AuditLog,
    events: &crate::connection_events::ConnectionEvents,
) {
    let _one_writer = events.name_audit().await;
    let mut written = Vec::new();
    for report_id in events.unlogged_name_reports() {
        match audit_log
            .record(AuditEvent::NameNotFoundReported {
                report_id: report_id.clone(),
            })
            .await
        {
            Ok(()) => written.push(report_id),
            Err(error) => {
                tracing::error!(%error, "failed to write name_not_found_reported audit entry - kept for the next attempt");
                break;
            }
        }
    }
    events.name_reports_logged(&written);
    // Notes dropped because every name window was open (§B.22 point 9): counted once written.
    let dropped = events.unlogged_dropped_notes();
    if dropped > 0 {
        tracing::warn!(
            dropped,
            "name_not_found notes dropped - every name window was open"
        );
        match audit_log
            .record(AuditEvent::NameNotFoundNotesDropped { count: dropped })
            .await
        {
            Ok(()) => events.dropped_notes_logged(dropped),
            Err(error) => {
                tracing::error!(%error, "failed to write name_not_found_notes_dropped audit entry - kept for the next attempt");
            }
        }
    }
}

/// TT-2250 (spec §B.22 point 3): an entitlement or lease refusal becomes a denied connection event.
/// A signature refusal never reaches here: its key is unproven. Memory only (TT-2514): the
/// refusal's reply never waits for the disk; the state's background writer saves it.
fn record_denial(
    events: Option<&crate::connection_events::ConnectionEvents>,
    gateway_id: &str,
    device_public_key: &str,
    session_digest: Option<&str>,
    reason: &str,
) {
    if let Some(events) = events {
        events.denied(
            gateway_id,
            device_public_key,
            session_digest,
            reason,
            chrono::Utc::now().timestamp_millis(),
        );
    }
}

/// The decision logic `admission_poller` calls once it has received one admission message over its
/// own long-poll to Gatekeeper - previously invoked from an axum handler here directly (pre-TT-2144),
/// now called from that module's own task after HTTP JSON extraction happens there instead. Public
/// so it stays independently testable (as its own unit tests below do) without an HTTP round trip.
#[cfg(test)]
pub(crate) async fn handle_flow_admission(
    policy_store: &PolicyStore,
    audit_log: &AuditLog,
    flow_table: &Mutex<FlowTable>,
    request: FlowAdmissionRequest,
) -> FlowAdmissionResponse {
    handle_flow_admission_in_slot(
        policy_store,
        audit_log,
        flow_table,
        request,
        &mut None,
        None,
        None,
    )
    .await
}

/// `handle_flow_admission`, holding the node's admission `slot` (`admission_poller`), which it drops
/// while it waits for a fresher live-session snapshot (TT-3770). `dns_cache` gives a connection event
/// the address its rule's internal host name resolved to (TT-4064) - read from the cache, never
/// looked up here.
pub(crate) async fn handle_flow_admission_in_slot(
    policy_store: &PolicyStore,
    audit_log: &AuditLog,
    flow_table: &Mutex<FlowTable>,
    request: FlowAdmissionRequest,
    slot: &mut Option<AdmissionSlot>,
    events: Option<&crate::connection_events::ConnectionEvents>,
    dns_cache: Option<&crate::dns_cache::DnsCache>,
) -> FlowAdmissionResponse {
    let dialled = request.dialled();
    let assigned_vpn_ip = request.assigned_vpn_ip();
    let outcome = authenticate_and_decide(
        policy_store,
        audit_log,
        &request.gateway_id,
        request.user_public_key,
        request.signature,
        request.signed_data,
        AdmissionKind::Flow,
        slot,
        events,
        Addressed {
            // TT-4234: the dialled gateway address with the dialled port; none from an older node.
            address: dialled.map(|dialled| {
                (
                    dialled.gateway_address.to_string(),
                    Some(dialled.destination_port),
                )
            }),
            assigned_vpn_ip: assigned_vpn_ip.clone(),
            dialled,
        },
    )
    .await;

    match outcome {
        AdmissionOutcome::Allowed {
            device_public_key,
            user_id,
            rules,
            gateway_hostname,
            session_digest,
            admit_by,
        } => {
            // The real forwarding loops (`main`) only forward traffic for a
            // (node_id, port) pair present here, in both directions
            // (forward: TT-1732 review finding #1 - "a refused, or never
            // checked, device's traffic could still be forwarded once its
            // IP was learned"; reverse/reply routing: TT-1847) - nothing is
            // forwardable or routable until it's recorded as admitted right
            // here. The gateway's port rules ride along so the forwarding loop
            // can also check *where* traffic is headed, not just that the flow
            // is admitted (TT-2046, TT-2514) - being entitled to a gateway says
            // nothing about which ports it opens or where they lead.
            // TT-2298: admissions run concurrently with the poll loop, so this flow's release may
            // already have been handled. Checked under the same lock as the admit below, so a
            // release cannot slip in between; admitting it now would leave a closed flow admitted.
            // TT-2639: identified by what the user dialled too, when the node sends it (spec §B.8).
            // The lock is scoped to this block: its guard must not be held across an await.
            // TT-2514: the rule this flow's packets will be forwarded by, named in the log below.
            let admitted_device_key = device_public_key.clone();
            let admitted_session = session_digest.clone();
            // TT-4265 review: the connection a flow to an Internal addresses gateway belongs to - its
            // address's own, or past the session's cap the whole gateway's (`None`). Decided before
            // the flow-table lock, as the events have a lock of their own, and used for the table's
            // flow and the events alike, so a connection's end counts the flows it really has.
            let address_connection = dialled.map(|dialled| {
                let own = crate::connection_events::RuleKey::of_address(dialled);
                match events {
                    Some(events) => events.address_connection(
                        &request.gateway_id,
                        &admitted_device_key,
                        admitted_session.as_deref(),
                        own,
                    ),
                    None => Some(own),
                }
            });
            let (recorded, rule, port_open, address_gateway) = {
                let mut table = flow_table.lock().expect("flow table lock poisoned");
                // TT-2514 review: a heartbeat may have changed the gateway's rules since they were
                // read above. Those it applied are taken here, under the lock `update_rules` holds,
                // so this flow is never admitted by a rule that heartbeat removed.
                // TT-4265: the address rules of an Internal addresses gateway are the policy's in
                // force, read here: a heartbeat replaces the policy first and gives the table its
                // rules only after its audit writes and dialling (review finding: a rule it had just
                // added was refused by the table's old ones in between). A flow admitted here by
                // rules that heartbeat then replaces is re-checked by the table's update, which runs
                // under this lock after the policy has changed. The gateway's type is the policy's
                // too: one a heartbeat turned from one kind into the other is decided by its new
                // rules. An allowed flow is forwarded to the address and port it dialled, unchanged:
                // its one rule says so, and the rest of the forwarding path (source port, replies) is
                // the port rules'.
                let in_force = policy_store.gateway_address_rules(&request.gateway_id);
                let gateway_removed = in_force.is_none();
                let address_rules = in_force.flatten();
                let still_allowed = match (&address_rules, dialled) {
                    (None, _) => true,
                    (Some(address_rules), Some(dialled)) => address_rules.allows(
                        dialled.transport,
                        dialled.gateway_address,
                        dialled.destination_port,
                    ),
                    (Some(_), None) => false,
                };
                let rules = match (&address_rules, dialled) {
                    (Some(_), Some(dialled)) => vec![crate::flow_table::dialled_rule(dialled)],
                    (Some(_), None) => Vec::new(),
                    (None, _) => table
                        .current_rules(&request.gateway_id)
                        .map(<[PortRule]>::to_vec)
                        .unwrap_or(rules),
                };
                let rule = dialled.map(|dialled| {
                    crate::flow_table::matching_rule(
                        &rules,
                        Some(dialled.transport),
                        dialled.destination_port,
                    )
                    .cloned()
                });
                // TT-4064: no rule at all opens the dialled port - `port_not_open`, unlike two that
                // both open it (refused at forwarding, reported as neither).
                let port_open = dialled.is_none_or(|dialled| {
                    crate::flow_table::any_rule_opens(
                        &rules,
                        dialled.transport,
                        dialled.destination_port,
                    )
                });
                // TT-3770: under the lock `reconcile_lease_ends` also holds, so the flow is either
                // inserted before that reconcile (which then ends it) or refused here.
                let recorded = if std::time::Instant::now() > admit_by {
                    Recorded::PastDeadline
                } else if gateway_removed {
                    Recorded::GatewayRemoved
                } else if !still_allowed {
                    Recorded::AddressRuleRemoved
                } else if table.was_recently_released(&request.flow_id) {
                    Recorded::AlreadyReleased
                } else if !policy_store
                    .live_sessions()
                    .is_live(&device_public_key, session_digest.as_deref())
                {
                    Recorded::SessionEnded
                } else {
                    let session = crate::flow_table::FlowSession {
                        session_digest,
                        user_id: user_id.clone(),
                        assigned_vpn_ip: assigned_vpn_ip.clone(),
                    };
                    match (&address_rules, dialled) {
                        (Some(_), Some(dialled)) => table.admit_address_flow(
                            request.node_id.clone(),
                            request.port,
                            dialled,
                            request.gateway_id.clone(),
                            request.flow_id.clone(),
                            device_public_key,
                            session,
                            address_connection.clone().flatten(),
                        ),
                        _ => table.admit_session_flow(
                            request.node_id.clone(),
                            request.port,
                            dialled,
                            request.gateway_id.clone(),
                            request.flow_id.clone(),
                            device_public_key,
                            rules,
                            session,
                        ),
                    }
                    match dialled {
                        Some(_) => Recorded::Admitted,
                        None => Recorded::AdmittedWithoutDialledIdentity,
                    }
                };
                (recorded, rule, port_open, address_rules.is_some())
            };
            // TT-2519 (spec §B.10): the rule serving the flow goes to the local audit log too.
            let (port_rule, warning) = match (&recorded, rule.clone().flatten()) {
                (Recorded::Admitted, Some(rule)) => (Some(rule.to_string()), None),
                (Recorded::Admitted, None) => (
                    None,
                    Some("no single port rule serves the flow's transport and port".to_string()),
                ),
                (Recorded::AdmittedWithoutDialledIdentity, _) => (
                    None,
                    Some(
                        "the node sent no dialled port; only rules with equal ports serve the flow"
                            .to_string(),
                    ),
                ),
                (
                    Recorded::AlreadyReleased
                    | Recorded::SessionEnded
                    | Recorded::PastDeadline
                    | Recorded::AddressRuleRemoved
                    | Recorded::GatewayRemoved,
                    _,
                ) => (None, None),
            };
            if !matches!(
                recorded,
                Recorded::AlreadyReleased
                    | Recorded::SessionEnded
                    | Recorded::PastDeadline
                    | Recorded::AddressRuleRemoved
                    | Recorded::GatewayRemoved
            ) {
                // In the background (TT-2514 review): the admission's reply must not wait for a
                // second disk write - the access decision above is already recorded.
                let audit_log = audit_log.clone();
                let event = AuditEvent::FlowAdmitted {
                    flow_id: request.flow_id.clone(),
                    gateway_id: request.gateway_id.clone(),
                    device_public_key: admitted_device_key.clone(),
                    port_rule,
                    warning,
                };
                tokio::spawn(async move {
                    if let Err(error) = audit_log.record(event).await {
                        tracing::error!(%error, "failed to write flow-admitted audit entry");
                    }
                });
            }
            // TT-2250, TT-4064 (spec §B.22 points 1 and 3): the first flow of a connection - per
            // port rule, or per gateway for a node that sends no dialled identity - entered in the
            // table establishes it; a flow whose dialled port no rule opens is a `port_not_open`
            // denial instead. Memory only (TT-2514): the state's background writer saves it.
            let established = match events {
                Some(events)
                    if matches!(
                        recorded,
                        Recorded::Admitted | Recorded::AdmittedWithoutDialledIdentity
                    ) =>
                {
                    let served = rule.clone().flatten();
                    let internal_ip = served
                        .as_ref()
                        .zip(dns_cache)
                        .and_then(|(rule, cache)| cache.resolve(&rule.internal_host));
                    let mut addresses = crate::connection_events::Addresses::of_flow(
                        &gateway_hostname,
                        dialled,
                        served.as_ref(),
                        internal_ip,
                        assigned_vpn_ip.clone(),
                    );
                    let now_ms = chrono::Utc::now().timestamp_millis();
                    // TT-4265: an Internal addresses gateway's flow is keyed by the address dialled,
                    // or past the session's cap by the whole gateway - as the table recorded it. That
                    // connection stands for many addresses and ports, so it names none of them.
                    let rule = match (address_gateway, dialled) {
                        (true, Some(_)) => {
                            let connection = address_connection.clone().flatten();
                            if connection.is_none() {
                                addresses.transport = None;
                                addresses.destination_port = None;
                                addresses.internal_host = None;
                                addresses.internal_port = None;
                                addresses.internal_ip = None;
                            }
                            Some(connection)
                        }
                        _ => served
                            .as_ref()
                            .map(|served| Some(crate::connection_events::RuleKey::of(served))),
                    };
                    match (dialled, rule) {
                        (Some(_), None) if !port_open => {
                            events.port_not_open(
                                &request.gateway_id,
                                &admitted_device_key,
                                admitted_session.as_deref(),
                                // No rule serves it, so no internal address is known.
                                addresses,
                                now_ms,
                            );
                            None
                        }
                        // Two rules open it: refused at forwarding, neither established nor denied.
                        (Some(_), None) => None,
                        // Served by its rule, or without the dialled identity by none: per gateway.
                        (_, rule) => events.flow_admitted(
                            &crate::connection_events::ConnectionFlow {
                                key: crate::connection_events::ConnectionKey {
                                    gateway_id: request.gateway_id.clone(),
                                    device_public_key: admitted_device_key.clone(),
                                    session_digest: admitted_session.clone(),
                                    rule: rule.flatten(),
                                },
                                user_id: user_id.clone(),
                                node_id: request.node_id.clone(),
                                addresses,
                            },
                            now_ms,
                        ),
                    }
                }
                _ => None,
            };
            if let Some(connection_id) = established {
                let audit_log = audit_log.clone();
                let event = AuditEvent::ConnectionEstablished {
                    connection_id,
                    gateway_id: request.gateway_id.clone(),
                    device_public_key: admitted_device_key.clone(),
                };
                tokio::spawn(async move {
                    if let Err(error) = audit_log.record(event).await {
                        tracing::error!(%error, "failed to write connection-established audit entry");
                    }
                });
            }
            match recorded {
                Recorded::AddressRuleRemoved => {
                    tracing::info!(flow_id = %request.flow_id, gateway_id = %request.gateway_id, "a heartbeat removed the address rule that allowed the flow while it was being admitted - not admitting it");
                    refuse_by_address_rules(
                        audit_log,
                        events,
                        &request.gateway_id,
                        &admitted_device_key,
                        admitted_session.as_deref(),
                        dialled,
                        assigned_vpn_ip,
                    )
                    .await;
                    return FlowAdmissionResponse {
                        flow_id: request.flow_id,
                        decision: "refuse".to_string(),
                        reason: Some(RefusalReason::NotEntitled.as_wire_str().to_string()),
                    };
                }
                Recorded::SessionEnded => {
                    tracing::info!(flow_id = %request.flow_id, "the flow's session ended while it was being admitted - not admitting it");
                    record_denial(
                        events,
                        &request.gateway_id,
                        &admitted_device_key,
                        admitted_session.as_deref(),
                        live_sessions::REASON_NOT_IN_SNAPSHOT,
                    );
                    let audit_log = audit_log.clone();
                    let event = AuditEvent::AccessRefused {
                        gateway_id: request.gateway_id.clone(),
                        device_public_key: admitted_device_key,
                        reason: live_sessions::REASON_NOT_IN_SNAPSHOT.to_string(),
                    };
                    tokio::spawn(async move {
                        if let Err(error) = audit_log.record(event).await {
                            tracing::error!(%error, "failed to write session-ended audit entry");
                        }
                    });
                    return FlowAdmissionResponse {
                        flow_id: request.flow_id,
                        decision: "refuse".to_string(),
                        reason: Some("expired_entitlement".to_string()),
                    };
                }
                Recorded::GatewayRemoved => {
                    tracing::info!(flow_id = %request.flow_id, gateway_id = %request.gateway_id, "a heartbeat removed the gateway while the flow was being admitted - not admitting it");
                    return FlowAdmissionResponse {
                        flow_id: request.flow_id,
                        decision: "refuse".to_string(),
                        reason: Some(RefusalReason::UnknownGateway.as_wire_str().to_string()),
                    };
                }
                Recorded::PastDeadline => {
                    // Like a flow that got no slot back by its deadline: refused, never recorded, and no
                    // denial event - the device was entitled, the Connector only ran out of time.
                    tracing::warn!(flow_id = %request.flow_id, "admission reached the flow table past its deadline - not admitting it");
                    return FlowAdmissionResponse {
                        flow_id: request.flow_id,
                        decision: "refuse".to_string(),
                        reason: Some("expired_entitlement".to_string()),
                    };
                }
                Recorded::AlreadyReleased => {
                    tracing::warn!(flow_id = %request.flow_id, "flow was released before its admission finished - not admitting it");
                    return FlowAdmissionResponse {
                        flow_id: request.flow_id,
                        decision: "refuse".to_string(),
                        reason: Some("flow_already_released".to_string()),
                    };
                }
                Recorded::AdmittedWithoutDialledIdentity => tracing::warn!(
                    flow_id = %request.flow_id,
                    node_id = %request.node_id,
                    "admission carries no usable transport/gateway_address/destination_port - identifying this flow by node and translated port only; the node's Gatekeeper should be updated (TT-2639)"
                ),
                Recorded::Admitted => match rule.flatten() {
                    Some(rule) => tracing::info!(
                        flow_id = %request.flow_id,
                        gateway_id = %request.gateway_id,
                        %rule,
                        "flow admitted"
                    ),
                    None => tracing::warn!(
                        flow_id = %request.flow_id,
                        gateway_id = %request.gateway_id,
                        "flow admitted, but no single port rule of its gateway serves its transport and port - its packets will be dropped"
                    ),
                },
            }
            FlowAdmissionResponse {
                flow_id: request.flow_id,
                decision: "admit".to_string(),
                reason: None,
            }
        }
        AdmissionOutcome::Refused(reason) => FlowAdmissionResponse {
            flow_id: request.flow_id,
            decision: "refuse".to_string(),
            reason: Some(reason.to_string()),
        },
        // A flow that got no admission slot back by its deadline (or, should it ever happen, any other
        // undecided flow): refused, never recorded.
        AdmissionOutcome::Undecided(_) => FlowAdmissionResponse {
            flow_id: request.flow_id,
            decision: "refuse".to_string(),
            reason: Some("expired_entitlement".to_string()),
        },
    }
}

/// TT-2227: the same proof-of-identity and entitlement check `handle_flow_admission` already
/// applies to a NAT'd flow, applied instead to "may this hostname be resolved for this session" -
/// no flow to track, so nothing here touches `FlowTable`. Called by `admission_poller` when it
/// receives a `dns_admission` message over the Connector-initiated long-poll channel (TT-2144),
/// not from an inbound HTTP route.
///
/// `None` (TT-3770, spec §B.9 point 1) is no decision: nothing is posted back, so the node answers
/// SERVFAIL on its own timeout rather than an NXDOMAIN a client would cache.
#[cfg(test)]
pub(crate) async fn handle_dns_admission(
    policy_store: &PolicyStore,
    audit_log: &AuditLog,
    request: DnsAdmissionRequest,
) -> Option<DnsAdmissionResponse> {
    handle_dns_admission_in_slot(policy_store, audit_log, request, &mut None, None).await
}

/// `handle_dns_admission` holding the node's admission `slot`, which it gives back while it waits
/// for a fresher live-session snapshot (TT-3770).
pub(crate) async fn handle_dns_admission_in_slot(
    policy_store: &PolicyStore,
    audit_log: &AuditLog,
    request: DnsAdmissionRequest,
    slot: &mut Option<AdmissionSlot>,
    events: Option<&crate::connection_events::ConnectionEvents>,
) -> Option<DnsAdmissionResponse> {
    let outcome = authenticate_and_decide(
        policy_store,
        audit_log,
        &request.gateway_id,
        request.user_public_key,
        request.signature,
        request.signed_data,
        AdmissionKind::Dns,
        slot,
        events,
        Addressed {
            // TT-4234: the looked-up hostname, without a port. It comes from the node outside the
            // device's signature, so one that is not a DNS name in length is left out: it could
            // never fit a heartbeat and would hold up every report behind it.
            address: is_reportable_name(&request.hostname)
                .then(|| (request.hostname.clone(), None)),
            assigned_vpn_ip: lenient_assigned_vpn_ip(
                request.assigned_vpn_ip.as_ref(),
                Carrier::Dns(&request.correlation_id),
            ),
            dialled: None,
        },
    )
    .await;

    match outcome {
        AdmissionOutcome::Allowed { .. } => {
            tracing::info!(hostname = %request.hostname, gateway_id = %request.gateway_id, "DNS resolution admitted");
            Some(DnsAdmissionResponse {
                decision: "admit".to_string(),
                reason: None,
            })
        }
        AdmissionOutcome::Refused(reason) => {
            tracing::info!(hostname = %request.hostname, gateway_id = %request.gateway_id, %reason, "DNS resolution refused");
            Some(DnsAdmissionResponse {
                decision: "refuse".to_string(),
                reason: Some(reason.to_string()),
            })
        }
        AdmissionOutcome::Undecided(reason) => {
            tracing::info!(hostname = %request.hostname, gateway_id = %request.gateway_id, %reason, "DNS resolution not decided - nothing is posted, so the node answers on its own timeout");
            None
        }
    }
}

/// Real per-flow state (matching a release to the exact admitted flow, not
/// just its port) needs the actual traffic-forwarding slice to exist first -
/// there's nothing to release yet. For now this closes the loop on the
/// acceptance criteria's audit requirement ("Local audit is written... the
/// action completes"). `admission_poller` also removes the flow from
/// `flow_table` itself, right before calling this - this function only
/// handles the audit side, mirroring the pre-TT-2144 handler's own split.
pub(crate) async fn handle_flow_release(audit_log: &AuditLog, request: FlowReleaseRequest) {
    if let Err(error) = audit_log
        .record(AuditEvent::FlowReleased {
            flow_id: request.flow_id,
            gateway_id: request.gateway_id,
        })
        .await
    {
        tracing::error!(%error, "failed to write flow-release audit entry");
    }
}

#[cfg(test)]
mod tests {
    thread_local! {
        /// Set by a test to shorten `ADMISSION_DEADLINE` for admissions decided on its thread.
        pub(super) static ADMISSION_DEADLINE_OVERRIDE: std::cell::Cell<Option<std::time::Duration>> =
            const { std::cell::Cell::new(None) };
    }
    use super::*;
    use crate::dto::{ConnectorHeartbeatResponse, Entitlement, PolicyBundle, PolicyBundleEndpoint};

    fn store_with_entitled_device(
        gateway_id: &str,
        user_id: &str,
        device_public_key: &str,
    ) -> PolicyStore {
        let store = PolicyStore::new();
        store
            .apply(ConnectorHeartbeatResponse {
                connector_id: "c-1".to_string(),
                connector_public_key: None,
                connector_virtual_ip: Some("10.98.0.1".to_string()),
                generated_at: "2026-08-27T10:00:00Z".to_string(),
                expires_at: "2099-01-01T00:00:00Z".to_string(),
                nonce: "n1".to_string(),
                policy_bundles: vec![PolicyBundle {
                    gateway_id: gateway_id.to_string(),
                    location: "Amsterdam".to_string(),
                    hostname: "crm.internal.example.com".to_string(),
                    access_mode: "SELECTED_USERS".to_string(),
                    endpoints: vec![PolicyBundleEndpoint {
                        host: "10.0.0.5".to_string(),
                        port: 443,
                    }],
                    port_rules: None,
                    gateway_address: None,
                    address_rules: None,
                    entitlement_list: vec![Entitlement {
                        user_id: user_id.to_string(),
                        device_public_key: Some(device_public_key.to_string()),
                    }],
                }],
                node_list: vec![],
                zero_trust_enabled: None,
                live_sessions: None,
                connection_event_results: None,
            })
            .unwrap();
        store
    }

    /// `message` is the logical content a device would sign (e.g. a session
    /// nonce) - on the wire, `signed_data` carries its base64 *encoding*, not
    /// the raw bytes themselves (TT-2107: confirmed against a real captured
    /// mobile-app request), so this signs `message`'s raw bytes but stores
    /// `signed_data` as that signature's own base64-encoded input, matching
    /// `handle_flow_admission`'s real base64-decode-then-verify contract.
    fn admission_request(
        gateway_id: &str,
        signing_key: &ed25519_dalek::SigningKey,
        public_key_hex: &str,
        message: &str,
    ) -> FlowAdmissionRequest {
        FlowAdmissionRequest {
            flow_id: "flow-1".to_string(),
            gateway_id: gateway_id.to_string(),
            node_id: "n-1".to_string(),
            port: 51820,
            user_public_key: Some(public_key_hex.to_string()),
            signature: Some(crypto::sign_to_base64(signing_key, message.as_bytes())),
            signed_data: Some(BASE64.encode(message)),
            transport: None,
            gateway_address: None,
            destination_port: None,
            assigned_vpn_ip: None,
        }
    }

    fn flow_table() -> Mutex<FlowTable> {
        Mutex::new(FlowTable::new())
    }

    /// Mirrors `admission_request`'s signing convention - see its own doc comment for why
    /// `signed_data` carries `message`'s base64 *encoding*, not its raw bytes.
    fn dns_admission_request(
        gateway_id: &str,
        hostname: &str,
        signing_key: &ed25519_dalek::SigningKey,
        public_key_hex: &str,
        message: &str,
    ) -> DnsAdmissionRequest {
        DnsAdmissionRequest {
            correlation_id: "test-corr-1".to_string(),
            gateway_id: gateway_id.to_string(),
            hostname: hostname.to_string(),
            user_public_key: Some(public_key_hex.to_string()),
            signature: Some(crypto::sign_to_base64(signing_key, message.as_bytes())),
            signed_data: Some(BASE64.encode(message)),
            assigned_vpn_ip: None,
        }
    }

    /// TT-3893 review: an admission that gave its slot back takes one again only until its deadline; past
    /// it, no slot is taken and the admission is not decided.
    #[tokio::test(start_paused = true)]
    async fn a_slot_is_taken_back_only_until_the_deadline() {
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let busy = semaphore.clone().acquire_owned().await.unwrap();
        let own = semaphore.clone().try_acquire_owned();
        assert!(own.is_err(), "the only slot is taken");
        let mut slot = AdmissionSlot {
            semaphore: semaphore.clone(),
            permit: None,
        };

        let deadline = tokio::time::Instant::now() + ADMISSION_DEADLINE;
        assert!(
            !slot.reacquire_until(deadline).await,
            "no slot came free before the deadline"
        );
        assert!(slot.permit.is_none());

        drop(busy);
        let deadline = tokio::time::Instant::now() + ADMISSION_DEADLINE;
        assert!(slot.reacquire_until(deadline).await);
        assert!(slot.permit.is_some());
    }

    #[tokio::test]
    async fn admits_an_entitled_devices_dns_request() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = dns_admission_request(
            "gw-1",
            "app.internal",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let response = handle_dns_admission(&store, &audit_log, request).await;

        assert_eq!(
            response,
            Some(DnsAdmissionResponse {
                decision: "admit".to_string(),
                reason: None,
            })
        );
    }

    #[tokio::test]
    async fn refuses_an_unentitled_devices_dns_request() {
        let device = crypto::generate_keypair();
        let store = PolicyStore::new();
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = dns_admission_request(
            "gw-1",
            "app.internal",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let response = handle_dns_admission(&store, &audit_log, request).await;

        assert_eq!(
            response,
            Some(DnsAdmissionResponse {
                decision: "refuse".to_string(),
                reason: Some("not_entitled".to_string()),
            })
        );
    }

    #[tokio::test]
    async fn admits_an_entitled_devices_correctly_signed_flow() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(
            response,
            FlowAdmissionResponse {
                flow_id: "flow-1".to_string(),
                decision: "admit".to_string(),
                reason: None,
            }
        );
    }

    /// Real values captured live via `tcpdump` from an actual mobile-app
    /// `/api/user/create` call, then relayed through Gatekeeper as-is
    /// (TT-2107) - confirms this Connector's signature verification is
    /// genuinely interoperable with the real client, not just internally
    /// consistent with its own test fixtures. Signature verification alone is
    /// what's being proven here (the device isn't entitled to any gateway in
    /// this test's `PolicyStore`, so the response is still a refusal - but
    /// specifically `not_entitled`, never `invalid_signature`).
    #[tokio::test]
    async fn verifies_a_real_captured_mobile_app_ecdsa_p256_signature() {
        let store = PolicyStore::new();
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = FlowAdmissionRequest {
            flow_id: "flow-1".to_string(),
            gateway_id: "132f62aa-ac29-49ae-b527-c048530be935".to_string(),
            node_id: "n-1".to_string(),
            port: 51820,
            user_public_key: Some("047fc7980b4735d2efa3492cb4312e0d1cdf4e23174d8bf8ade7e6a964a705211cf283eff432a12fabdb227d4529ef1fb3f0c6828181a54b9d1ad3194c6a9f490d".to_string()),
            signature: Some("MEUCIHrp5diOwIHlLi8EFX4oE51tBN6361tP0BViMlKW0gdYAiEAo27/MSQpQNeodLixoaJ77dHP+mK8WatNXmAs+uwggOA=".to_string()),
            signed_data: Some("eyJkZXZpY2VfaWQiOiI1ODVjYjU0MjYzZWU5YzNmYjM1MjYwZWYxMzM1NGE2NWIzZGNkYjk4IiwicHVibGljX2tleSI6IjA0N2ZjNzk4MGI0NzM1ZDJlZmEzNDkyY2I0MzEyZTBkMWNkZjRlMjMxNzRkOGJmOGFkZTdlNmE5NjRhNzA1MjExY2YyODNlZmY0MzJhMTJmYWJkYjIyN2Q0NTI5ZWYxZmIzZjBjNjgyODE4MWE1NGI5ZDFhZDMxOTRjNmE5ZjQ5MGQiLCJzZXJ2aWNlX3R5cGUiOiJpbnN0YW50IiwicmVnaW9uIjoiYXAtc291dGgtMSIsImlwX2FkZHJlc3MiOiI0NS4xMTMuMTA4LjEyNyIsImlzX2lwX2FkZHJlc3Nfc3RhdGljIjpmYWxzZSwicHJvdG9jb2wiOiJvcGVudnBuIiwic2Vzc2lvbl9pZCI6bnVsbCwicHJvdmlzaW9uX3Rva2VuIjoiX2l3VzlKQVZtNUQtSHYwdFpfMVdwOUIydGs1bzRwZERTbUo4TTA0MFYzUSIsImdhdGV3YXlfaWQiOiIxMzJmNjJhYS1hYzI5LTQ5YWUtYjUyNy1jMDQ4NTMwYmU5MzUifQ==".to_string()),
            transport: None,
            gateway_address: None,
            destination_port: None,
            assigned_vpn_ip: None,
        };

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason, Some("not_entitled".to_string()));
    }

    #[tokio::test]
    async fn an_admitted_flow_is_recorded_in_the_flow_table_for_the_real_forwarding_loops_to_gate_on()
     {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let table = flow_table();
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        handle_flow_admission(&store, &audit_log, &table, request).await;

        assert_eq!(
            table.lock().unwrap().gateway_for("n-1", 51820),
            Some("gw-1")
        );
    }

    /// TT-2298: admissions run concurrently with the poll loop, so a short-lived flow's release can
    /// be handled before its own admission finishes. That admission must not record the flow.
    #[tokio::test]
    async fn a_flow_released_before_its_admission_finishes_is_not_admitted() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let table = flow_table();
        table.lock().unwrap().release("flow-1");
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let response = handle_flow_admission(&store, &audit_log, &table, request).await;

        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason.as_deref(), Some("flow_already_released"));
        assert!(table.lock().unwrap().gateway_for("n-1", 51820).is_none());
    }

    /// TT-3893 review: an admission that reaches the flow table past its deadline is refused and not
    /// recorded - no flow, no flow-admitted audit entry, no connection event - since a release handled
    /// while it waited may already have left the released-flow memory.
    #[tokio::test]
    async fn an_admission_past_its_deadline_is_refused_and_not_recorded() {
        use crate::connection_events::Kind;
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.log");
        let audit_log = AuditLog::new(audit_path.clone());
        let events = connection_events(dir.path()).await;
        let table = flow_table();
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        ADMISSION_DEADLINE_OVERRIDE.with(|deadline| deadline.set(Some(std::time::Duration::ZERO)));
        let response = handle_flow_admission_in_slot(
            &store,
            &audit_log,
            &table,
            request,
            &mut None,
            Some(&events),
            None,
        )
        .await;
        ADMISSION_DEADLINE_OVERRIDE.with(|deadline| deadline.set(None));

        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason.as_deref(), Some("expired_entitlement"));
        assert!(table.lock().unwrap().gateway_for("n-1", 51820).is_none());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await; // background audit writes
        let audit = std::fs::read_to_string(&audit_path).unwrap_or_default();
        assert!(
            !audit.contains("\"flow_admitted\""),
            "no flow-admitted entry: {audit}"
        );
        assert!(
            !queued(&events)
                .iter()
                .any(|event| matches!(event.kind, Kind::Established | Kind::Denied)),
            "no connection event"
        );
    }

    /// Only that flow's own release counts - another flow's release does not block this admission.
    #[tokio::test]
    async fn another_flows_release_does_not_block_an_admission() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let table = flow_table();
        table.lock().unwrap().release("flow-other");
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let response = handle_flow_admission(&store, &audit_log, &table, request).await;

        assert_eq!(response.decision, "admit");
        assert_eq!(
            table.lock().unwrap().gateway_for("n-1", 51820),
            Some("gw-1")
        );
    }

    #[tokio::test]
    async fn an_admitted_flows_endpoints_flow_through_to_the_flow_table_for_destination_enforcement()
     {
        // TT-2046: `AccessDecision::Allowed`'s endpoints must actually reach
        // `FlowTable`, not just gateway_id/flow_id - otherwise the real
        // forwarding loop has nothing to check a packet's destination
        // against.
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let table = flow_table();
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        handle_flow_admission(&store, &audit_log, &table, request).await;

        // store_with_entitled_device's gw-1 bundle configures 10.0.0.5:443.
        let dns_cache = crate::dns_cache::DnsCache::new();
        assert_eq!(
            table
                .lock()
                .unwrap()
                .forward_target("n-1", 51820, 443, &dns_cache),
            crate::flow_table::ForwardOutcome::Forward("10.0.0.5".parse().unwrap())
        );
        assert_eq!(
            table
                .lock()
                .unwrap()
                .forward_target("n-1", 51820, 8080, &dns_cache),
            crate::flow_table::ForwardOutcome::PortNotConfigured
        );
    }

    #[tokio::test]
    async fn a_refused_flow_is_never_recorded_in_the_flow_table() {
        let device = crypto::generate_keypair();
        // Not entitled - the admission decision refuses.
        let store = store_with_entitled_device("gw-1", "u-1", "some-other-device-key");
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let table = flow_table();
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        handle_flow_admission(&store, &audit_log, &table, request).await;

        assert!(table.lock().unwrap().gateway_for("n-1", 51820).is_none());
    }

    #[tokio::test]
    async fn releasing_a_flow_removes_it_from_the_flow_table() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let table = flow_table();
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );
        handle_flow_admission(&store, &audit_log, &table, request).await;
        assert!(table.lock().unwrap().gateway_for("n-1", 51820).is_some());

        table.lock().unwrap().release("flow-1");

        assert!(table.lock().unwrap().gateway_for("n-1", 51820).is_none());
    }

    #[tokio::test]
    async fn the_same_session_signature_admits_a_second_flow_to_the_same_gateway() {
        // The spec's own model: signed_data is signed once per Gatekeeper
        // session, not per flow - reusing it for a second flow to the SAME
        // gateway within that session is legitimate, not a replay.
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let mut request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let first = handle_flow_admission(&store, &audit_log, &flow_table(), request.clone()).await;
        request.flow_id = "flow-2".to_string();
        let second = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(first.decision, "admit");
        assert_eq!(second.decision, "admit");
    }

    /// Regression test for a live-reproduced bug (2026-09-23): a device entitled to two Private
    /// Gateways behind the same Connector (necessarily the same Location - a Connector process
    /// never serves more than one) got refused switching from one to the other using its still-
    /// valid session signature, and only worked again after a full reconnect. The spec (§B.5/§B.9,
    /// and TT-1732's own acceptance criteria) requires one session to reach every Private Gateway
    /// at that Location without reconnecting - the old cross-gateway `SignatureBindingGuard` (TT-2144
    /// review: removed with this fix) was stricter than that.
    #[tokio::test]
    async fn the_same_session_signature_admits_a_flow_to_a_second_gateway_on_the_same_connector() {
        let device = crypto::generate_keypair();
        // Entitled to BOTH gateways, so this isolates the fix from a coincidental entitlement
        // failure.
        let store = PolicyStore::new();
        store
            .apply(ConnectorHeartbeatResponse {
                connector_id: "c-1".to_string(),
                connector_public_key: None,
                connector_virtual_ip: Some("10.98.0.1".to_string()),
                generated_at: "2026-08-27T10:00:00Z".to_string(),
                expires_at: "2099-01-01T00:00:00Z".to_string(),
                nonce: "n1".to_string(),
                policy_bundles: vec![
                    PolicyBundle {
                        gateway_id: "gw-1".to_string(),
                        location: "Amsterdam".to_string(),
                        hostname: "crm.internal.example.com".to_string(),
                        access_mode: "SELECTED_USERS".to_string(),
                        endpoints: vec![PolicyBundleEndpoint {
                            host: "10.0.0.5".to_string(),
                            port: 443,
                        }],
                        port_rules: None,
                        gateway_address: None,
                        address_rules: None,
                        entitlement_list: vec![Entitlement {
                            user_id: "u-1".to_string(),
                            device_public_key: Some(device.public_key_hex.clone()),
                        }],
                    },
                    PolicyBundle {
                        gateway_id: "gw-2".to_string(),
                        location: "Amsterdam".to_string(),
                        hostname: "erp.internal.example.com".to_string(),
                        access_mode: "SELECTED_USERS".to_string(),
                        endpoints: vec![PolicyBundleEndpoint {
                            host: "10.0.0.6".to_string(),
                            port: 443,
                        }],
                        port_rules: None,
                        gateway_address: None,
                        address_rules: None,
                        entitlement_list: vec![Entitlement {
                            user_id: "u-1".to_string(),
                            device_public_key: Some(device.public_key_hex.clone()),
                        }],
                    },
                ],
                node_list: vec![],
                zero_trust_enabled: None,
                live_sessions: None,
                connection_event_results: None,
            })
            .unwrap();
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let first_request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );
        let mut second_request = first_request.clone();
        second_request.gateway_id = "gw-2".to_string();
        second_request.flow_id = "flow-2".to_string();

        let first = handle_flow_admission(&store, &audit_log, &flow_table(), first_request).await;
        let second = handle_flow_admission(&store, &audit_log, &flow_table(), second_request).await;

        assert_eq!(first.decision, "admit");
        assert_eq!(second.decision, "admit");
    }

    #[tokio::test]
    async fn refuses_a_flow_whose_signature_triple_is_null_without_panicking_or_erroring() {
        // TT-2145: Gatekeeper legitimately relays a flow with no known device
        // yet (spec §B.9's "relaying without a session signature" case) by
        // sending null for all three fields - this must be a considered
        // refusal, not a request-parsing failure.
        let store = store_with_entitled_device("gw-1", "u-1", "some-device-key");
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let request = FlowAdmissionRequest {
            flow_id: "flow-1".to_string(),
            gateway_id: "gw-1".to_string(),
            node_id: "n-1".to_string(),
            port: 51820,
            user_public_key: None,
            signature: None,
            signed_data: None,
            transport: None,
            gateway_address: None,
            destination_port: None,
            assigned_vpn_ip: None,
        };

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(
            response,
            FlowAdmissionResponse {
                flow_id: "flow-1".to_string(),
                decision: "refuse".to_string(),
                reason: Some("invalid_signature".to_string()),
            }
        );
        let entry: serde_json::Value = serde_json::from_str(
            std::fs::read_to_string(dir.path().join("audit.log"))
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(entry["event"], "access_refused");
        assert_eq!(entry["reason"], "no_signature_presented");
        assert_eq!(entry["device_public_key"], "");
    }

    /// The flow's `flow_admitted` entry, written in the background - waits for it briefly.
    async fn flow_admitted_entry(dir: &std::path::Path) -> serde_json::Value {
        for _ in 0..200 {
            if let Some(entry) = std::fs::read_to_string(dir.join("audit.log"))
                .ok()
                .and_then(|log| {
                    log.lines()
                        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                        .find(|entry| entry["event"] == "flow_admitted")
                })
            {
                return entry;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no flow_admitted entry");
    }

    /// TT-2519 (spec §B.10): an admitted flow's local audit entry names the rule that serves it.
    #[tokio::test]
    async fn an_admitted_flow_records_the_port_rule_that_serves_it() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let mut request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );
        request.transport = Some("tcp".to_string());
        request.gateway_address = Some("10.99.0.3".to_string());
        request.destination_port = Some(443);

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(response.decision, "admit");
        let admitted = flow_admitted_entry(dir.path()).await;
        assert_eq!(admitted["flow_id"], "flow-1");
        assert_eq!(admitted["port_rule"], "TCP+UDP 443 -> 10.0.0.5:443");
        assert!(admitted.get("warning").is_none());
    }

    /// TT-2514 review: an admission decided against rules a heartbeat has since changed takes the
    /// rules that heartbeat applied - it is never admitted by a rule the heartbeat removed.
    #[tokio::test]
    async fn an_admission_overlapping_a_heartbeat_takes_the_rules_it_applied() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let table = flow_table();
        // The heartbeat removed port 443 after the store was read (simulated: store still has it).
        table.lock().unwrap().update_rules(
            "gw-1",
            &[PortRule {
                transport: crate::dto::RuleTransport::Tcp,
                external_port: 22,
                internal_host: "10.0.0.5".to_string(),
                internal_port: 22,
            }],
        );
        let mut request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );
        request.transport = Some("tcp".to_string());
        request.gateway_address = Some("10.99.0.3".to_string());
        request.destination_port = Some(443);

        handle_flow_admission(&store, &audit_log, &table, request).await;

        let admitted = flow_admitted_entry(dir.path()).await;
        assert!(admitted.get("port_rule").is_none());
        assert_eq!(
            admitted["warning"],
            "no single port rule serves the flow's transport and port"
        );
    }

    /// Without a single serving rule there is no rule to name, so the entry says why.
    #[tokio::test]
    async fn an_admitted_flow_on_a_port_with_no_rule_records_a_warning() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let mut request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );
        request.transport = Some("tcp".to_string());
        request.gateway_address = Some("10.99.0.3".to_string());
        request.destination_port = Some(8080);

        handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        let admitted = flow_admitted_entry(dir.path()).await;
        assert!(admitted.get("port_rule").is_none());
        assert_eq!(
            admitted["warning"],
            "no single port rule serves the flow's transport and port"
        );
    }

    #[tokio::test]
    async fn refuses_a_flow_with_an_invalid_signature_before_ever_checking_entitlement() {
        let device = crypto::generate_keypair();
        let impostor = crypto::generate_keypair();
        // Store has this device entitled - proves the refusal is really about
        // the signature, not about entitlement.
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        // Signed by a different key than the one presented as user_public_key.
        let mut request = admission_request(
            "gw-1",
            &impostor.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );
        request.user_public_key = Some(device.public_key_hex.clone());

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(
            response,
            FlowAdmissionResponse {
                flow_id: "flow-1".to_string(),
                decision: "refuse".to_string(),
                reason: Some("invalid_signature".to_string()),
            }
        );
        // A bad signature is itself a deny decision - it must be audited too,
        // not just short-circuited silently.
        let entry: serde_json::Value = serde_json::from_str(
            std::fs::read_to_string(dir.path().join("audit.log"))
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(entry["event"], "access_refused");
        assert_eq!(entry["reason"], "invalid_signature");
        assert_eq!(entry["device_public_key"], device.public_key_hex);
    }

    #[tokio::test]
    async fn refuses_a_correctly_signed_but_unentitled_device() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", "some-other-device-key");
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(
            response,
            FlowAdmissionResponse {
                flow_id: "flow-1".to_string(),
                decision: "refuse".to_string(),
                reason: Some("not_entitled".to_string()),
            }
        );
    }

    #[tokio::test]
    async fn refuses_an_unknown_gateway_with_the_wire_level_reason() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = admission_request(
            "gw-UNKNOWN",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason, Some("unknown_gateway".to_string()));
    }

    #[tokio::test]
    async fn refuses_when_no_policy_has_ever_been_applied_using_the_not_entitled_wire_value() {
        let device = crypto::generate_keypair();
        let store = PolicyStore::new();
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        // NoPolicyApplied has no dedicated wire value - collapses to
        // not_entitled (see RefusalReason::as_wire_str).
        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason, Some("not_entitled".to_string()));
    }

    // --- TT-2639: the dialled flow identity ---

    fn with_dialled(
        mut request: FlowAdmissionRequest,
        transport: &str,
        gateway_address: &str,
        destination_port: u16,
    ) -> FlowAdmissionRequest {
        request.transport = Some(transport.to_string());
        request.gateway_address = Some(gateway_address.to_string());
        request.destination_port = Some(destination_port);
        request
    }

    fn unsigned_request() -> FlowAdmissionRequest {
        FlowAdmissionRequest {
            flow_id: "flow-1".to_string(),
            gateway_id: "gw-1".to_string(),
            node_id: "n-1".to_string(),
            port: 40100,
            user_public_key: None,
            signature: None,
            signed_data: None,
            transport: None,
            gateway_address: None,
            destination_port: None,
            assigned_vpn_ip: None,
        }
    }

    #[test]
    fn the_dialled_identity_is_read_when_all_three_fields_are_usable() {
        let request = with_dialled(unsigned_request(), "udp", "10.99.0.2", 53);

        assert_eq!(
            request.dialled(),
            Some(Dialled {
                transport: Transport::Udp,
                gateway_address: "10.99.0.2".parse().unwrap(),
                destination_port: 53,
            })
        );
    }

    #[test]
    fn no_dialled_identity_without_all_three_fields_usable() {
        let mut missing_port = with_dialled(unsigned_request(), "tcp", "10.99.0.3", 80);
        missing_port.destination_port = None;

        assert_eq!(unsigned_request().dialled(), None);
        assert_eq!(missing_port.dialled(), None);
        assert_eq!(
            with_dialled(unsigned_request(), "sctp", "10.99.0.3", 80).dialled(),
            None
        );
        assert_eq!(
            with_dialled(unsigned_request(), "tcp", "not-an-address", 80).dialled(),
            None
        );
    }

    /// The TT-2145 lesson: an admission from an older node (no fields), or one with an unusable value,
    /// must still be read, never rejected as a whole before any admission logic runs.
    #[test]
    fn an_admission_without_or_with_unusable_dialled_fields_is_still_read() {
        let older: FlowAdmissionRequest = serde_json::from_str(
            r#"{"flow_id":"f","gateway_id":"g","node_id":"n","port":40100,"user_public_key":null,"signature":null,"signed_data":null}"#,
        )
        .unwrap();
        let unusable: FlowAdmissionRequest = serde_json::from_str(
            r#"{"flow_id":"f","gateway_id":"g","node_id":"n","port":40100,"transport":"tcp","gateway_address":"nonsense","destination_port":80,"user_public_key":null,"signature":null,"signed_data":null}"#,
        )
        .unwrap();

        assert_eq!(older.dialled(), None);
        assert_eq!(unusable.dialled(), None);
    }

    #[tokio::test]
    async fn an_admission_with_its_dialled_identity_is_recorded_under_it() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let table = flow_table();
        let request = with_dialled(
            admission_request(
                "gw-1",
                &device.signing_key,
                &device.public_key_hex,
                "session-nonce-1",
            ),
            "tcp",
            "10.99.0.1",
            443,
        );

        let response = handle_flow_admission(&store, &audit_log, &table, request).await;

        assert_eq!(response.decision, "admit");
        let dialled = Dialled {
            transport: Transport::Tcp,
            gateway_address: "10.99.0.1".parse().unwrap(),
            destination_port: 443,
        };
        let mut table = table.lock().unwrap();
        assert!(matches!(
            table.dialled_forward_target("n-1", 51820, dialled, &crate::dns_cache::DnsCache::new()),
            Some(crate::flow_table::DialledForward::Forward { address, .. }) if address == "10.0.0.5".parse::<std::net::Ipv4Addr>().unwrap()
        ));
        assert!(
            table.gateway_for("n-1", 51820).is_none(),
            "not also recorded by node and port alone"
        );
    }

    #[tokio::test]
    async fn release_records_an_audit_entry() {
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        handle_flow_release(
            &audit_log,
            FlowReleaseRequest {
                flow_id: "flow-1".to_string(),
                gateway_id: "gw-1".to_string(),
                port: 51820,
            },
        )
        .await;

        let entries: Vec<serde_json::Value> = std::fs::read_to_string(dir.path().join("audit.log"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(entries[0]["event"], "flow_released");
        assert_eq!(entries[0]["flow_id"], "flow-1");
    }

    #[tokio::test]
    async fn release_does_not_panic_when_the_audit_write_fails() {
        // Best-effort, same as everywhere else audit writes happen - a bad
        // path must not crash the release handler.
        let audit_log = AuditLog::new("/this/path/does/not/exist/and/cannot/be/created/audit.log");

        handle_flow_release(
            &audit_log,
            FlowReleaseRequest {
                flow_id: "flow-1".to_string(),
                gateway_id: "gw-1".to_string(),
                port: 51820,
            },
        )
        .await;
    }

    // TT-3770 (spec §B.9 point 1): lease-bound admission.

    const TOKEN: &str = "_iwW9JAVm5D-Hv0tZ_1Wp9B2tk5o4pdDSmJ8M040V3Q";

    fn signed_request(token: Option<&str>) -> String {
        match token {
            Some(token) => format!(
                r#"{{"device_id":"d-1","public_key":"k","protocol":"openvpn","provision_token":"{token}","gateway_id":"gw-1"}}"#
            ),
            None => {
                r#"{"device_id":"d-1","public_key":"k","protocol":"openvpn","gateway_id":"gw-1"}"#
                    .to_string()
            }
        }
    }

    fn lease_store(wait: std::time::Duration) -> PolicyStore {
        PolicyStore::with_live_session_settings(crate::live_sessions::LiveSessionSettings {
            flow_wait: wait,
            dns_wait: wait,
            ..Default::default()
        })
    }

    /// Applies a package entitling `device_public_key` on gw-1, with the module on and a snapshot
    /// holding `digests` for that key (or, with `zero_trust_enabled: false`, the module off).
    fn apply_snapshot(
        store: &PolicyStore,
        device_public_key: &str,
        zero_trust_enabled: bool,
        digests: &[String],
    ) {
        store
            .apply(ConnectorHeartbeatResponse {
                connector_id: "c-1".to_string(),
                connector_public_key: None,
                connector_virtual_ip: Some("10.98.0.1".to_string()),
                generated_at: "2026-08-27T10:00:00Z".to_string(),
                expires_at: "2099-01-01T00:00:00Z".to_string(),
                nonce: "n1".to_string(),
                policy_bundles: vec![PolicyBundle {
                    gateway_id: "gw-1".to_string(),
                    location: "Amsterdam".to_string(),
                    hostname: "crm.internal.example.com".to_string(),
                    access_mode: "SELECTED_USERS".to_string(),
                    endpoints: vec![],
                    port_rules: None,
                    gateway_address: None,
                    address_rules: None,
                    entitlement_list: vec![Entitlement {
                        user_id: "u-1".to_string(),
                        device_public_key: Some(device_public_key.to_string()),
                    }],
                }],
                node_list: vec![],
                zero_trust_enabled: Some(zero_trust_enabled),
                live_sessions: zero_trust_enabled.then(|| {
                    std::collections::HashMap::from([(
                        device_public_key.to_string(),
                        digests.to_vec(),
                    )])
                }),
                connection_event_results: None,
            })
            .unwrap();
    }

    fn audit_reasons(path: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|entry| entry["event"] == "access_refused")
            .map(|entry| entry["reason"].as_str().unwrap().to_string())
            .collect()
    }

    async fn refresh_was_requested(store: &PolicyStore) -> bool {
        tokio::time::timeout(
            std::time::Duration::from_millis(50),
            store.live_sessions().refresh_requested(),
        )
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn admits_a_flow_whose_session_is_in_the_snapshot_and_remembers_its_session() {
        let device = crypto::generate_keypair();
        let store = lease_store(std::time::Duration::from_millis(300));
        let digest = crate::live_sessions::token_digest(TOKEN);
        apply_snapshot(
            &store,
            &device.public_key_hex,
            true,
            std::slice::from_ref(&digest),
        );
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let table = flow_table();
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );

        let response = handle_flow_admission(&store, &audit_log, &table, request).await;

        assert_eq!(response.decision, "admit");
        assert!(!refresh_was_requested(&store).await);
        let ended = table
            .lock()
            .unwrap()
            .end_flows_without_live_session(|_, session| session != Some(digest.as_str()));
        assert_eq!(
            ended.len(),
            1,
            "the flow must remember its session's digest"
        );
    }

    #[tokio::test]
    async fn an_unknown_session_asks_for_a_snapshot_and_is_admitted_when_it_brings_it() {
        let device = crypto::generate_keypair();
        let store = std::sync::Arc::new(lease_store(std::time::Duration::from_secs(5)));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );
        let key = device.public_key_hex.clone();
        let refresher = {
            let store = store.clone();
            tokio::spawn(async move {
                store.live_sessions().refresh_requested().await;
                store.live_sessions().clear_refresh_request();
                apply_snapshot(
                    &store,
                    &key,
                    true,
                    &[crate::live_sessions::token_digest(TOKEN)],
                );
            })
        };

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        refresher.await.unwrap();
        assert_eq!(response.decision, "admit");
    }

    #[tokio::test]
    async fn a_session_still_unknown_after_a_fresh_snapshot_is_refused_without_another_fetch() {
        let device = crypto::generate_keypair();
        let store = std::sync::Arc::new(lease_store(std::time::Duration::from_secs(5)));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );
        let key = device.public_key_hex.clone();
        let refresher = {
            let store = store.clone();
            tokio::spawn(async move {
                store.live_sessions().refresh_requested().await;
                store.live_sessions().clear_refresh_request();
                apply_snapshot(&store, &key, true, &["another-session".to_string()]);
            })
        };

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        refresher.await.unwrap();
        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason.as_deref(), Some("expired_entitlement"));
        assert!(!refresh_was_requested(&store).await);
        assert_eq!(
            audit_reasons(&dir.path().join("audit.log")),
            vec![crate::live_sessions::REASON_NOT_IN_SNAPSHOT]
        );
    }

    #[tokio::test]
    async fn an_unknown_session_with_no_snapshot_in_time_is_refused() {
        let device = crypto::generate_keypair();
        let store = lease_store(std::time::Duration::from_millis(50));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason.as_deref(), Some("expired_entitlement"));
        assert!(refresh_was_requested(&store).await);
        assert_eq!(
            audit_reasons(&dir.path().join("audit.log")),
            vec![crate::live_sessions::REASON_NO_SNAPSHOT_IN_TIME]
        );
    }

    #[tokio::test]
    async fn signed_data_without_a_session_token_is_refused_outright() {
        let device = crypto::generate_keypair();
        let store = lease_store(std::time::Duration::from_secs(5));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(None),
        );

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason.as_deref(), Some("invalid_signature"));
        assert!(!refresh_was_requested(&store).await);
        assert_eq!(
            audit_reasons(&dir.path().join("audit.log")),
            vec![crate::live_sessions::REASON_NO_TOKEN]
        );
    }

    #[tokio::test]
    async fn the_entitlement_check_comes_first_and_an_unentitled_key_asks_for_nothing() {
        let device = crypto::generate_keypair();
        let stranger = crypto::generate_keypair();
        let store = lease_store(std::time::Duration::from_secs(5));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = admission_request(
            "gw-1",
            &stranger.signing_key,
            &stranger.public_key_hex,
            &signed_request(Some(TOKEN)),
        );

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(response.reason.as_deref(), Some("not_entitled"));
        assert!(!refresh_was_requested(&store).await);
    }

    #[tokio::test]
    async fn with_the_module_off_a_flow_is_admitted_on_its_signature_alone() {
        let device = crypto::generate_keypair();
        let store = lease_store(std::time::Duration::from_secs(5));
        apply_snapshot(&store, &device.public_key_hex, false, &[]);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(None),
        );

        let response = handle_flow_admission(&store, &audit_log, &flow_table(), request).await;

        assert_eq!(response.decision, "admit");
    }

    /// Review (TT-3770): a DNS check waits for the snapshot it asked for, up to its wait, and only
    /// then gets no decision - never a refusal for an unknown session.
    #[tokio::test]
    async fn a_dns_check_for_an_unknown_session_asks_for_a_snapshot_and_gets_no_decision_if_none_comes_in_time()
     {
        let device = crypto::generate_keypair();
        let store = lease_store(std::time::Duration::from_millis(100));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let request = dns_admission_request(
            "gw-1",
            "app.internal",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );

        let response = handle_dns_admission(&store, &audit_log, request).await;

        assert_eq!(response, None);
        assert!(refresh_was_requested(&store).await);
        assert!(audit_reasons(&dir.path().join("audit.log")).is_empty());
    }

    /// Review (TT-3770): a device that has just connected resolves its gateway hostname - the DNS
    /// check waits for the snapshot that brings its session instead of leaving the node to answer
    /// SERVFAIL.
    #[tokio::test]
    async fn a_dns_check_for_an_unknown_session_is_admitted_when_the_snapshot_it_asked_for_brings_it()
     {
        let device = crypto::generate_keypair();
        let store = std::sync::Arc::new(lease_store(std::time::Duration::from_secs(5)));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = dns_admission_request(
            "gw-1",
            "app.internal",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );
        let key = device.public_key_hex.clone();
        let refresher = {
            let store = store.clone();
            tokio::spawn(async move {
                store.live_sessions().refresh_requested().await;
                store.live_sessions().clear_refresh_request();
                apply_snapshot(
                    &store,
                    &key,
                    true,
                    &[crate::live_sessions::token_digest(TOKEN)],
                );
            })
        };

        let response = handle_dns_admission(&store, &audit_log, request).await;

        refresher.await.unwrap();
        assert_eq!(
            response.map(|response| response.decision),
            Some("admit".to_string())
        );
    }

    #[tokio::test]
    async fn a_dns_check_for_a_live_session_is_admitted() {
        let device = crypto::generate_keypair();
        let store = lease_store(std::time::Duration::from_secs(5));
        apply_snapshot(
            &store,
            &device.public_key_hex,
            true,
            &[crate::live_sessions::token_digest(TOKEN)],
        );
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = dns_admission_request(
            "gw-1",
            "app.internal",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );

        let response = handle_dns_admission(&store, &audit_log, request).await;

        assert_eq!(
            response.map(|response| response.decision),
            Some("admit".to_string())
        );
    }

    #[tokio::test]
    async fn a_dns_check_against_a_snapshot_too_old_gets_no_decision() {
        let device = crypto::generate_keypair();
        let store =
            PolicyStore::with_live_session_settings(crate::live_sessions::LiveSessionSettings {
                max_age: std::time::Duration::ZERO,
                ..Default::default()
            });
        apply_snapshot(
            &store,
            &device.public_key_hex,
            true,
            &[crate::live_sessions::token_digest(TOKEN)],
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let audit_log = AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
        let request = dns_admission_request(
            "gw-1",
            "app.internal",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );

        let response = handle_dns_admission(&store, &audit_log, request).await;

        assert_eq!(response, None);
    }

    /// Review (TT-3770): a heartbeat already in flight when the admission arrived may bring its
    /// session; the flow is admitted on it instead of waiting out a refresh it cannot get yet.
    #[tokio::test]
    async fn a_flow_is_admitted_on_a_snapshot_requested_just_before_it_arrived() {
        let device = crypto::generate_keypair();
        let store = std::sync::Arc::new(lease_store(std::time::Duration::from_secs(5)));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let in_flight_since = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );
        let admission = {
            let store = store.clone();
            tokio::spawn(async move {
                let audit_log =
                    AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
                handle_flow_admission(&store, &audit_log, &flow_table(), request).await
            })
        };
        store.live_sessions().refresh_requested().await;

        // The reply of the heartbeat requested before the admission arrived holds the session.
        let mut response = apply_response(&device.public_key_hex);
        response.live_sessions = Some(std::collections::HashMap::from([(
            device.public_key_hex.clone(),
            vec![crate::live_sessions::token_digest(TOKEN)],
        )]));
        store.apply_requested_at(response, in_flight_since).unwrap();

        assert_eq!(admission.await.unwrap().decision, "admit");
    }

    /// Review (TT-3770): a flow gives its admission slot back while it waits, and holds one again
    /// once decided.
    #[tokio::test]
    async fn a_waiting_flow_gives_its_admission_slot_back_while_it_waits() {
        let device = crypto::generate_keypair();
        let store = std::sync::Arc::new(lease_store(std::time::Duration::from_millis(300)));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );
        let admission = {
            let store = store.clone();
            let semaphore = semaphore.clone();
            tokio::spawn(async move {
                let audit_log =
                    AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
                let mut slot = Some(AdmissionSlot::new(semaphore.clone(), permit));
                let response = handle_flow_admission_in_slot(
                    &store,
                    &audit_log,
                    &flow_table(),
                    request,
                    &mut slot,
                    None,
                    None,
                )
                .await;
                (response, semaphore.available_permits())
            })
        };
        store.live_sessions().refresh_requested().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(
            semaphore.available_permits(),
            1,
            "the slot is free while the flow waits"
        );

        let (response, available_after) = admission.await.unwrap();
        assert_eq!(response.decision, "refuse");
        assert_eq!(available_after, 0, "the slot is held again once decided");
    }

    /// Review (TT-3770): a DNS check gives its admission slot back while it waits too.
    #[tokio::test]
    async fn a_waiting_dns_check_gives_its_admission_slot_back_while_it_waits() {
        let device = crypto::generate_keypair();
        let store = std::sync::Arc::new(lease_store(std::time::Duration::from_millis(300)));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let request = dns_admission_request(
            "gw-1",
            "app.internal",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(Some(TOKEN)),
        );
        let admission = {
            let store = store.clone();
            let semaphore = semaphore.clone();
            tokio::spawn(async move {
                let audit_log =
                    AuditLog::new(tempfile::tempdir().unwrap().path().join("audit.log"));
                let mut slot = Some(AdmissionSlot::new(semaphore.clone(), permit));
                let response =
                    handle_dns_admission_in_slot(&store, &audit_log, request, &mut slot, None)
                        .await;
                (response, semaphore.available_permits())
            })
        };
        store.live_sessions().refresh_requested().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(
            semaphore.available_permits(),
            1,
            "the slot is free while the DNS check waits"
        );

        let (response, available_after) = admission.await.unwrap();
        assert_eq!(response, None);
        assert_eq!(
            available_after, 1,
            "an undecided DNS check posts nothing, so it does not take a slot back"
        );
    }

    /// The package `apply_snapshot` applies, with the module on and no snapshot.
    fn apply_response(device_public_key: &str) -> ConnectorHeartbeatResponse {
        ConnectorHeartbeatResponse {
            connector_id: "c-1".to_string(),
            connector_public_key: None,
            connector_virtual_ip: Some("10.98.0.1".to_string()),
            generated_at: "2026-08-27T10:00:00Z".to_string(),
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            nonce: "n1".to_string(),
            policy_bundles: vec![PolicyBundle {
                gateway_id: "gw-1".to_string(),
                location: "Amsterdam".to_string(),
                hostname: "crm.internal.example.com".to_string(),
                access_mode: "SELECTED_USERS".to_string(),
                endpoints: vec![],
                port_rules: None,
                gateway_address: None,
                address_rules: None,
                entitlement_list: vec![Entitlement {
                    user_id: "u-1".to_string(),
                    device_public_key: Some(device_public_key.to_string()),
                }],
            }],
            node_list: vec![],
            zero_trust_enabled: Some(true),
            live_sessions: None,
            connection_event_results: None,
        }
    }

    async fn connection_events(
        dir: &std::path::Path,
    ) -> crate::connection_events::ConnectionEvents {
        crate::connection_events::ConnectionEvents::load(dir.join("connection-events.json")).await
    }

    fn name_note(
        name: &str,
        domain: &str,
        device: &crypto::KeyPair,
        signed: &str,
        signature: String,
    ) -> NameNotFoundNote {
        NameNotFoundNote {
            name: Some(name.to_string()),
            domain: Some(domain.to_string()),
            user_public_key: Some(device.public_key_hex.clone()),
            signature: Some(signature),
            signed_data: Some(BASE64.encode(signed)),
            assigned_vpn_ip: None,
        }
    }

    /// TT-4065 (spec §B.22 point 9): a verified note is reported with the session of its token and
    /// no gateway; it needs no entitlement, so a key entitled nowhere is reported too.
    #[tokio::test]
    async fn a_verified_name_not_found_note_is_reported_without_an_entitlement_check() {
        let dir = tempfile::tempdir().unwrap();
        let events = connection_events(dir.path()).await;
        let device = crypto::generate_keypair();
        let signed = signed_request(Some(TOKEN));
        let signature = crypto::sign_to_base64(&device.signing_key, signed.as_bytes());
        assert!(handle_name_not_found(
            name_note(
                "crm.acme.internal",
                "acme.internal",
                &device,
                &signed,
                signature.clone()
            ),
            Some(&events)
        ));
        assert!(
            !handle_name_not_found(
                name_note(
                    "crm.acme.internal",
                    "acme.internal",
                    &device,
                    &signed,
                    signature
                ),
                Some(&events)
            ),
            "a repeat only counts"
        );
        let queued = queued(&events);
        assert_eq!(queued.len(), 1);
        assert_eq!(
            queued[0].session_digest,
            live_sessions::session_digest(signed.as_bytes())
        );
        assert_eq!(queued[0].gateway_id, None);
    }

    /// TT-4171 review: a report id is forgotten only once its `name_not_found_reported` entry is
    /// written. A failed write keeps every id for the next attempt; two writers at once never log
    /// one report twice.
    #[tokio::test]
    async fn a_name_report_stays_unlogged_until_its_audit_entry_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let events = connection_events(dir.path()).await;
        let now = chrono::Utc::now().timestamp_millis();
        for name in ["a.acme.internal", "b.acme.internal", "c.acme.internal"] {
            events.name_not_found("dev-A", None, name, "acme.internal", None, now);
        }
        let ids = events.unlogged_name_reports();
        assert_eq!(ids.len(), 3);

        // A regular file where the log's directory should be: every write fails.
        std::fs::write(dir.path().join("blocker"), b"").unwrap();
        let broken = AuditLog::new(dir.path().join("blocker").join("audit.log"));
        record_name_reports(&broken, &events).await;
        assert_eq!(
            events.unlogged_name_reports(),
            ids,
            "kept after a failed write"
        );

        let path = dir.path().join("audit.log");
        let audit = AuditLog::new(path.clone());
        tokio::join!(
            record_name_reports(&audit, &events),
            record_name_reports(&audit, &events)
        );
        assert!(events.unlogged_name_reports().is_empty());
        let logged: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|entry| entry["event"] == "name_not_found_reported")
            .map(|entry| entry["report_id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(logged, ids, "each report logged once, in order");
    }

    /// TT-4171 review (spec §B.22 point 9): notes dropped because every name window was open are
    /// counted in the local audit log once, after the report ids, and the count is kept until it is
    /// written.
    #[tokio::test]
    async fn dropped_name_notes_are_counted_in_the_audit_log() {
        use crate::connection_events::MAX_HELD_NAMES;
        let dir = tempfile::tempdir().unwrap();
        let events = connection_events(dir.path()).await;
        let now = chrono::Utc::now().timestamp_millis();
        for i in 0..MAX_HELD_NAMES + 3 {
            events.name_not_found(
                "dev-A",
                None,
                &format!("n{i}.acme.internal"),
                "acme.internal",
                None,
                now,
            );
        }
        assert_eq!(events.unlogged_dropped_notes(), 3);

        std::fs::write(dir.path().join("blocker"), b"").unwrap();
        let broken = AuditLog::new(dir.path().join("blocker").join("audit.log"));
        record_name_reports(&broken, &events).await;
        assert_eq!(
            events.unlogged_dropped_notes(),
            3,
            "kept after a failed write"
        );

        let path = dir.path().join("audit.log");
        record_name_reports(&AuditLog::new(path.clone()), &events).await;
        assert_eq!(events.unlogged_dropped_notes(), 0);
        let entries: Vec<serde_json::Value> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let reported = entries
            .iter()
            .filter(|e| e["event"] == "name_not_found_reported")
            .count();
        assert_eq!(reported, MAX_HELD_NAMES);
        let dropped: Vec<&serde_json::Value> = entries
            .iter()
            .filter(|e| e["event"] == "name_not_found_notes_dropped")
            .collect();
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0]["count"], 3);
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("acme.internal")
        );
    }

    /// TT-4065: a note that fails its signature, lacks a field, or carries an empty or over-long
    /// name or domain is dropped without a report.
    #[tokio::test]
    async fn an_unverified_or_malformed_name_not_found_note_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let events = connection_events(dir.path()).await;
        let device = crypto::generate_keypair();
        let other = crypto::generate_keypair();
        let signed = signed_request(Some(TOKEN));
        let good = crypto::sign_to_base64(&device.signing_key, signed.as_bytes());
        let long = format!("{}.acme.internal", "a".repeat(240));
        let cases = vec![
            (
                "signed for other data",
                name_note(
                    "crm.acme.internal",
                    "acme.internal",
                    &device,
                    &signed,
                    crypto::sign_to_base64(&device.signing_key, b"other"),
                ),
            ),
            (
                "signed by another key",
                name_note(
                    "crm.acme.internal",
                    "acme.internal",
                    &device,
                    &signed,
                    crypto::sign_to_base64(&other.signing_key, signed.as_bytes()),
                ),
            ),
            (
                "signed_data not base64",
                NameNotFoundNote {
                    signed_data: Some("not base64!".to_string()),
                    ..name_note(
                        "crm.acme.internal",
                        "acme.internal",
                        &device,
                        &signed,
                        good.clone(),
                    )
                },
            ),
            (
                "no signature",
                NameNotFoundNote {
                    signature: None,
                    ..name_note(
                        "crm.acme.internal",
                        "acme.internal",
                        &device,
                        &signed,
                        good.clone(),
                    )
                },
            ),
            (
                "no domain",
                NameNotFoundNote {
                    domain: None,
                    ..name_note(
                        "crm.acme.internal",
                        "acme.internal",
                        &device,
                        &signed,
                        good.clone(),
                    )
                },
            ),
            (
                "empty name",
                name_note("", "acme.internal", &device, &signed, good.clone()),
            ),
            (
                "name over 253 characters",
                name_note(&long, "acme.internal", &device, &signed, good.clone()),
            ),
        ];
        for (case, note) in cases {
            assert!(!handle_name_not_found(note, Some(&events)), "{case}");
        }
        assert!(queued(&events).is_empty());
        assert!(
            !handle_name_not_found(
                name_note("crm.acme.internal", "acme.internal", &device, &signed, good),
                None
            ),
            "without connection events nothing is reported"
        );
    }

    /// The connection events the next heartbeat would carry.
    fn queued(
        events: &crate::connection_events::ConnectionEvents,
    ) -> Vec<crate::connection_events::ConnectionEvent> {
        events.batch(chrono::Utc::now().timestamp_millis()).events
    }

    /// TT-2250 review (spec §B.22 points 1 and 4): an admitted flow entered in the table establishes
    /// the connection, with the user from the entitlement row and the flow's node; a second flow of
    /// it adds nothing.
    #[tokio::test]
    async fn an_admitted_flow_establishes_its_connection_once() {
        use crate::connection_events::Kind;
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let events = connection_events(dir.path()).await;
        let table = flow_table();
        for flow_id in ["flow-1", "flow-2"] {
            let request = FlowAdmissionRequest {
                flow_id: flow_id.to_string(),
                ..admission_request(
                    "gw-1",
                    &device.signing_key,
                    &device.public_key_hex,
                    "session-nonce-1",
                )
            };
            let response = handle_flow_admission_in_slot(
                &store,
                &audit_log,
                &table,
                request,
                &mut None,
                Some(&events),
                None,
            )
            .await;
            assert_eq!(response.decision, "admit");
        }

        let queued = queued(&events);
        assert_eq!(queued.len(), 1, "one connection, however many flows");
        assert_eq!(queued[0].kind, Kind::Established);
        assert_eq!(queued[0].gateway_id.as_deref(), Some("gw-1"));
        assert_eq!(queued[0].device_public_key, device.public_key_hex);
        assert_eq!(queued[0].user_id.as_deref(), Some("u-1"));
        assert!(queued[0].connection_id.is_some());
    }

    /// TT-2250 review (spec §B.22 point 1): a DNS admission establishes no connection.
    #[tokio::test]
    async fn an_admitted_dns_request_establishes_no_connection() {
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let events = connection_events(dir.path()).await;
        let request = dns_admission_request(
            "gw-1",
            "app.internal",
            &device.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let response =
            handle_dns_admission_in_slot(&store, &audit_log, request, &mut None, Some(&events))
                .await;

        assert_eq!(response.unwrap().decision, "admit");
        assert!(queued(&events).is_empty());
    }

    /// TT-2250 review (spec §B.22 points 3 and 4): an entitlement refusal of a flow and of a DNS
    /// request are one decision - one denied row at once, the second refusal only counted.
    #[tokio::test]
    async fn a_refused_flow_and_dns_request_make_one_denied_event() {
        use crate::connection_events::Kind;
        let device = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", "some-other-device-key");
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let events = connection_events(dir.path()).await;

        let response = handle_flow_admission_in_slot(
            &store,
            &audit_log,
            &flow_table(),
            admission_request(
                "gw-1",
                &device.signing_key,
                &device.public_key_hex,
                "session-nonce-1",
            ),
            &mut None,
            Some(&events),
            None,
        )
        .await;
        assert_eq!(response.decision, "refuse");
        let response = handle_dns_admission_in_slot(
            &store,
            &audit_log,
            dns_admission_request(
                "gw-1",
                "app.internal",
                &device.signing_key,
                &device.public_key_hex,
                "session-nonce-1",
            ),
            &mut None,
            Some(&events),
        )
        .await;
        assert_eq!(response.unwrap().decision, "refuse");

        let queued = queued(&events);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].kind, Kind::Denied);
        assert_eq!(queued[0].device_public_key, device.public_key_hex);
        assert_eq!(queued[0].reason.as_deref(), Some("not_entitled"));
        assert_eq!(queued[0].count, Some(1));
        assert_eq!(queued[0].user_id, None, "a denial never names a user");
    }

    /// TT-2250 review (spec §B.22 point 3): a lease refusal is a denial too, with its reason.
    #[tokio::test]
    async fn a_lease_refusal_makes_a_denied_event() {
        let device = crypto::generate_keypair();
        let store = lease_store(std::time::Duration::from_secs(5));
        apply_snapshot(&store, &device.public_key_hex, true, &[]);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let events = connection_events(dir.path()).await;
        let request = admission_request(
            "gw-1",
            &device.signing_key,
            &device.public_key_hex,
            &signed_request(None),
        );

        let response = handle_flow_admission_in_slot(
            &store,
            &audit_log,
            &flow_table(),
            request,
            &mut None,
            Some(&events),
            None,
        )
        .await;

        assert_eq!(response.decision, "refuse");
        let queued = queued(&events);
        assert_eq!(queued.len(), 1);
        assert_eq!(
            queued[0].reason.as_deref(),
            Some(crate::live_sessions::REASON_NO_TOKEN)
        );
    }

    /// TT-2250 review (spec §B.22 point 3): a refusal for the signature makes no denied event - the
    /// key is unproven.
    #[tokio::test]
    async fn a_signature_refusal_makes_no_denied_event() {
        let device = crypto::generate_keypair();
        let impostor = crypto::generate_keypair();
        let store = store_with_entitled_device("gw-1", "u-1", &device.public_key_hex);
        let dir = tempfile::tempdir().unwrap();
        let audit_log = AuditLog::new(dir.path().join("audit.log"));
        let events = connection_events(dir.path()).await;
        let request = admission_request(
            "gw-1",
            &impostor.signing_key,
            &device.public_key_hex,
            "session-nonce-1",
        );

        let response = handle_flow_admission_in_slot(
            &store,
            &audit_log,
            &flow_table(),
            request,
            &mut None,
            Some(&events),
            None,
        )
        .await;

        assert_eq!(response.reason.as_deref(), Some("invalid_signature"));
        assert!(queued(&events).is_empty());
    }

    // --- TT-4064: addresses on connection events, a connection per port rule, port not open ---

    fn store_with_rules(device_public_key: &str, rules: Vec<PortRule>) -> PolicyStore {
        let store = PolicyStore::new();
        store
            .apply(ConnectorHeartbeatResponse {
                policy_bundles: vec![PolicyBundle {
                    hostname: "secureconnect.customer-c.internal".to_string(),
                    endpoints: vec![],
                    port_rules: Some(rules),
                    ..apply_response(device_public_key).policy_bundles.remove(0)
                }],
                zero_trust_enabled: None,
                ..apply_response(device_public_key)
            })
            .unwrap();
        store
    }

    fn tcp(external_port: u16, host: &str, internal_port: u16) -> PortRule {
        port_rule(
            crate::dto::RuleTransport::Tcp,
            external_port,
            host,
            internal_port,
        )
    }

    fn port_rule(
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

    /// The real admission path, with connection events and a DNS cache that knows
    /// `erp.internal`.
    struct Admitting {
        store: PolicyStore,
        audit_log: AuditLog,
        table: Mutex<FlowTable>,
        events: crate::connection_events::ConnectionEvents,
        dns_cache: crate::dns_cache::DnsCache,
        device: crypto::KeyPair,
        _dir: tempfile::TempDir,
    }

    impl Admitting {
        async fn new(rules: Vec<PortRule>) -> Self {
            let device = crypto::generate_keypair();
            let dir = tempfile::tempdir().unwrap();
            let dns_cache = crate::dns_cache::DnsCache::new();
            dns_cache
                .refresh_with(["erp.internal".to_string()], |_| async {
                    Ok(vec![std::net::Ipv4Addr::new(172, 30, 72, 250)])
                })
                .await;
            Self {
                store: store_with_rules(&device.public_key_hex, rules),
                audit_log: AuditLog::new(dir.path().join("audit.log")),
                table: flow_table(),
                events: connection_events(dir.path()).await,
                dns_cache,
                device,
                _dir: dir,
            }
        }

        /// Admits flow `port` (its translated port) to `transport`/`destination_port` with the
        /// node's `assigned_vpn_ip`; `None` for the dialled identity's transport is an older node.
        async fn admit(
            &self,
            port: u16,
            dialled: Option<(&str, u16)>,
            assigned_vpn_ip: Option<serde_json::Value>,
        ) -> FlowAdmissionResponse {
            let mut request = FlowAdmissionRequest {
                flow_id: format!("flow-{port}"),
                port,
                assigned_vpn_ip,
                ..admission_request(
                    "gw-1",
                    &self.device.signing_key,
                    &self.device.public_key_hex,
                    "session-nonce-1",
                )
            };
            if let Some((transport, destination_port)) = dialled {
                request = with_dialled(request, transport, "10.99.0.3", destination_port);
            }
            handle_flow_admission_in_slot(
                &self.store,
                &self.audit_log,
                &self.table,
                request,
                &mut None,
                Some(&self.events),
                Some(&self.dns_cache),
            )
            .await
        }

        fn queued(&self) -> Vec<crate::connection_events::ConnectionEvent> {
            queued(&self.events)
        }
    }

    fn vpn_ip(ip: &str) -> Option<serde_json::Value> {
        Some(serde_json::json!(ip))
    }

    /// TT-4064 acceptance: opening :8080 and then :443 on one gateway in one session gives two
    /// established reports with their own connection_id and the addresses TT asked for; opening :8080
    /// again in that session gives none.
    #[tokio::test]
    async fn each_port_opened_is_established_once_with_its_addresses() {
        use crate::connection_events::Kind;
        let admitting = Admitting::new(vec![
            tcp(8080, "erp.internal", 8443),
            tcp(443, "172.30.72.251", 443),
        ])
        .await;

        for (port, dialled) in [(40001, 8080), (40002, 443), (40003, 8080)] {
            let response = admitting
                .admit(port, Some(("tcp", dialled)), vpn_ip("10.20.14.37"))
                .await;
            assert_eq!(response.decision, "admit");
        }

        let queued = admitting.queued();
        assert_eq!(
            queued.len(),
            2,
            "one per port, none for :8080 again: {queued:?}"
        );
        assert!(queued.iter().all(|e| e.kind == Kind::Established));
        assert_ne!(queued[0].connection_id, queued[1].connection_id);
        let on_8080 = serde_json::to_value(&queued[0]).unwrap();
        assert_eq!(
            on_8080["gateway_hostname"],
            "secureconnect.customer-c.internal"
        );
        assert_eq!(on_8080["transport"], "TCP");
        assert_eq!(on_8080["destination_port"], 8080);
        assert_eq!(on_8080["internal_host"], "erp.internal");
        assert_eq!(on_8080["internal_port"], 8443);
        assert_eq!(
            on_8080["internal_ip"], "172.30.72.250",
            "from the DNS cache"
        );
        assert_eq!(on_8080["assigned_vpn_ip"], "10.20.14.37");
        let on_443 = serde_json::to_value(&queued[1]).unwrap();
        assert_eq!(on_443["destination_port"], 443);
        assert_eq!(on_443["internal_host"], "172.30.72.251");
        assert!(
            on_443.get("internal_ip").is_none(),
            "a host configured as an address has no resolved IP of its own: {on_443}"
        );
    }

    /// TT-4064 acceptance: a TCP+UDP rule used over TCP and UDP gives one connection; separate TCP
    /// and UDP rules on the same port give two.
    #[tokio::test]
    async fn a_tcp_and_udp_rule_is_one_connection_and_two_rules_on_one_port_are_two() {
        use crate::dto::RuleTransport;
        let one_rule =
            Admitting::new(vec![port_rule(RuleTransport::TcpUdp, 53, "10.0.0.53", 53)]).await;
        one_rule.admit(40001, Some(("tcp", 53)), None).await;
        one_rule.admit(40002, Some(("udp", 53)), None).await;
        let queued = one_rule.queued();
        assert_eq!(queued.len(), 1, "{queued:?}");
        assert_eq!(
            queued[0].addresses.transport.as_deref(),
            Some("TCP"),
            "the first flow's"
        );

        let two_rules = Admitting::new(vec![
            port_rule(RuleTransport::Tcp, 514, "10.0.0.14", 514),
            port_rule(RuleTransport::Udp, 514, "10.0.0.14", 514),
        ])
        .await;
        two_rules.admit(40001, Some(("tcp", 514)), None).await;
        two_rules.admit(40002, Some(("udp", 514)), None).await;
        let transports: Vec<Option<String>> = two_rules
            .queued()
            .into_iter()
            .map(|e| e.addresses.transport)
            .collect();
        assert_eq!(
            transports,
            vec![Some("TCP".to_string()), Some("UDP".to_string())]
        );
    }

    /// TT-4064 acceptance: a flow to a port without a rule gives a port_not_open denial and no
    /// established report, also while the device has a connection on another port of that gateway;
    /// repeats within the window give one follow-up. The flow is still admitted, as today.
    #[tokio::test]
    async fn a_port_without_a_rule_is_port_not_open_and_never_established() {
        use crate::connection_events::{Kind, REASON_PORT_NOT_OPEN};
        let admitting = Admitting::new(vec![tcp(443, "erp.internal", 8443)]).await;
        admitting
            .admit(40001, Some(("tcp", 443)), vpn_ip("10.20.14.37"))
            .await;
        for port in [40002, 40003, 40004] {
            let response = admitting
                .admit(port, Some(("tcp", 8081)), vpn_ip("10.20.14.37"))
                .await;
            assert_eq!(response.decision, "admit", "the node is answered as today");
            assert_eq!(response.reason, None);
        }
        assert_eq!(
            admitting.table.lock().unwrap().flow_count(),
            4,
            "still admitted"
        );

        let queued = admitting.queued();
        let kinds: Vec<Kind> = queued.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![Kind::Established, Kind::Denied], "{queued:?}");
        let denial = serde_json::to_value(&queued[1]).unwrap();
        assert_eq!(denial["reason"], REASON_PORT_NOT_OPEN);
        assert_eq!(denial["count"], 1);
        assert_eq!(
            denial["gateway_hostname"],
            "secureconnect.customer-c.internal"
        );
        assert_eq!(denial["transport"], "TCP");
        assert_eq!(denial["destination_port"], 8081);
        assert_eq!(denial["assigned_vpn_ip"], "10.20.14.37");
        for absent in [
            "internal_host",
            "internal_port",
            "internal_ip",
            "connection_id",
            "user_id",
        ] {
            assert!(denial.get(absent).is_none(), "{absent}: {denial}");
        }

        // The two repeats become one follow-up once the window closes.
        let follow_ups = admitting
            .events
            .batch(
                chrono::Utc::now().timestamp_millis() + crate::connection_events::DENIAL_QUIET_MS,
            )
            .events
            .into_iter()
            .filter(|e| e.repeat_of.is_some())
            .collect::<Vec<_>>();
        assert_eq!(follow_ups.len(), 1);
        assert_eq!(follow_ups[0].count, Some(2));
        assert_eq!(follow_ups[0].addresses.destination_port, Some(8081));
    }

    /// TT-4064 acceptance: a flow from a node without the dialled identity, or without
    /// assigned_vpn_ip, is handled as today, with the missing fields left out; it is never reported
    /// as port_not_open.
    #[tokio::test]
    async fn a_flow_from_an_older_node_is_handled_as_today_with_the_missing_fields_left_out() {
        use crate::connection_events::Kind;
        let admitting = Admitting::new(vec![tcp(443, "erp.internal", 8443)]).await;
        assert_eq!(admitting.admit(40001, None, None).await.decision, "admit");
        assert_eq!(admitting.admit(40002, None, None).await.decision, "admit");

        let queued = admitting.queued();
        assert_eq!(
            queued.len(),
            1,
            "one connection per gateway, as before: {queued:?}"
        );
        assert_eq!(queued[0].kind, Kind::Established);
        let json = serde_json::to_value(&queued[0]).unwrap();
        assert_eq!(
            json["gateway_hostname"],
            "secureconnect.customer-c.internal"
        );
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

    /// An assigned_vpn_ip that is not an IP address, or not a string, is left out; the admission is
    /// decided as without it, never rejected for it.
    #[tokio::test]
    async fn an_unusable_assigned_vpn_ip_is_left_out_and_rejects_nothing() {
        let admitting = Admitting::new(vec![
            tcp(443, "erp.internal", 8443),
            tcp(8443, "erp.internal", 8443),
        ])
        .await;
        let response = admitting
            .admit(40001, Some(("tcp", 443)), vpn_ip("not-an-address"))
            .await;
        assert_eq!(response.decision, "admit");
        let response = admitting
            .admit(40002, Some(("tcp", 8443)), Some(serde_json::json!(42)))
            .await;
        assert_eq!(response.decision, "admit");
        assert!(
            admitting
                .queued()
                .iter()
                .all(|e| e.addresses.assigned_vpn_ip.is_none())
        );

        let parsed: FlowAdmissionRequest = serde_json::from_str(
            r#"{"flow_id":"f","gateway_id":"g","node_id":"n","port":40100,"user_public_key":null,"signature":null,"signed_data":null,"assigned_vpn_ip":{"not":"an address"}}"#,
        )
        .expect("an odd assigned_vpn_ip does not reject the message");
        assert_eq!(parsed.assigned_vpn_ip(), None);
        let parsed: FlowAdmissionRequest = serde_json::from_str(
            r#"{"flow_id":"f","gateway_id":"g","node_id":"n","port":40100,"user_public_key":null,"signature":null,"signed_data":null,"assigned_vpn_ip":" 10.20.14.37 "}"#,
        )
        .unwrap();
        assert_eq!(parsed.assigned_vpn_ip().as_deref(), Some("10.20.14.37"));
    }

    // --- TT-4234: the addresses of a refused device, the assigned IP of a name not found ---

    /// The real admission path for a device the gateway's entitlement list does not hold, on a
    /// gateway with `rules`.
    struct Refusing {
        store: PolicyStore,
        audit_log: AuditLog,
        events: crate::connection_events::ConnectionEvents,
        device: crypto::KeyPair,
        _dir: tempfile::TempDir,
    }

    impl Refusing {
        async fn new(rules: Vec<PortRule>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            Self {
                store: store_with_rules("someone-elses-device-key", rules),
                audit_log: AuditLog::new(dir.path().join("audit.log")),
                events: connection_events(dir.path()).await,
                device: crypto::generate_keypair(),
                _dir: dir,
            }
        }

        async fn look_up(&self, hostname: &str, assigned_vpn_ip: Option<serde_json::Value>) {
            let response = handle_dns_admission_in_slot(
                &self.store,
                &self.audit_log,
                DnsAdmissionRequest {
                    assigned_vpn_ip,
                    ..dns_admission_request(
                        "gw-1",
                        hostname,
                        &self.device.signing_key,
                        &self.device.public_key_hex,
                        "session-nonce-1",
                    )
                },
                &mut None,
                Some(&self.events),
            )
            .await;
            assert_eq!(response.unwrap().reason.as_deref(), Some("not_entitled"));
        }

        async fn dial(
            &self,
            gateway_address: &str,
            destination_port: u16,
            assigned_vpn_ip: Option<serde_json::Value>,
        ) {
            let request = with_dialled(
                FlowAdmissionRequest {
                    assigned_vpn_ip,
                    ..admission_request(
                        "gw-1",
                        &self.device.signing_key,
                        &self.device.public_key_hex,
                        "session-nonce-1",
                    )
                },
                "tcp",
                gateway_address,
                destination_port,
            );
            let response = handle_flow_admission_in_slot(
                &self.store,
                &self.audit_log,
                &flow_table(),
                request,
                &mut None,
                Some(&self.events),
                None,
            )
            .await;
            assert_eq!(response.reason.as_deref(), Some("not_entitled"));
        }

        fn reports(&self) -> Vec<serde_json::Value> {
            queued(&self.events)
                .iter()
                .map(|event| serde_json::to_value(event).unwrap())
                .collect()
        }
    }

    fn splunk_rules() -> Vec<PortRule> {
        vec![
            tcp(8443, "splunk-2.corp", 8089),
            tcp(443, "splunk-1.corp", 8000),
            port_rule(crate::dto::RuleTransport::Udp, 443, "splunk-1.corp", 8000),
        ]
    }

    fn splunk_endpoints() -> serde_json::Value {
        serde_json::json!([
            {"internal_host": "splunk-1.corp", "internal_port": 8000},
            {"internal_host": "splunk-2.corp", "internal_port": 8089}
        ])
    }

    /// TT-4234 (PR #47 review): the node supplies the looked-up hostname outside the device's
    /// signature. One longer than a DNS name is left out of the report, so the denial is still
    /// reported, with its endpoints and IP, and stays the size of any other.
    #[tokio::test]
    async fn a_refused_lookup_of_an_over_long_hostname_leaves_the_hostname_out() {
        let refusing = Refusing::new(splunk_rules()).await;
        let over_long = format!("{}.customer-c.internal", "a".repeat(300 * 1024));

        refusing.look_up(&over_long, vpn_ip("10.20.14.37")).await;

        let reports = refusing.reports();
        assert_eq!(reports.len(), 1);
        let report = &reports[0];
        assert_eq!(report["reason"], "not_entitled");
        assert!(report.get("gateway_hostname").is_none(), "{report}");
        assert_eq!(report["assigned_vpn_ip"], "10.20.14.37");
        assert_eq!(report["internal_endpoints"], splunk_endpoints());
        assert!(
            report.to_string().len() < 2_300,
            "{}",
            report.to_string().len()
        );
    }

    /// TT-4234 acceptance: a refused lookup reports the hostname without a port, the endpoints of
    /// the gateway's rules and the assigned IP.
    #[tokio::test]
    async fn a_refused_lookup_reports_the_hostname_the_endpoints_and_the_assigned_ip() {
        let refusing = Refusing::new(splunk_rules()).await;

        refusing
            .look_up("splunk.customer-c.internal", vpn_ip("10.20.14.37"))
            .await;

        let reports = refusing.reports();
        assert_eq!(reports.len(), 1);
        let report = &reports[0];
        assert_eq!(report["reason"], "not_entitled");
        assert_eq!(report["gateway_hostname"], "splunk.customer-c.internal");
        assert!(report.get("destination_port").is_none(), "{report}");
        assert!(report.get("transport").is_none(), "{report}");
        assert_eq!(report["assigned_vpn_ip"], "10.20.14.37");
        assert_eq!(report["internal_endpoints"], splunk_endpoints());
        assert!(report.get("internal_endpoints_more").is_none(), "{report}");
    }

    /// TT-4234 acceptance: a refused flow to the Gateway IP on 443 in a new window reports that
    /// address and port, and the endpoints of all the gateway's rules, not only the dialled one's.
    #[tokio::test]
    async fn a_refused_flow_reports_the_dialled_address_and_the_endpoints_of_all_rules() {
        let refusing = Refusing::new(splunk_rules()).await;

        refusing
            .dial("10.99.0.4", 443, vpn_ip(" 10.20.14.37 "))
            .await;

        let reports = refusing.reports();
        assert_eq!(reports.len(), 1);
        let report = &reports[0];
        assert_eq!(report["gateway_hostname"], "10.99.0.4");
        assert_eq!(report["destination_port"], 443);
        assert!(report.get("transport").is_none(), "{report}");
        assert_eq!(report["assigned_vpn_ip"], "10.20.14.37");
        assert_eq!(report["internal_endpoints"], splunk_endpoints());
    }

    /// TT-4234 acceptance: a refused lookup and then a refused flow in the window give one report,
    /// and the follow-up carries the lookup's values too.
    #[tokio::test]
    async fn a_refused_lookup_then_a_refused_flow_are_one_report_with_the_lookups_values() {
        let refusing = Refusing::new(splunk_rules()).await;

        refusing
            .look_up("splunk.customer-c.internal", vpn_ip("10.20.14.37"))
            .await;
        refusing.dial("10.99.0.4", 443, vpn_ip("10.20.14.38")).await;
        refusing.dial("10.99.0.4", 8443, None).await;

        let reports = refusing.reports();
        assert_eq!(reports.len(), 1, "{reports:?}");
        let later =
            chrono::Utc::now().timestamp_millis() + crate::connection_events::DENIAL_MAX_MS + 1_000;
        let all = refusing.events.batch(later).events;
        assert_eq!(all.len(), 2, "{all:?}");
        let follow_up = serde_json::to_value(&all[1]).unwrap();
        assert_eq!(follow_up["repeat_of"], reports[0]["report_id"]);
        assert_eq!(follow_up["count"], 2);
        assert_eq!(follow_up["gateway_hostname"], "splunk.customer-c.internal");
        assert!(follow_up.get("destination_port").is_none(), "{follow_up}");
        assert_eq!(follow_up["assigned_vpn_ip"], "10.20.14.37");
        assert_eq!(follow_up["internal_endpoints"], splunk_endpoints());
    }

    /// TT-4234 acceptance: a node without `assigned_vpn_ip` - or with one that is no IP address -
    /// is handled as before: refused, reported, the assigned IP left out.
    #[tokio::test]
    async fn a_refusal_without_a_usable_assigned_ip_leaves_it_out() {
        for assigned_vpn_ip in [None, vpn_ip("not-an-ip"), Some(serde_json::json!(42))] {
            let refusing = Refusing::new(splunk_rules()).await;
            refusing
                .look_up("splunk.customer-c.internal", assigned_vpn_ip)
                .await;
            let reports = refusing.reports();
            assert_eq!(reports.len(), 1);
            assert!(reports[0].get("assigned_vpn_ip").is_none(), "{reports:?}");
            assert_eq!(reports[0]["gateway_hostname"], "splunk.customer-c.internal");
        }
    }

    /// TT-4234: a DNS admission from a node before TT-4234 has no `assigned_vpn_ip` and still parses.
    #[test]
    fn a_dns_admission_without_assigned_vpn_ip_still_parses() {
        let request: DnsAdmissionRequest = serde_json::from_value(serde_json::json!({
            "correlation_id": "c-1",
            "gateway_id": "gw-1",
            "hostname": "crm.acme.internal",
            "user_public_key": null,
            "signature": null,
            "signed_data": null
        }))
        .unwrap();
        assert!(request.assigned_vpn_ip.is_none());
    }

    /// TT-4234: every other refusal reason carries no address.
    #[tokio::test]
    async fn another_refusal_reason_carries_no_address() {
        let device = crypto::generate_keypair();
        let dir = tempfile::tempdir().unwrap();
        let events = connection_events(dir.path()).await;
        let response = handle_dns_admission_in_slot(
            &PolicyStore::new(),
            &AuditLog::new(dir.path().join("audit.log")),
            DnsAdmissionRequest {
                assigned_vpn_ip: vpn_ip("10.20.14.37"),
                ..dns_admission_request(
                    "gw-1",
                    "crm.acme.internal",
                    &device.signing_key,
                    &device.public_key_hex,
                    "session-nonce-1",
                )
            },
            &mut None,
            Some(&events),
        )
        .await;
        assert_eq!(response.unwrap().decision, "refuse");
        let queued = queued(&events);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].reason.as_deref(), Some("no_policy_applied"));
        assert_eq!(
            queued[0].addresses,
            crate::connection_events::Addresses::default()
        );
    }

    /// TT-4234 acceptance: a `name_not_found` note's assigned IP is reported with it; one that is no
    /// IP address is left out and the note is still reported.
    #[tokio::test]
    async fn a_name_not_found_note_reports_its_assigned_ip() {
        let device = crypto::generate_keypair();
        let signed = "session-nonce-1";
        let signature = crypto::sign_to_base64(&device.signing_key, signed.as_bytes());
        for (assigned_vpn_ip, expected) in [
            (vpn_ip("10.20.14.37"), Some("10.20.14.37")),
            (vpn_ip("not-an-ip"), None),
            (None, None),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let events = connection_events(dir.path()).await;
            let note = NameNotFoundNote {
                assigned_vpn_ip,
                ..name_note(
                    "crm.acme.internal",
                    "acme.internal",
                    &device,
                    signed,
                    signature.clone(),
                )
            };
            assert!(handle_name_not_found(note, Some(&events)));
            let report = serde_json::to_value(&queued(&events)[0]).unwrap();
            assert_eq!(report["kind"], "name_not_found");
            assert_eq!(
                report.get("assigned_vpn_ip").and_then(|v| v.as_str()),
                expected
            );
        }
    }

    /// TT-4265: an Internal addresses gateway as the Portal sends it - no hostname, no endpoints, no
    /// port rules, and its address rules.
    fn store_with_address_rules(device_public_key: &str, rules: serde_json::Value) -> PolicyStore {
        let store = PolicyStore::new();
        store
            .apply(ConnectorHeartbeatResponse {
                policy_bundles: vec![address_bundle(device_public_key, rules)],
                zero_trust_enabled: None,
                ..apply_response(device_public_key)
            })
            .unwrap();
        store
    }

    fn address_bundle(device_public_key: &str, rules: serde_json::Value) -> PolicyBundle {
        serde_json::from_value(serde_json::json!({
            "gateway_id": "gw-1", "location": "Ashburn", "hostname": "", "access_mode": "SELECTED",
            "endpoints": [], "port_rules": [],
            "address_rules": rules,
            "address_prefixes": ["10.6.20.0/24", "10.20.6.1/32"],
            "entitlement_list": [{"user_id": "u-1", "device_public_key": device_public_key}]
        }))
        .unwrap()
    }

    fn address_rules(
        rules: serde_json::Value,
    ) -> std::sync::Arc<crate::address_rules::AddressRules> {
        std::sync::Arc::new(crate::address_rules::AddressRules::from_wire(
            rules.as_array().unwrap().clone(),
        ))
    }

    /// A later heartbeat's policy, put in force as `main` does first - before the flow table's rules.
    fn heartbeat(store: &PolicyStore, device_public_key: &str, bundle: PolicyBundle) {
        store
            .apply(ConnectorHeartbeatResponse {
                policy_bundles: vec![bundle],
                zero_trust_enabled: None,
                nonce: "n2".to_string(),
                generated_at: "2026-08-27T10:01:00Z".to_string(),
                ..apply_response(device_public_key)
            })
            .unwrap();
    }

    /// Runs `admit` on a thread of its own while this one holds the flow-table lock: the admission
    /// decides by the policy as it is - its `access_allowed` entry in `audit_file` shows it has -
    /// then waits for the lock. `apply` then changes the policy and the table (as a heartbeat does,
    /// in that order) before the lock is released, so the admission is recorded after a heartbeat it
    /// was decided before.
    fn admit_across_a_heartbeat<'a>(
        table: &'a std::sync::Mutex<FlowTable>,
        audit_file: &std::path::Path,
        admit: impl FnOnce() -> FlowAdmissionResponse + Send + 'a,
        apply: impl FnOnce(&mut FlowTable),
    ) -> FlowAdmissionResponse {
        let allowed = || {
            std::fs::read_to_string(audit_file)
                .unwrap_or_default()
                .matches("\"event\":\"access_allowed\"")
                .count()
        };
        let before = allowed();
        std::thread::scope(|scope| {
            let mut guard = table.lock().unwrap();
            let admission = scope.spawn(admit);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while allowed() == before {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the admission decides"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(
                !admission.is_finished(),
                "the admission waits for the flow-table lock"
            );
            apply(&mut guard);
            drop(guard);
            admission.join().unwrap()
        })
    }

    fn on_its_own_runtime<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    struct AddressGateway {
        admitting: Admitting,
    }

    impl AddressGateway {
        async fn new(rules: serde_json::Value) -> Self {
            let mut admitting = Admitting::new(vec![]).await;
            admitting.store = store_with_address_rules(&admitting.device.public_key_hex, rules);
            Self { admitting }
        }

        async fn admit(
            &self,
            port: u16,
            dialled: Option<(&str, &str, u16)>,
        ) -> FlowAdmissionResponse {
            self.admit_as(&self.admitting.device, port, dialled).await
        }

        /// As [`Self::admit`], for `device`, which the gateway may not entitle.
        async fn admit_as(
            &self,
            device: &crypto::KeyPair,
            port: u16,
            dialled: Option<(&str, &str, u16)>,
        ) -> FlowAdmissionResponse {
            let mut request = FlowAdmissionRequest {
                flow_id: format!("flow-{port}"),
                port,
                assigned_vpn_ip: vpn_ip("10.20.14.37"),
                ..admission_request(
                    "gw-1",
                    &device.signing_key,
                    &device.public_key_hex,
                    "session-nonce-1",
                )
            };
            if let Some((transport, address, destination_port)) = dialled {
                request = with_dialled(request, transport, address, destination_port);
            }
            handle_flow_admission_in_slot(
                &self.admitting.store,
                &self.admitting.audit_log,
                &self.admitting.table,
                request,
                &mut None,
                Some(&self.admitting.events),
                Some(&self.admitting.dns_cache),
            )
            .await
        }

        fn forward(
            &self,
            port: u16,
            transport: Transport,
            address: &str,
            destination_port: u16,
        ) -> Option<crate::flow_table::DialledForward> {
            self.admitting.table.lock().unwrap().dialled_forward_target(
                "n-1",
                port,
                Dialled {
                    transport,
                    gateway_address: address.parse().unwrap(),
                    destination_port,
                },
                &self.admitting.dns_cache,
            )
        }

        async fn audit_reasons(&self) -> Vec<String> {
            let text = tokio::fs::read_to_string(self.admitting._dir.path().join("audit.log"))
                .await
                .unwrap_or_default();
            text.lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .filter_map(|entry| entry["reason"].as_str().map(str::to_string))
                .collect()
        }
    }

    fn network_administration() -> serde_json::Value {
        serde_json::json!([
            {"addresses": ["10.6.20.1-10.6.20.254"], "transport": "TCP", "ports": ["22"]},
            {"addresses": ["10.20.5.10-10.20.5.20"], "transport": "TCP", "ports": ["80", "443", "8000-8080"]},
            {"addresses": ["10.20.5.40"], "transport": "UDP", "ports": ["161"]},
            {"addresses": ["10.20.6.1"], "transport": "TCP", "ports": ["443"]}
        ])
    }

    /// TT-4265 / TT-4261 AC: the rows of the decision per connection - allowed only when the device
    /// is entitled AND a rule allows the dialled address, transport and port; refused at admission
    /// otherwise, with `not_entitled` on the wire.
    #[tokio::test]
    async fn an_internal_addresses_gateway_admits_only_what_a_rule_allows() {
        let gateway = AddressGateway::new(network_administration()).await;
        let cases = [
            ("allowed by a rule", ("tcp", "10.6.20.30", 22), true),
            ("other port refused", ("tcp", "10.6.20.30", 3389), false),
            (
                "address in no rule refused",
                ("tcp", "10.6.21.5", 22),
                false,
            ),
            ("range and list", ("tcp", "10.20.5.15", 8050), true),
            ("UDP", ("udp", "10.20.5.40", 161), true),
            ("TCP to a UDP rule", ("tcp", "10.20.5.40", 161), false),
            ("network left out", ("tcp", "10.6.20.0", 22), false),
            ("broadcast left out", ("tcp", "10.6.20.255", 22), false),
            ("first host", ("tcp", "10.6.20.1", 22), true),
            ("address on its own", ("tcp", "10.20.6.1", 443), true),
        ];
        for (index, (name, dialled, allowed)) in cases.into_iter().enumerate() {
            let response = gateway.admit(41000 + index as u16, Some(dialled)).await;
            if allowed {
                assert_eq!(response.decision, "admit", "{name}");
                assert_eq!(response.reason, None, "{name}");
            } else {
                assert_eq!(response.decision, "refuse", "{name}");
                assert_eq!(response.reason.as_deref(), Some("not_entitled"), "{name}");
            }
        }
        assert_eq!(
            gateway.admitting.table.lock().unwrap().flow_count(),
            5,
            "only the allowed flows are in the table"
        );
        let reasons = gateway.audit_reasons().await;
        assert_eq!(
            reasons
                .iter()
                .filter(|r| *r == REASON_NO_MATCHING_ADDRESS_RULE)
                .count(),
            5,
            "{reasons:?}"
        );
    }

    /// TT-4261 AC "No access refused": the rules never admit a device that is not entitled.
    #[tokio::test]
    async fn an_address_rule_never_admits_a_device_that_is_not_entitled() {
        let gateway = AddressGateway::new(network_administration()).await;
        let stranger = crypto::generate_keypair();
        let request = with_dialled(
            FlowAdmissionRequest {
                port: 41100,
                ..admission_request("gw-1", &stranger.signing_key, &stranger.public_key_hex, "n")
            },
            "tcp",
            "10.6.20.30",
            22,
        );

        let response = handle_flow_admission(
            &gateway.admitting.store,
            &gateway.admitting.audit_log,
            &gateway.admitting.table,
            request,
        )
        .await;

        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason.as_deref(), Some("not_entitled"));
        assert_eq!(gateway.admitting.table.lock().unwrap().flow_count(), 0);
    }

    /// TT-4248 AC "Several addresses refused": a device without a role on an Internal addresses
    /// gateway is reported once per internal address, transport and port it tries, each with its
    /// own; a repeat only counts.
    #[tokio::test]
    async fn a_device_without_a_role_is_reported_per_address_it_tries() {
        use crate::connection_events::{Kind, REASON_NOT_ENTITLED};
        let gateway = AddressGateway::new(network_administration()).await;
        let stranger = crypto::generate_keypair();
        for (port, dialled) in [
            (41110, ("tcp", "10.6.20.30", 22)),
            (41111, ("tcp", "10.6.20.31", 443)),
            (41112, ("udp", "10.6.20.31", 443)),
            (41113, ("tcp", "10.6.20.30", 22)),
        ] {
            let response = gateway.admit_as(&stranger, port, Some(dialled)).await;
            assert_eq!(response.reason.as_deref(), Some("not_entitled"));
        }

        let queued = gateway.admitting.queued();
        assert_eq!(queued.len(), 3, "{queued:?}");
        let reported: Vec<(String, String, u64)> = queued
            .iter()
            .map(|event| {
                assert_eq!(event.kind, Kind::Denied);
                let json = serde_json::to_value(event).unwrap();
                assert_eq!(json["reason"], REASON_NOT_ENTITLED, "{json}");
                assert_eq!(json["assigned_vpn_ip"], "10.20.14.37", "{json}");
                assert_eq!(json["destination_port"], json["internal_port"], "{json}");
                assert!(json.get("gateway_hostname").is_none(), "{json}");
                assert!(json.get("internal_endpoints").is_none(), "{json}");
                (
                    json["internal_host"].as_str().unwrap().to_string(),
                    json["transport"].as_str().unwrap().to_string(),
                    json["internal_port"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            reported,
            vec![
                ("10.6.20.30".to_string(), "TCP".to_string(), 22),
                ("10.6.20.31".to_string(), "TCP".to_string(), 443),
                ("10.6.20.31".to_string(), "UDP".to_string(), 443),
            ]
        );
    }

    /// TT-4248: a device without a role whose node sends no dialled identity is reported as before,
    /// once for the gateway, with no internal address.
    #[tokio::test]
    async fn a_device_without_a_role_and_no_dialled_address_is_reported_for_the_gateway() {
        let gateway = AddressGateway::new(network_administration()).await;
        let stranger = crypto::generate_keypair();
        gateway.admit_as(&stranger, 41120, None).await;
        gateway.admit_as(&stranger, 41121, None).await;

        let queued = gateway.admitting.queued();
        assert_eq!(queued.len(), 1, "{queued:?}");
        assert_eq!(queued[0].addresses.internal_host, None);
        assert_eq!(queued[0].addresses.transport, None);
    }

    /// TT-4265: a node that sends no dialled identity leaves nothing to decide on - refused.
    #[tokio::test]
    async fn an_admission_without_the_dialled_address_is_refused_by_an_internal_addresses_gateway()
    {
        let gateway = AddressGateway::new(network_administration()).await;

        let response = gateway.admit(41200, None).await;

        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason.as_deref(), Some("not_entitled"));
        assert_eq!(gateway.admitting.table.lock().unwrap().flow_count(), 0);
    }

    /// TT-4265: an admitted flow is forwarded to the address and port it dialled, with its own source
    /// port; a packet of the same flow to another address or port has no admitted flow.
    #[tokio::test]
    async fn an_allowed_flow_is_forwarded_to_the_address_it_dialled() {
        use crate::flow_table::DialledForward;
        let gateway = AddressGateway::new(network_administration()).await;
        assert_eq!(
            gateway
                .admit(41300, Some(("tcp", "10.6.20.30", 22)))
                .await
                .decision,
            "admit"
        );

        match gateway.forward(41300, Transport::Tcp, "10.6.20.30", 22) {
            Some(DialledForward::Forward { address, .. }) => {
                assert_eq!(address, std::net::Ipv4Addr::new(10, 6, 20, 30));
            }
            other => panic!("not forwarded: {other:?}"),
        }
        assert_eq!(
            gateway.forward(41300, Transport::Tcp, "10.6.20.31", 22),
            None
        );
        assert_eq!(
            gateway.forward(41300, Transport::Tcp, "10.6.20.30", 23),
            None
        );
    }

    /// TT-4265 (spec §B.22): an allowed flow establishes its connection with the internal address and
    /// port it dialled and no hostname; a refused one is a `port_not_open` denial with the same.
    #[tokio::test]
    async fn address_gateway_connections_are_reported_with_the_internal_address() {
        use crate::connection_events::{Kind, REASON_PORT_NOT_OPEN};
        let gateway = AddressGateway::new(network_administration()).await;
        gateway.admit(41400, Some(("tcp", "10.6.20.30", 22))).await;
        gateway
            .admit(41401, Some(("tcp", "10.6.20.30", 3389)))
            .await;

        let queued = gateway.admitting.queued();
        let kinds: Vec<Kind> = queued.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![Kind::Established, Kind::Denied], "{queued:?}");
        let established = serde_json::to_value(&queued[0]).unwrap();
        assert!(
            established.get("gateway_hostname").is_none(),
            "{established}"
        );
        assert_eq!(established["transport"], "TCP");
        assert_eq!(established["destination_port"], 22);
        assert_eq!(established["internal_host"], "10.6.20.30");
        assert_eq!(established["internal_port"], 22);
        assert_eq!(established["assigned_vpn_ip"], "10.20.14.37");
        let denied = serde_json::to_value(&queued[1]).unwrap();
        assert_eq!(denied["reason"], REASON_PORT_NOT_OPEN);
        assert!(denied.get("gateway_hostname").is_none(), "{denied}");
        assert_eq!(denied["internal_host"], "10.6.20.30");
        assert_eq!(denied["destination_port"], 3389);
    }

    /// TT-4265 (revocation, TT-4261 AC): a heartbeat whose rules no longer allow an open flow ends
    /// it, and an admission decided before that heartbeat but recorded after it is refused.
    #[test]
    fn a_removed_address_rule_ends_the_flows_it_alone_allowed_and_refuses_late_admissions() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let gateway = runtime.block_on(AddressGateway::new(network_administration()));
        for (port, address, destination_port) in
            [(41500, "10.6.20.30", 22), (41501, "10.20.6.1", 443)]
        {
            let response =
                runtime.block_on(gateway.admit(port, Some(("tcp", address, destination_port))));
            assert_eq!(response.decision, "admit");
        }

        // The 10.6.20.0/24 rule is deleted, while flow 41502 waits for the lock.
        let remaining = serde_json::json!([
            {"addresses": ["10.20.6.1"], "transport": "TCP", "ports": ["443"]}
        ]);
        let device = gateway.admitting.device.public_key_hex.clone();
        let mut ended = Vec::new();
        let late = admit_across_a_heartbeat(
            &gateway.admitting.table,
            &gateway.admitting._dir.path().join("audit.log"),
            || on_its_own_runtime(gateway.admit(41502, Some(("tcp", "10.6.20.30", 22)))),
            |table| {
                heartbeat(
                    &gateway.admitting.store,
                    &device,
                    address_bundle(&device, remaining.clone()),
                );
                ended = table.update_address_rules("gw-1", address_rules(remaining.clone()));
            },
        );

        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].flow_id, "flow-41500");
        assert_eq!(gateway.admitting.table.lock().unwrap().flow_count(), 1);
        assert_eq!(late.decision, "refuse");
        assert_eq!(late.reason.as_deref(), Some("not_entitled"));
    }

    /// Review finding (PR #48): a heartbeat puts its policy in force before the flow table takes its
    /// rules, with audit writes and dialling in between. A flow to an address that heartbeat just
    /// allowed is admitted in between, not refused by the table's old rules.
    #[tokio::test]
    async fn an_address_rule_just_added_admits_before_the_table_has_it() {
        let gateway = AddressGateway::new(network_administration()).await;
        // The table holds the rules of the heartbeat before, as `main` gave them.
        gateway
            .admitting
            .table
            .lock()
            .unwrap()
            .update_address_rules("gw-1", address_rules(network_administration()));
        let device = gateway.admitting.device.public_key_hex.clone();
        let mut widened = network_administration().as_array().unwrap().clone();
        widened.push(
            serde_json::json!({"addresses": ["10.6.21.5"], "transport": "TCP", "ports": ["22"]}),
        );
        heartbeat(
            &gateway.admitting.store,
            &device,
            address_bundle(&device, serde_json::Value::Array(widened)),
        );

        let response = gateway.admit(41700, Some(("tcp", "10.6.21.5", 22))).await;

        assert_eq!(response.decision, "admit");
        assert!(
            matches!(
                gateway.forward(41700, Transport::Tcp, "10.6.21.5", 22),
                Some(crate::flow_table::DialledForward::Forward { address, .. })
                    if address == std::net::Ipv4Addr::new(10, 6, 21, 5)
            ),
            "forwarded to the address dialled"
        );
    }

    /// TT-4265 (TT-4261 AC "Fail closed", "Old Connector"): an Internal addresses gateway with no rule
    /// allows nothing; and a Connector that predates address rules reads the bundle without them -
    /// its empty port rules then forward nothing.
    #[tokio::test]
    async fn an_internal_addresses_gateway_fails_closed_for_this_and_an_older_connector() {
        use crate::flow_table::{DialledForward, ForwardOutcome};
        let draft = AddressGateway::new(serde_json::json!([])).await;
        assert_eq!(
            draft
                .admit(41600, Some(("tcp", "10.6.20.30", 22)))
                .await
                .decision,
            "refuse"
        );

        // An older Connector: the same bundle, read without `address_rules`.
        let older = AddressGateway::new(network_administration()).await;
        let mut bundle = older.admitting.store.current().unwrap().policy_bundles[0].clone();
        assert_eq!(
            bundle.hostname, "",
            "a string, never null: an older Connector parses it"
        );
        bundle.address_rules = None;
        let older_store = PolicyStore::new();
        older_store
            .apply(ConnectorHeartbeatResponse {
                policy_bundles: vec![bundle],
                zero_trust_enabled: None,
                ..apply_response(&older.admitting.device.public_key_hex)
            })
            .unwrap();
        let request = with_dialled(
            FlowAdmissionRequest {
                port: 41601,
                ..admission_request(
                    "gw-1",
                    &older.admitting.device.signing_key,
                    &older.admitting.device.public_key_hex,
                    "n",
                )
            },
            "tcp",
            "10.6.20.30",
            22,
        );
        handle_flow_admission(
            &older_store,
            &older.admitting.audit_log,
            &older.admitting.table,
            request,
        )
        .await;

        assert_eq!(
            older.forward(41601, Transport::Tcp, "10.6.20.30", 22),
            Some(DialledForward::Refused(ForwardOutcome::PortNotConfigured)),
            "nothing is forwarded"
        );
    }

    /// Review finding: each internal address reached is its own connection - SSH to two addresses in
    /// one session gives two established reports - and refusals to two addresses are two windows.
    #[tokio::test]
    async fn each_internal_address_is_its_own_connection_and_denial_window() {
        use crate::connection_events::{Kind, REASON_PORT_NOT_OPEN};
        let gateway = AddressGateway::new(network_administration()).await;
        for (port, address) in [
            (42000, "10.6.20.30"),
            (42001, "10.6.20.31"),
            (42002, "10.6.20.30"),
        ] {
            assert_eq!(
                gateway
                    .admit(port, Some(("tcp", address, 22)))
                    .await
                    .decision,
                "admit"
            );
        }
        for (port, address) in [(42003, "10.6.20.30"), (42004, "10.6.20.99")] {
            assert_eq!(
                gateway
                    .admit(port, Some(("tcp", address, 3389)))
                    .await
                    .decision,
                "refuse"
            );
        }

        let queued = gateway.admitting.queued();
        let established: Vec<String> = queued
            .iter()
            .filter(|e| e.kind == Kind::Established)
            .map(|e| {
                serde_json::to_value(e).unwrap()["internal_host"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(established, vec!["10.6.20.30", "10.6.20.31"], "{queued:?}");
        let denied: Vec<String> = queued
            .iter()
            .filter(|e| e.kind == Kind::Denied)
            .map(|e| {
                let json = serde_json::to_value(e).unwrap();
                assert_eq!(json["reason"], REASON_PORT_NOT_OPEN);
                json["internal_host"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(denied, vec!["10.6.20.30", "10.6.20.99"], "{queued:?}");
    }

    /// Review finding: a gateway a heartbeat turned from Internal addresses into one-service is
    /// decided by its new port rules under the flow-table lock, never by the address rules the
    /// decision read before that heartbeat.
    #[test]
    fn a_gateway_turned_one_service_is_decided_by_its_port_rules() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let gateway = runtime.block_on(AddressGateway::new(network_administration()));
        let device = gateway.admitting.device.public_key_hex.clone();
        let one_service = PolicyBundle {
            hostname: "secureconnect.customer-c.internal".to_string(),
            port_rules: Some(vec![tcp(443, "erp.internal", 8443)]),
            address_rules: None,
            ..address_bundle(&device, serde_json::json!([]))
        };

        // The heartbeat makes the gateway one-service, with no rule on port 22.
        let response = admit_across_a_heartbeat(
            &gateway.admitting.table,
            &gateway.admitting._dir.path().join("audit.log"),
            || on_its_own_runtime(gateway.admit(42100, Some(("tcp", "10.6.20.30", 22)))),
            |table| {
                heartbeat(&gateway.admitting.store, &device, one_service.clone());
                table.update_rules("gw-1", &[tcp(443, "erp.internal", 8443)]);
            },
        );

        // Admitted by entitlement, but by the port rules: nothing serves port 22, so nothing is forwarded.
        assert_eq!(response.decision, "admit");
        assert_eq!(
            gateway.forward(42100, Transport::Tcp, "10.6.20.30", 22),
            Some(crate::flow_table::DialledForward::Refused(
                crate::flow_table::ForwardOutcome::PortNotConfigured
            ))
        );
    }

    /// Review finding, the other direction: a one-service decision that a heartbeat made an Internal
    /// addresses gateway is checked against its new address rules.
    #[test]
    fn a_gateway_turned_internal_addresses_is_decided_by_its_address_rules() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let admitting = runtime.block_on(Admitting::new(vec![tcp(22, "10.6.20.30", 22)]));
        let device = admitting.device.public_key_hex.clone();
        let rules =
            serde_json::json!([{"addresses": ["10.6.20.40"], "transport": "TCP", "ports": ["22"]}]);

        let response = admit_across_a_heartbeat(
            &admitting.table,
            &admitting._dir.path().join("audit.log"),
            || on_its_own_runtime(admitting.admit(42200, Some(("tcp", 22)), None)),
            |table| {
                heartbeat(
                    &admitting.store,
                    &device,
                    address_bundle(&device, rules.clone()),
                );
                table.update_address_rules("gw-1", address_rules(rules.clone()));
            },
        );

        // Dialled 10.99.0.3 (the harness's address), which no address rule allows.
        assert_eq!(response.decision, "refuse");
        assert_eq!(response.reason.as_deref(), Some("not_entitled"));
    }

    /// Review finding (PR #48): one session's connections to an Internal addresses gateway are capped -
    /// past `MAX_ADDRESS_CONNECTIONS` addresses, its flows belong to its connection to the whole
    /// gateway, in the flow table and the events alike, and a scan queues no more reports.
    #[tokio::test]
    async fn a_scan_of_many_addresses_opens_a_bounded_number_of_connections() {
        use crate::connection_events::{Kind, MAX_ADDRESS_CONNECTIONS};
        let gateway = AddressGateway::new(serde_json::json!([
            {"addresses": ["10.6.20.1-10.6.20.254"], "transport": "TCP", "ports": ["22"]}
        ]))
        .await;
        let scanned = MAX_ADDRESS_CONNECTIONS + 5;
        for i in 0..scanned {
            let address = format!("10.6.20.{}", 1 + i);
            let response = gateway
                .admit(43000 + i as u16, Some(("tcp", address.as_str(), 22)))
                .await;
            assert_eq!(response.decision, "admit", "{address}");
        }
        // One already open still gets its own connection's flows.
        assert_eq!(
            gateway
                .admit(44000, Some(("tcp", "10.6.20.1", 22)))
                .await
                .decision,
            "admit"
        );

        let established: Vec<serde_json::Value> = gateway
            .admitting
            .queued()
            .iter()
            .filter(|e| e.kind == Kind::Established)
            .map(|e| serde_json::to_value(e).unwrap())
            .collect();
        assert_eq!(established.len(), MAX_ADDRESS_CONNECTIONS + 1);
        assert_eq!(
            established
                .iter()
                .filter(|e| e.get("internal_host").is_none() && e.get("destination_port").is_none())
                .count(),
            1,
            "one connection to the whole gateway for the rest, naming no address or port"
        );
        // The table counts the rest's flows under that connection: the gateway's removal ends them there.
        let evicted = gateway
            .admitting
            .table
            .lock()
            .unwrap()
            .evict_gateway_device_flows("gw-1", &gateway.admitting.device.public_key_hex);
        assert_eq!(
            evicted
                .iter()
                .filter(|flow| flow.served_by == crate::flow_table::ServedBy::Gateway)
                .count(),
            5
        );
    }

    /// Review finding: an Internal addresses gateway has no name, so a DNS admission for it is refused.
    #[tokio::test]
    async fn a_dns_admission_for_an_internal_addresses_gateway_is_refused() {
        let gateway = AddressGateway::new(network_administration()).await;
        let request = dns_admission_request(
            "gw-1",
            "",
            &gateway.admitting.device.signing_key,
            &gateway.admitting.device.public_key_hex,
            "session-nonce-1",
        );

        let response = handle_dns_admission(
            &gateway.admitting.store,
            &gateway.admitting.audit_log,
            request,
        )
        .await;

        assert_eq!(response.map(|r| r.decision), Some("refuse".to_string()));
    }
}
